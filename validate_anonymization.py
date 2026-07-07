#!/usr/bin/env python3
"""
validate_anonymization.py

Validates that anonymization was applied correctly by comparing an original
table against its anonymized counterpart, using the global lookup table
obi.mapping_xref (originalvalue -> anonymizedvalue).

Assumptions (per confirmed requirements):
  - original_table and anonymized_table have identical column names/order.
  - A stable key column exists in both tables to match rows (e.g. emp_id).
  - mapping_xref is a GLOBAL lookup (originalvalue -> anonymizedvalue),
    not scoped per table/column.
  - If an original value has NO row in mapping_xref -> treated as FAIL.

Usage:
    python validate_anonymization.py \
        --original-table obi.emp_mstr \
        --anonymized-table obi.emp_mstr_anonymized \
        --key-column emp_id \
        --columns emp_name,emp_email,emp_ssn \
        --output-dir ./reports

Connection (SQL login) - via environment variables (recommended) or CLI flags:
    AZURE_SQL_SERVER    e.g. myserver.database.windows.net
    AZURE_SQL_DATABASE  e.g. obidb
    AZURE_SQL_USER
    AZURE_SQL_PASSWORD  (if omitted, you'll be prompted securely)

Requirements:
    pip install pyodbc
    Microsoft "ODBC Driver 18 for SQL Server" installed on the machine.
"""

import argparse
import csv
import getpass
import os
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from typing import List

import pyodbc

# --------------------------------------------------------------------------
# Identifier safety. Table/column names are used to build dynamic SQL
# (T-SQL can't parameterize identifiers), so we whitelist-validate them
# before use to avoid SQL injection via CLI args.
# --------------------------------------------------------------------------
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def split_schema_table(full_name: str) -> tuple:
    """Split 'schema.table' into (schema, table). Defaults schema to 'dbo'."""
    parts = full_name.split(".")
    if len(parts) == 2:
        schema, table = parts
    elif len(parts) == 1:
        schema, table = "dbo", parts[0]
    else:
        raise ValueError(f"Invalid table name: {full_name}")
    for p in (schema, table):
        if not IDENTIFIER_RE.match(p):
            raise ValueError(f"Unsafe/invalid identifier: {p}")
    return schema, table


def safe_ident(name: str) -> str:
    if not IDENTIFIER_RE.match(name):
        raise ValueError(f"Unsafe/invalid identifier: {name}")
    return f"[{name}]"


def qualified(schema: str, table: str) -> str:
    return f"[{schema}].[{table}]"


# --------------------------------------------------------------------------
# Connection
# --------------------------------------------------------------------------
def get_connection(server: str, database: str, user: str, password: str,
                    driver: str = "ODBC Driver 18 for SQL Server") -> pyodbc.Connection:
    conn_str = (
        f"DRIVER={{{driver}}};"
        f"SERVER=tcp:{server},1433;"
        f"DATABASE={database};"
        f"UID={user};"
        f"PWD={password};"
        f"Encrypt=yes;TrustServerCertificate=no;Connection Timeout=30;"
    )
    return pyodbc.connect(conn_str)


# --------------------------------------------------------------------------
# Validation core
# --------------------------------------------------------------------------
@dataclass
class ColumnResult:
    column: str
    total_rows: int = 0
    passed: int = 0
    fail_no_mapping: int = 0
    fail_mismatch: int = 0
    failing_rows: List[dict] = field(default_factory=list)

    @property
    def failed(self) -> int:
        return self.fail_no_mapping + self.fail_mismatch

    @property
    def pass_rate(self) -> float:
        return 0.0 if self.total_rows == 0 else round(100.0 * self.passed / self.total_rows, 2)


# --------------------------------------------------------------------------
# Key helpers — support a single key column OR a composite key (list of columns).
# `key_col` may be a str ("EmployeeId") or a list (["EXECUTIONID",
# "TEAMMEMBERRECID", "PARTITION"]). All joins are ANDed across every part.
# --------------------------------------------------------------------------
def as_key_list(key_col) -> List[str]:
    """Normalize a key spec to a list of column names."""
    if isinstance(key_col, str):
        return [key_col]
    return [c for c in key_col if c and str(c).strip()]


def key_join_condition(key_col, o_alias="o", a_alias="a") -> str:
    """Build the ON clause joining two aliases across all key parts."""
    cols = as_key_list(key_col)
    if not cols:
        raise ValueError("key_col must have at least one column.")
    return " AND ".join(
        f"{o_alias}.{safe_ident(c)} = {a_alias}.{safe_ident(c)}" for c in cols
    )


def key_columns_sql(key_col, alias=None) -> str:
    """
    Comma-separated key columns for a SELECT DISTINCT / projection.
    Pass an alias ('o'/'a') to qualify each column, or omit for bare names.
    """
    prefix = f"{alias}." if alias else ""
    return ", ".join(f"{prefix}{safe_ident(c)}" for c in as_key_list(key_col))


def key_value_expr(key_col, alias="o") -> str:
    """
    A single expression identifying a row. For a composite key the parts are
    concatenated with '|' so the result still fits one `key_value` column.
    """
    cols = as_key_list(key_col)
    if len(cols) == 1:
        return f"{alias}.{safe_ident(cols[0])}"
    parts = " + '|' + ".join(
        f"CAST({alias}.{safe_ident(c)} AS nvarchar(4000))" for c in cols
    )
    return parts


def build_check_query(orig_schema, orig_table, anon_schema, anon_table,
                       key_col, check_col, mapping_table_full):
    """
    Classifies every matched row into:
      PASS             - both null, or anonymized value matches mapping
      FAIL_NO_MAPPING  - original has a non-null value with no row in mapping_xref
      FAIL_MISMATCH    - anonymized value doesn't equal mapping's anonymizedvalue,
                          or null-ness differs between original/anonymized

    `key_col` may be a single column name or a list of columns (composite key).
    """
    o = qualified(orig_schema, orig_table)
    a = qualified(anon_schema, anon_table)
    c = safe_ident(check_col)
    on = key_join_condition(key_col)
    key_value = key_value_expr(key_col, "o")

    query = f"""
        SELECT
            {key_value}       AS key_value,
            o.{c}             AS original_value,
            a.{c}             AS anonymized_value,
            m.anonymizedvalue AS expected_value,
            CASE
                WHEN o.{c} IS NULL AND a.{c} IS NULL THEN 'PASS'
                WHEN o.{c} IS NULL AND a.{c} IS NOT NULL THEN 'FAIL_MISMATCH'
                WHEN o.{c} IS NOT NULL AND a.{c} IS NULL THEN 'FAIL_MISMATCH'
                WHEN m.anonymizedvalue IS NULL THEN 'FAIL_NO_MAPPING'
                WHEN a.{c} = m.anonymizedvalue THEN 'PASS'
                ELSE 'FAIL_MISMATCH'
            END AS status
        FROM {o} o
        INNER JOIN {a} a ON {on}
        LEFT JOIN {mapping_table_full} m ON o.{c} = m.originalvalue
    """
    return query


def build_group_query(orig_schema, orig_table, anon_schema, anon_table,
                      key_col, check_col, distinct_by_key=False):
    """
    Aggregate to distinct (original_value, anonymized_value) pairs with a count.
    This transfers only the distinct combinations (thousands) instead of every
    matched row (millions), so it scales to very large tables. The mapping
    lookup is resolved in Python from a preloaded dict, not joined here.

    If distinct_by_key is True, each table is first collapsed to distinct
    (key, column) pairs, so a non-unique key (e.g. EmployeeID in a timesheet
    table) becomes one row per key. Use only when the column is constant per key.

    `key_col` may be a single column name or a list of columns (composite key).
    """
    o = qualified(orig_schema, orig_table)
    a = qualified(anon_schema, anon_table)
    c = safe_ident(check_col)
    on = key_join_condition(key_col)
    o_keys = key_columns_sql(key_col, "")  # bare column list for DISTINCT
    o_src = f"(SELECT DISTINCT {o_keys}, {c} FROM {o})" if distinct_by_key else o  # bare keys
    a_src = f"(SELECT DISTINCT {o_keys}, {c} FROM {a})" if distinct_by_key else a
    return f"""
        SELECT o.{c} AS original_value, a.{c} AS anonymized_value, COUNT(*) AS cnt
        FROM {o_src} o
        INNER JOIN {a_src} a ON {on}
        GROUP BY o.{c}, a.{c}
    """


def build_row_query(orig_schema, orig_table, anon_schema, anon_table,
                    key_col, check_col, distinct_by_key=False):
    """Per-row keys/values for one column (no mapping join — resolved in Python).

    `key_col` may be a single column name or a list of columns (composite key).
    """
    o = qualified(orig_schema, orig_table)
    a = qualified(anon_schema, anon_table)
    c = safe_ident(check_col)
    on = key_join_condition(key_col)
    o_keys = key_columns_sql(key_col)  # bare column list for DISTINCT
    key_value = key_value_expr(key_col, "o")
    o_src = f"(SELECT DISTINCT {o_keys}, {c} FROM {o})" if distinct_by_key else o
    a_src = f"(SELECT DISTINCT {o_keys}, {c} FROM {a})" if distinct_by_key else a
    return f"""
        SELECT {key_value} AS key_value, o.{c} AS original_value, a.{c} AS anonymized_value
        FROM {o_src} o
        INNER JOIN {a_src} a ON {on}
    """


def load_mapping(cursor, mapping_table_full, normalize=False) -> dict:
    """
    Load mapping_xref into a dict: key -> set(anonymizedvalue), where key is the
    raw originalvalue (exact mode) or its normalized form (normalize=True).
    """
    cursor.execute(f"SELECT originalvalue, anonymizedvalue FROM {mapping_table_full}")
    mapping = {}
    while True:
        batch = cursor.fetchmany(5000)
        if not batch:
            break
        for originalvalue, anonymizedvalue in batch:
            key = normalize_key(originalvalue) if normalize else originalvalue
            if key is None:
                continue
            mapping.setdefault(key, set()).add(anonymizedvalue)
    return mapping


# --------------------------------------------------------------------------
# Correctness matrix
#
# Instead of a flat pass/fail, classify every row into one of six mutually
# exclusive categories so anonymization quality can be quantified:
#
#   verified_correct    changed AND in mapping AND matches mapped value   (good)
#   mapped_wrong        changed AND in mapping BUT != mapped value        (bug)
#   leak_unchanged      value has a mapping BUT was left unchanged        (leak)
#   changed_unmapped    changed BUT not in mapping (some other rule)      (unverifiable)
#   unchanged_unmapped  unchanged AND not in mapping (pass-through)       (as-designed)
#   both_null           null on both sides                               (n/a)
# --------------------------------------------------------------------------
MATRIX_CATEGORIES = [
    "verified_correct",
    "mapped_wrong",
    "leak_unchanged",
    "changed_unmapped",
    "unchanged_unmapped",
    "both_null",
]


@dataclass
class MatrixResult:
    column: str
    total_rows: int = 0
    verified_correct: int = 0
    mapped_wrong: int = 0
    leak_unchanged: int = 0
    changed_unmapped: int = 0
    unchanged_unmapped: int = 0
    both_null: int = 0
    sample_rows: List[dict] = field(default_factory=list)

    @property
    def non_null(self) -> int:
        return self.total_rows - self.both_null

    @property
    def mapped_total(self) -> int:
        # rows whose original value has an entry in mapping_xref
        return self.verified_correct + self.mapped_wrong + self.leak_unchanged

    @property
    def changed_total(self) -> int:
        return self.verified_correct + self.mapped_wrong + self.changed_unmapped

    @property
    def anonymization_rate(self) -> float:
        # of non-null values, how many were actually altered
        return 0.0 if self.non_null == 0 else round(100.0 * self.changed_total / self.non_null, 2)

    @property
    def verified_correct_rate(self) -> float:
        # of the rows we CAN verify (mapping exists), how many are correct
        return 0.0 if self.mapped_total == 0 else round(100.0 * self.verified_correct / self.mapped_total, 2)

    @property
    def coverage_rate(self) -> float:
        # of non-null values, how many are verifiable via mapping_xref
        return 0.0 if self.non_null == 0 else round(100.0 * self.mapped_total / self.non_null, 2)

    @property
    def leak_count(self) -> int:
        return self.leak_unchanged

    @property
    def verdict(self) -> str:
        """A human-readable classification of the whole column."""
        if self.non_null == 0:
            return "EMPTY"
        if self.mapped_total > 0:
            if self.mapped_wrong == 0 and self.leak_unchanged == 0:
                return "MAPPING_DRIVEN_OK"
            return "MAPPING_DRIVEN_ISSUES"
        # nothing is in mapping_xref
        if self.changed_unmapped > 0:
            return "ANONYMIZED_BY_OTHER_RULE"   # changed, but not via mapping_xref
        return "PASS_THROUGH"                    # left unchanged, not in mapping


# --------------------------------------------------------------------------
# Key normalization (tolerant matching)
#
# The anonymization pipeline strips special characters before it looks a value
# up, so "Na Yin （尹娜）" and "Na Yin" both key to the same entry. To verify
# those rows we normalize BOTH sides the same way before matching:
#   - drop bracketed segments:  （…）, (…), […], 【…】
#   - strip diacritics:         Uroš -> uros, Marković -> markovic
#   - remove all non-alphanumerics and casefold
# --------------------------------------------------------------------------
_BRACKET_RE = re.compile(r"[\(（\[【].*?[\)）\]】]")
_NON_ALNUM_RE = re.compile(r"[^0-9a-z]+")


def normalize_key(value):
    """Normalize a value for tolerant matching. Returns None for null/empty."""
    if value is None:
        return None
    s = _BRACKET_RE.sub(" ", str(value))                 # remove bracketed parts
    s = unicodedata.normalize("NFKD", s)                 # split diacritics off
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = _NON_ALNUM_RE.sub("", s.casefold())              # keep only a-z0-9
    return s or None


def load_normalized_mapping(cursor, mapping_table_full) -> dict:
    """
    Load mapping_xref into a dict: normalized(originalvalue) -> set(anonymizedvalue).
    Multiple raw originals that normalize to the same key are merged; their
    anonymized values are collected into a set so any is accepted as correct.
    """
    cursor.execute(f"SELECT originalvalue, anonymizedvalue FROM {mapping_table_full}")
    mapping = {}
    for originalvalue, anonymizedvalue in cursor.fetchall():
        k = normalize_key(originalvalue)
        if k is None:
            continue
        mapping.setdefault(k, set()).add(anonymizedvalue)
    return mapping


def _expected_display(expected):
    """Render an expected value (scalar or set) for row output."""
    if expected is None:
        return None
    if isinstance(expected, (set, list, tuple)):
        return "; ".join(sorted(str(v) for v in expected))
    return expected


def categorize_row(original_value, anonymized_value, expected_value) -> str:
    """
    Classify a single row into one of the six matrix categories.
    expected_value may be a scalar (exact-match mode) or a set/list of
    acceptable values (normalized-match mode).
    """
    both_null = original_value is None and anonymized_value is None
    changed = original_value != anonymized_value          # None-safe in Python

    if isinstance(expected_value, (set, list, tuple)):
        mapped = len(expected_value) > 0
        matches = anonymized_value in expected_value
    else:
        mapped = expected_value is not None
        matches = anonymized_value == expected_value

    if both_null:
        return "both_null"
    if mapped:
        if matches:
            return "verified_correct"
        return "leak_unchanged" if not changed else "mapped_wrong"
    # no mapping entry for the original value
    return "changed_unmapped" if changed else "unchanged_unmapped"


def is_empty_anonymized(anonymized_value) -> bool:
    """True if the anonymized value is missing — null or blank/whitespace."""
    return anonymized_value is None or str(anonymized_value).strip() == ""


_FETCH_BATCH = 5000


def _lookup_expected(original_value, mapping, normalize):
    """Resolve the expected anonymized value(s) for a row from the mapping dict."""
    key = normalize_key(original_value) if normalize else original_value
    if key is None:
        return None
    return mapping.get(key)


def fetch_rows(cursor, orig_schema, orig_table, anon_schema, anon_table,
               key_col, check_col, mapping, normalize=False,
               categories=None, only_empty_anonymized=False, max_rows=1000,
               distinct_by_key=False) -> dict:
    """
    List individual rows for a column, optionally filtered by matrix category
    and/or restricted to rows whose anonymized value is empty (null/blank).
    Streams results in batches (scales to very large tables). `mapping` is a
    preloaded dict; `normalize=True` matches on normalized keys.
    `distinct_by_key=True` collapses each table to one row per key first.

    Returns {"matched": <total joined rows scanned>, "returned": <n kept>,
             "truncated": bool, "rows": [...]}.
    """
    query = build_row_query(orig_schema, orig_table, anon_schema, anon_table,
                            key_col, check_col, distinct_by_key=distinct_by_key)
    cursor.execute(query)

    wanted = set(categories) if categories else None
    matched = 0
    kept = []
    while True:
        batch = cursor.fetchmany(_FETCH_BATCH)
        if not batch:
            break
        for key_value, original_value, anonymized_value in batch:
            matched += 1
            expected = _lookup_expected(original_value, mapping, normalize)
            category = categorize_row(original_value, anonymized_value, expected)

            if wanted is not None and category not in wanted:
                continue
            if only_empty_anonymized and not is_empty_anonymized(anonymized_value):
                continue

            if len(kept) < max_rows:
                kept.append({
                    "column": check_col,
                    "key": key_value,
                    "original_value": original_value,
                    "anonymized_value": anonymized_value,
                    "expected_value": _expected_display(expected),
                    "category": category,
                })
    return {
        "matched": matched,
        "returned": len(kept),
        "truncated": matched > len(kept),
        "rows": kept,
    }


def classify_column(cursor, orig_schema, orig_table, anon_schema, anon_table,
                    key_col, check_col, mapping, normalize=False,
                    max_sample_rows_kept=50, distinct_by_key=False) -> MatrixResult:
    """
    Run one column through the 6-way correctness matrix using SQL-side
    aggregation (distinct value pairs + counts), so it scales to millions of
    rows. `mapping` is a preloaded dict; `normalize=True` matches on normalized
    keys. `distinct_by_key=True` collapses each table to one row per key first
    (use when the key is non-unique but the column is constant per key).
    """
    query = build_group_query(orig_schema, orig_table, anon_schema, anon_table,
                              key_col, check_col, distinct_by_key=distinct_by_key)
    cursor.execute(query)

    result = MatrixResult(column=check_col)
    while True:
        batch = cursor.fetchmany(_FETCH_BATCH)
        if not batch:
            break
        for original_value, anonymized_value, cnt in batch:
            expected = _lookup_expected(original_value, mapping, normalize)
            category = categorize_row(original_value, anonymized_value, expected)
            result.total_rows += cnt
            setattr(result, category, getattr(result, category) + cnt)

            # keep a sample of distinct problem pairs for inspection
            if category in ("mapped_wrong", "leak_unchanged") and len(result.sample_rows) < max_sample_rows_kept:
                result.sample_rows.append({
                    "column": check_col,
                    "key": None,
                    "count": cnt,
                    "original_value": original_value,
                    "anonymized_value": anonymized_value,
                    "expected_value": _expected_display(expected),
                    "category": category,
                })
    return result


def validate_column(cursor, orig_schema, orig_table, anon_schema, anon_table,
                     key_col, check_col, mapping_table_full,
                     max_failing_rows_kept=1000) -> ColumnResult:
    """
    Flat pass/fail validation using SQL-side aggregation (scales to large
    tables). Exact-match only (no normalization).
    """
    mapping = load_mapping(cursor, mapping_table_full, normalize=False)
    query = build_group_query(orig_schema, orig_table, anon_schema, anon_table,
                              key_col, check_col)
    cursor.execute(query)

    result = ColumnResult(column=check_col)
    while True:
        batch = cursor.fetchmany(_FETCH_BATCH)
        if not batch:
            break
        for original_value, anonymized_value, cnt in batch:
            result.total_rows += cnt
            both_null = original_value is None and anonymized_value is None
            expected = mapping.get(original_value) if original_value is not None else None

            if both_null:
                result.passed += cnt
                continue

            if expected is not None:
                if anonymized_value in expected:
                    result.passed += cnt
                    continue
                status = "FAIL_MISMATCH"
                result.fail_mismatch += cnt
            elif (original_value is None) != (anonymized_value is None):
                status = "FAIL_MISMATCH"
                result.fail_mismatch += cnt
            else:
                status = "FAIL_NO_MAPPING"
                result.fail_no_mapping += cnt

            if len(result.failing_rows) < max_failing_rows_kept:
                result.failing_rows.append({
                    "column": check_col,
                    "key": None,
                    "count": cnt,
                    "original_value": original_value,
                    "anonymized_value": anonymized_value,
                    "expected_value": _expected_display(expected),
                    "status": status,
                })
    return result


# --------------------------------------------------------------------------
# Key-free frequency validation
#
# For a GLOBAL, DETERMINISTIC mapping (value X always -> value Y), row-by-row
# matching is unnecessary. If "CHEN KHANG OOI" appears 383 times in the
# original, its mapped value must appear 383 times in the anonymized table and
# the original must appear 0 times. This reconciles a whole column by value
# frequencies — no join key needed, immune to fan-out, and scales to millions
# of rows (works on distinct values + counts).
# --------------------------------------------------------------------------
@dataclass
class FrequencyResult:
    column: str
    original_rows: int = 0
    anonymized_rows: int = 0
    distinct_original: int = 0
    distinct_anonymized: int = 0
    mapped_rows: int = 0          # original rows whose value has a mapping
    passthrough_rows: int = 0     # original rows with no mapping (expected unchanged)
    ambiguous_rows: int = 0       # original rows whose normalized key maps to >1 target
    reconciled_rows: int = 0      # rows whose expected anon value count is backed by actual
    missing_rows: int = 0         # expected anon values that are short in the anon table
    extra_rows: int = 0           # anon values present beyond what was expected
    leaked_rows: int = 0          # original (should-be-masked) values still present in anon
    leaked_values: list = field(default_factory=list)
    mismatch_samples: list = field(default_factory=list)

    @property
    def reconciliation_rate(self) -> float:
        base = max(self.original_rows, self.anonymized_rows)
        return 0.0 if base == 0 else round(100.0 * self.reconciled_rows / base, 2)


def column_frequencies(cursor, schema, table, col) -> dict:
    """Return {value: count} for one column via SQL GROUP BY (streamed)."""
    c = safe_ident(col)
    cursor.execute(f"SELECT {c} AS v, COUNT(*) AS cnt FROM {qualified(schema, table)} GROUP BY {c}")
    freq = {}
    while True:
        batch = cursor.fetchmany(_FETCH_BATCH)
        if not batch:
            break
        for value, cnt in batch:
            freq[value] = cnt
    return freq


def frequency_check_column(cursor, orig_schema, orig_table, anon_schema, anon_table,
                           check_col, mapping, normalize=True, max_samples=50) -> FrequencyResult:
    """
    Validate one column by reconciling value frequencies between the original
    and anonymized tables through the (global, deterministic) mapping.
    """
    freq_orig = column_frequencies(cursor, orig_schema, orig_table, check_col)
    freq_anon = column_frequencies(cursor, anon_schema, anon_table, check_col)

    res = FrequencyResult(column=check_col)
    res.original_rows = sum(freq_orig.values())
    res.anonymized_rows = sum(freq_anon.values())
    res.distinct_original = len(freq_orig)
    res.distinct_anonymized = len(freq_anon)

    # Build the expected anonymized-value distribution from originals + mapping.
    expected = {}
    for value, n in freq_orig.items():
        key = normalize_key(value) if normalize else value
        targets = mapping.get(key) if key is not None else None
        if targets:
            if len(targets) == 1:
                t = next(iter(targets))
                expected[t] = expected.get(t, 0) + n
                res.mapped_rows += n
                # leak: an original value that should have changed still present in anon
                if value not in targets:
                    leaked = freq_anon.get(value, 0)
                    if leaked > 0:
                        res.leaked_rows += leaked
                        if len(res.leaked_values) < max_samples:
                            res.leaked_values.append({
                                "original_value": value,
                                "leaked_rows": leaked,
                                "expected_value": t,
                            })
            else:
                res.ambiguous_rows += n
        else:
            # no mapping -> expect the value to pass through unchanged
            expected[value] = expected.get(value, 0) + n
            res.passthrough_rows += n

    # Reconcile expected vs actual anonymized distribution.
    for t in set(expected) | set(freq_anon):
        e = expected.get(t, 0)
        a = freq_anon.get(t, 0)
        res.reconciled_rows += min(e, a)
        if e > a:
            res.missing_rows += e - a
            if len(res.mismatch_samples) < max_samples:
                res.mismatch_samples.append({
                    "value": t, "expected_count": e, "actual_count": a, "type": "missing",
                })
        elif a > e:
            res.extra_rows += a - e
            if len(res.mismatch_samples) < max_samples:
                res.mismatch_samples.append({
                    "value": t, "expected_count": e, "actual_count": a, "type": "extra",
                })
    return res


def frequency_defects(cursor, orig_schema, orig_table, anon_schema, anon_table,
                      check_col, mapping, normalize=True):
    """
    Return EVERY value-level defect for a column (no cap), for a fixing team:
      - leak    : an original value that should have changed is still present in anon
      - missing : a value expected in the anon table appears fewer times than expected
      - extra   : a value appears in the anon table more times than expected
      - ambiguous: original value whose normalized key maps to >1 target (can't verify)

    Each defect is a flat dict ready for CSV output.
    """
    freq_orig = column_frequencies(cursor, orig_schema, orig_table, check_col)
    freq_anon = column_frequencies(cursor, anon_schema, anon_table, check_col)

    expected = {}
    defects = []

    for value, n in freq_orig.items():
        key = normalize_key(value) if normalize else value
        targets = mapping.get(key) if key is not None else None
        if targets:
            if len(targets) == 1:
                t = next(iter(targets))
                expected[t] = expected.get(t, 0) + n
                if value not in targets and freq_anon.get(value, 0) > 0:
                    anon_cnt = freq_anon.get(value, 0)
                    orig_cnt = n
                    # true leak: value present in anon at ~its original frequency
                    # (those rows were never masked). If anon >> orig, it's likely a
                    # reused fake name, not a leak.
                    likely_true_leak = anon_cnt <= orig_cnt * 1.2
                    defects.append({
                        "column": check_col,
                        "defect_type": "leak",
                        "value": value,
                        "original_value": value,
                        "expected_value": t,
                        "original_count": orig_cnt,
                        "expected_count": 0,
                        "actual_count": anon_cnt,
                        "delta": anon_cnt,
                        "likely_true_leak": likely_true_leak,
                    })
            else:
                defects.append({
                    "column": check_col,
                    "defect_type": "ambiguous",
                    "value": value,
                    "original_value": value,
                    "expected_value": "; ".join(sorted(str(x) for x in targets)),
                    "expected_count": n,
                    "actual_count": "",
                    "delta": "",
                })
        else:
            expected[value] = expected.get(value, 0) + n

    for t in set(expected) | set(freq_anon):
        e = expected.get(t, 0)
        a = freq_anon.get(t, 0)
        if a < e:
            defects.append({
                "column": check_col, "defect_type": "missing", "value": t,
                "original_value": "", "expected_value": t,
                "expected_count": e, "actual_count": a, "delta": a - e,
            })
        elif a > e:
            defects.append({
                "column": check_col, "defect_type": "extra", "value": t,
                "original_value": "", "expected_value": "",
                "expected_count": e, "actual_count": a, "delta": a - e,
            })
    return defects


def find_leaked_values(cursor, orig_schema, orig_table, anon_schema, anon_table,
                       check_col, mapping, normalize=True) -> dict:
    """
    Find original values that should have been masked (they have a mapping to a
    DIFFERENT value) but still appear in the anonymized table's column.
    Returns {leaked_value: {"leaked_rows": n, "expected_value": "..."}}.
    """
    freq_orig = column_frequencies(cursor, orig_schema, orig_table, check_col)
    freq_anon = column_frequencies(cursor, anon_schema, anon_table, check_col)

    leaked = {}
    for value, _n in freq_orig.items():
        if value is None:
            continue
        key = normalize_key(value) if normalize else value
        targets = mapping.get(key) if key is not None else None
        if targets and value not in targets:            # should have changed
            present = freq_anon.get(value, 0)
            if present > 0:                              # but still present in anon
                leaked[value] = {
                    "leaked_rows": present,
                    "expected_value": "; ".join(sorted(str(t) for t in targets)),
                }
    return leaked


def fetch_full_rows_by_values(cursor, schema, table, match_col, values, batch_size=1000):
    """
    Yield complete rows (all columns) from `table` where `match_col` is one of
    `values`. Uses parameterized IN batches (safe for unicode/quotes). Yields
    (column_names, row_tuple) — column_names on every row for a simple consumer.
    """
    values = [v for v in values if v is not None]
    if not values:
        return
    tbl = qualified(schema, table)
    col = safe_ident(match_col)
    for i in range(0, len(values), batch_size):
        chunk = values[i:i + batch_size]
        placeholders = ", ".join("?" for _ in chunk)
        cursor.execute(f"SELECT * FROM {tbl} WHERE {col} IN ({placeholders})", *chunk)
        columns = [d[0] for d in cursor.description]
        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                yield columns, tuple(row)


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------
def print_summary(results: List[ColumnResult], original_table: str, anonymized_table: str):
    print(f"\n{'='*90}")
    print("Anonymization Validation Report")
    print(f"Original table:   {original_table}")
    print(f"Anonymized table: {anonymized_table}")
    print(f"Run at:           {datetime.now().isoformat(timespec='seconds')}")
    print(f"{'='*90}")
    header = f"{'Column':25} {'Total':>8} {'Pass':>8} {'NoMap':>8} {'Mismatch':>10} {'PassRate':>10}"
    print(header)
    print("-" * len(header))
    overall_total = overall_pass = overall_fail = 0
    for r in results:
        print(f"{r.column:25} {r.total_rows:>8} {r.passed:>8} {r.fail_no_mapping:>8} "
              f"{r.fail_mismatch:>10} {r.pass_rate:>9}%")
        overall_total += r.total_rows
        overall_pass += r.passed
        overall_fail += r.failed
    print("-" * len(header))
    overall_rate = 0.0 if overall_total == 0 else round(100.0 * overall_pass / overall_total, 2)
    print(f"{'TOTAL':25} {overall_total:>8} {overall_pass:>8} {'':>8} {overall_fail:>10} {overall_rate:>9}%")
    print(f"{'='*90}\n")

    if overall_fail == 0:
        print("ALL CHECKS PASSED - anonymization looks correct.")
    else:
        print(f"{overall_fail} failing value(s) found across {len(results)} column(s). "
              f"See CSV report for details.")


def write_failures_csv(results: List[ColumnResult], output_path: str) -> bool:
    fieldnames = ["column", "key", "original_value", "anonymized_value", "expected_value", "status"]
    any_rows = any(r.failing_rows for r in results)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            for row in r.failing_rows:
                writer.writerow(row)
    return any_rows


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def parse_args():
    p = argparse.ArgumentParser(description="Validate anonymization against obi.mapping_xref")
    p.add_argument("--original-table", required=True, help="e.g. obi.emp_mstr")
    p.add_argument("--anonymized-table", required=True, help="e.g. obi.emp_mstr_anonymized")
    p.add_argument("--key-column", required=True, help="Row-matching key present in both tables, e.g. emp_id")
    p.add_argument("--columns", required=True, help="Comma-separated list of columns to validate")
    p.add_argument("--mapping-table", default="obi.mapping_xref", help="Default: obi.mapping_xref")
    p.add_argument("--output-dir", default=".", help="Directory to write the failures CSV report")

    p.add_argument("--server", default=os.environ.get("AZURE_SQL_SERVER"))
    p.add_argument("--database", default=os.environ.get("AZURE_SQL_DATABASE"))
    p.add_argument("--user", default=os.environ.get("AZURE_SQL_USER"))
    p.add_argument("--password", default=os.environ.get("AZURE_SQL_PASSWORD"))
    p.add_argument("--driver", default="ODBC Driver 18 for SQL Server")

    return p.parse_args()


def main():
    args = parse_args()

    if not args.server or not args.database or not args.user:
        sys.exit("Missing --server/--database/--user (or AZURE_SQL_SERVER/DATABASE/USER env vars).")
    password = args.password or getpass.getpass("Azure SQL password: ")

    orig_schema, orig_table = split_schema_table(args.original_table)
    anon_schema, anon_table = split_schema_table(args.anonymized_table)
    mapping_schema, mapping_table_name = split_schema_table(args.mapping_table)
    mapping_table_full = qualified(mapping_schema, mapping_table_name)

    columns = [c.strip() for c in args.columns.split(",") if c.strip()]
    if not columns:
        sys.exit("No columns provided via --columns")

    print(f"Connecting to {args.server}/{args.database} as {args.user} ...")
    conn = get_connection(args.server, args.database, args.user, password, args.driver)
    cursor = conn.cursor()

    results = []
    try:
        for col in columns:
            print(f"Checking column: {col} ...")
            r = validate_column(cursor, orig_schema, orig_table, anon_schema, anon_table,
                                 args.key_column, col, mapping_table_full)
            results.append(r)
    finally:
        cursor.close()
        conn.close()

    print_summary(results, args.original_table, args.anonymized_table)

    os.makedirs(args.output_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_csv = os.path.join(args.output_dir, f"anonymization_failures_{orig_table}_{ts}.csv")
    has_failures = write_failures_csv(results, out_csv)
    print(f"Failure detail report written to: {out_csv}" if has_failures else
          f"No failures - empty report written to: {out_csv}")

    total_failed = sum(r.failed for r in results)
    sys.exit(1 if total_failed > 0 else 0)


if __name__ == "__main__":
    main()
