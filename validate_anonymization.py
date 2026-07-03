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


def build_check_query(orig_schema, orig_table, anon_schema, anon_table,
                       key_col, check_col, mapping_table_full):
    """
    Classifies every matched row into:
      PASS             - both null, or anonymized value matches mapping
      FAIL_NO_MAPPING  - original has a non-null value with no row in mapping_xref
      FAIL_MISMATCH    - anonymized value doesn't equal mapping's anonymizedvalue,
                          or null-ness differs between original/anonymized
    """
    o = qualified(orig_schema, orig_table)
    a = qualified(anon_schema, anon_table)
    k = safe_ident(key_col)
    c = safe_ident(check_col)

    query = f"""
        SELECT
            o.{k}             AS key_value,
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
        INNER JOIN {a} a ON o.{k} = a.{k}
        LEFT JOIN {mapping_table_full} m ON o.{c} = m.originalvalue
    """
    return query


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


def _resolve_expected(original_value, raw_expected, normalized_mapping):
    """
    Pick the expected anonymized value for a row. In normalized mode, look the
    normalized original up in the preloaded mapping (returns a set); otherwise
    use the raw value from the SQL join.
    """
    if normalized_mapping is not None:
        return normalized_mapping.get(normalize_key(original_value))
    return raw_expected


def fetch_rows(cursor, orig_schema, orig_table, anon_schema, anon_table,
               key_col, check_col, mapping_table_full,
               categories=None, only_empty_anonymized=False, max_rows=1000,
               normalized_mapping=None) -> dict:
    """
    List individual rows for a column, optionally filtered by matrix category
    and/or restricted to rows whose anonymized value is empty (null/blank).
    If normalized_mapping is provided, matching is done on normalized keys.

    Returns {"matched": <total joined rows>, "returned": <n kept>,
             "truncated": bool, "rows": [...]}.
    """
    query = build_check_query(orig_schema, orig_table, anon_schema, anon_table,
                              key_col, check_col, mapping_table_full)
    cursor.execute(query)

    wanted = set(categories) if categories else None
    matched = 0
    kept = []
    for key_value, original_value, anonymized_value, raw_expected, _status in cursor.fetchall():
        matched += 1
        expected = _resolve_expected(original_value, raw_expected, normalized_mapping)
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
        "truncated": len(kept) >= max_rows,
        "rows": kept,
    }


def classify_column(cursor, orig_schema, orig_table, anon_schema, anon_table,
                    key_col, check_col, mapping_table_full,
                    max_sample_rows_kept=50, normalized_mapping=None) -> MatrixResult:
    """
    Run one column through the 6-way correctness matrix.
    If normalized_mapping is provided, matching is done on normalized keys.
    """
    query = build_check_query(orig_schema, orig_table, anon_schema, anon_table,
                              key_col, check_col, mapping_table_full)
    cursor.execute(query)

    result = MatrixResult(column=check_col)
    for key_value, original_value, anonymized_value, raw_expected, _status in cursor.fetchall():
        result.total_rows += 1
        expected = _resolve_expected(original_value, raw_expected, normalized_mapping)
        category = categorize_row(original_value, anonymized_value, expected)
        setattr(result, category, getattr(result, category) + 1)

        # keep a small sample of the "interesting" (non-clean) rows for inspection
        if category in ("mapped_wrong", "leak_unchanged") and len(result.sample_rows) < max_sample_rows_kept:
            result.sample_rows.append({
                "column": check_col,
                "key": key_value,
                "original_value": original_value,
                "anonymized_value": anonymized_value,
                "expected_value": _expected_display(expected),
                "category": category,
            })
    return result


def validate_column(cursor, orig_schema, orig_table, anon_schema, anon_table,
                     key_col, check_col, mapping_table_full,
                     max_failing_rows_kept=1000) -> ColumnResult:
    query = build_check_query(orig_schema, orig_table, anon_schema, anon_table,
                               key_col, check_col, mapping_table_full)
    cursor.execute(query)

    result = ColumnResult(column=check_col)
    for key_value, original_value, anonymized_value, expected_value, status in cursor.fetchall():
        result.total_rows += 1
        if status == "PASS":
            result.passed += 1
        else:
            if status == "FAIL_NO_MAPPING":
                result.fail_no_mapping += 1
            else:
                result.fail_mismatch += 1
            if len(result.failing_rows) < max_failing_rows_kept:
                result.failing_rows.append({
                    "column": check_col,
                    "key": key_value,
                    "original_value": original_value,
                    "anonymized_value": anonymized_value,
                    "expected_value": expected_value,
                    "status": status,
                })
    return result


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
