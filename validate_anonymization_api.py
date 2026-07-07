#!/usr/bin/env python3
"""
validate_anonymization_api.py

FastAPI wrapper around validate_anonymization.py so you can run the
anonymization validation from a browser via Swagger UI.

Run:
    py -m uvicorn validate_anonymization_api:app --reload --port 8000

Then open the interactive Swagger docs in your browser:
    http://127.0.0.1:8000/docs

Fill in the request body, click "Execute", and you get the validation
result as JSON (same numbers as the CLI summary, plus the failing rows).

Dependencies (all already installed on this machine):
    fastapi, uvicorn, pydantic, pyodbc
    Microsoft "ODBC Driver 18 for SQL Server"
"""

import csv
import io
import os
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Union

from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

# Reuse all the validated logic from the CLI script (same folder).
from validate_anonymization import (
    split_schema_table,
    qualified,
    safe_ident,
    get_connection,
    validate_column,
    classify_column,
    fetch_rows,
    frequency_check_column,
    frequency_defects,
    load_mapping,
    MATRIX_CATEGORIES,
)

def load_env_file(path: Path = Path(__file__).with_name(".env")) -> None:
    """Load KEY=VALUE pairs from a local .env file without adding a dependency."""
    if not path.exists():
        return

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


load_env_file()

DB_SERVER = os.environ.get("DB_SERVER", "")
DB_DATABASE = os.environ.get("DB_DATABASE", "")
DB_USER = os.environ.get("DB_USER", "")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
DB_DRIVER = os.environ.get("DB_DRIVER", "ODBC Driver 18 for SQL Server")


app = FastAPI(
    title="Anonymization Validation API",
    description="Validates an anonymized table against its original using obi.mapping_xref.",
    version="1.0.0",
)


class ValidateRequest(BaseModel):
    original_table: str = Field(..., examples=["obi.emp_mstr"],
                                description="Original (source) table, e.g. obi.emp_mstr")
    anonymized_table: str = Field(..., examples=["obi.emp_mstr_anonymized"],
                                  description="Anonymized table, e.g. obi.emp_mstr_anonymized")
    key_column: Union[str, List[str]] = Field(
        ..., examples=["emp_id", ["EXECUTIONID", "TEAMMEMBERRECID", "PARTITION"]],
        description="Row-matching key present in both tables. A single column "
                    "name, or a list of columns for a composite key.")
    columns: List[str] = Field(..., examples=[["emp_name", "emp_email", "emp_ssn"]],
                               description="Columns to validate")
    mapping_table: str = Field("obi.mapping_xref",
                               description="Global lookup table (originalvalue -> anonymizedvalue)")
    max_failing_rows_kept: int = Field(1000, ge=0,
                                       description="Max failing rows to return per column")


class ColumnReport(BaseModel):
    column: str
    total_rows: int
    passed: int
    fail_no_mapping: int
    fail_mismatch: int
    failed: int
    pass_rate: float
    failing_rows: List[dict]


class ValidateResponse(BaseModel):
    original_table: str
    anonymized_table: str
    overall_total: int
    overall_passed: int
    overall_failed: int
    overall_pass_rate: float
    all_passed: bool
    columns: List[ColumnReport]


@app.get("/health", tags=["meta"])
def health():
    """Quick liveness check."""
    return {"status": "ok"}


@app.get("/db-check", tags=["meta"])
def db_check():
    """Verify the configured database credentials can open a connection."""
    try:
        conn = get_connection(DB_SERVER, DB_DATABASE, DB_USER, DB_PASSWORD, DB_DRIVER)
        conn.close()
        return {"status": "connected", "server": DB_SERVER, "database": DB_DATABASE}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"DB connection failed: {e}")


@app.post("/validate", response_model=ValidateResponse, tags=["validation"])
def validate(req: ValidateRequest):
    """
    Run the anonymization validation and return the results as JSON.
    Mirrors the CLI script's summary, with failing-row detail included.
    """
    columns = [c.strip() for c in req.columns if c and c.strip()]
    if not columns:
        raise HTTPException(status_code=400, detail="No columns provided.")

    try:
        orig_schema, orig_table = split_schema_table(req.original_table)
        anon_schema, anon_table = split_schema_table(req.anonymized_table)
        mapping_schema, mapping_table_name = split_schema_table(req.mapping_table)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    mapping_table_full = qualified(mapping_schema, mapping_table_name)

    try:
        conn = get_connection(DB_SERVER, DB_DATABASE, DB_USER, DB_PASSWORD, DB_DRIVER)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"DB connection failed: {e}")

    cursor = conn.cursor()
    column_reports: List[ColumnReport] = []
    try:
        for col in columns:
            try:
                r = validate_column(
                    cursor, orig_schema, orig_table, anon_schema, anon_table,
                    req.key_column, col, mapping_table_full,
                    max_failing_rows_kept=req.max_failing_rows_kept,
                )
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            column_reports.append(ColumnReport(
                column=r.column,
                total_rows=r.total_rows,
                passed=r.passed,
                fail_no_mapping=r.fail_no_mapping,
                fail_mismatch=r.fail_mismatch,
                failed=r.failed,
                pass_rate=r.pass_rate,
                failing_rows=r.failing_rows,
            ))
    finally:
        cursor.close()
        conn.close()

    overall_total = sum(c.total_rows for c in column_reports)
    overall_passed = sum(c.passed for c in column_reports)
    overall_failed = sum(c.failed for c in column_reports)
    overall_rate = 0.0 if overall_total == 0 else round(100.0 * overall_passed / overall_total, 2)

    return ValidateResponse(
        original_table=req.original_table,
        anonymized_table=req.anonymized_table,
        overall_total=overall_total,
        overall_passed=overall_passed,
        overall_failed=overall_failed,
        overall_pass_rate=overall_rate,
        all_passed=(overall_failed == 0),
        columns=column_reports,
    )


# ==========================================================================
#  Correctness matrix
#  Instead of a flat pass/fail, classify every row into one of six buckets
#  so anonymization quality can be quantified per column.
# ==========================================================================
class MatrixRequest(BaseModel):
    original_table: str = Field(..., examples=["obi.emp_mstr"])
    anonymized_table: str = Field(..., examples=["obi.emp_mstr_anonymized"])
    key_column: Union[str, List[str]] = Field(
        ..., examples=["EmployeeId", ["EXECUTIONID", "TEAMMEMBERRECID", "PARTITION"]],
        description="Row-matching key present and identical in both tables. A single "
                    "column name, or a list of columns for a composite key.")
    columns: List[str] = Field(..., examples=[["Email", "NameEN", "LegalEntity", "Department"]],
                               description="Columns to classify")
    mapping_table: str = Field("obi.mapping_xref")
    max_sample_rows_kept: int = Field(50, ge=0,
                                      description="Max example rows kept per column for mapped_wrong / leak_unchanged")
    normalize_keys: bool = Field(
        False,
        description=("If true, match on normalized values (strip bracketed parts like "
                     "'（尹娜）', diacritics, and special characters) so rows the pipeline "
                     "anonymized after stripping specials become verifiable."),
    )
    distinct_by_key: bool = Field(
        False,
        description=("If true, collapse each table to distinct (key_column, column) "
                     "rows before matching. Use when key_column is NOT unique per row "
                     "but the column is constant per key (e.g. EmployeeID + EmployeeName "
                     "in a timesheet table). Gives an exact per-key result and avoids "
                     "join fan-out."),
    )


class MatrixColumnReport(BaseModel):
    column: str
    verdict: str = Field(..., description=(
        "MAPPING_DRIVEN_OK | MAPPING_DRIVEN_ISSUES | ANONYMIZED_BY_OTHER_RULE | "
        "PASS_THROUGH | EMPTY"))
    total_rows: int
    non_null: int
    # the six mutually-exclusive buckets
    verified_correct: int
    mapped_wrong: int
    leak_unchanged: int
    changed_unmapped: int
    unchanged_unmapped: int
    both_null: int
    # derived scores (percentages)
    anonymization_rate: float = Field(..., description="% of non-null values that were altered")
    coverage_rate: float = Field(..., description="% of non-null values verifiable via mapping_xref")
    verified_correct_rate: float = Field(..., description="% correct among mapping-verifiable rows")
    leak_count: int = Field(..., description="values with a mapping that were left unchanged (leaks)")
    sample_rows: List[dict]


class MatrixResponse(BaseModel):
    original_table: str
    anonymized_table: str
    # overall roll-up across all requested columns
    overall_non_null: int
    overall_verified_correct: int
    overall_mapped_wrong: int
    overall_leak_unchanged: int
    overall_changed_unmapped: int
    overall_unchanged_unmapped: int
    overall_both_null: int
    overall_verified_correct_rate: float = Field(..., description="% correct among all mapping-verifiable rows")
    overall_coverage_rate: float = Field(..., description="% of non-null values verifiable via mapping_xref")
    total_leaks: int = Field(..., description="total values that should have been masked but were not")
    columns: List[MatrixColumnReport]


def _build_matrix_reports(req: MatrixRequest) -> List[MatrixColumnReport]:
    """Shared DB work: classify each requested column into the correctness matrix."""
    columns = [c.strip() for c in req.columns if c and c.strip()]
    if not columns:
        raise HTTPException(status_code=400, detail="No columns provided.")

    try:
        orig_schema, orig_table = split_schema_table(req.original_table)
        anon_schema, anon_table = split_schema_table(req.anonymized_table)
        mapping_schema, mapping_table_name = split_schema_table(req.mapping_table)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    mapping_table_full = qualified(mapping_schema, mapping_table_name)

    try:
        conn = get_connection(DB_SERVER, DB_DATABASE, DB_USER, DB_PASSWORD, DB_DRIVER)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"DB connection failed: {e}")

    cursor = conn.cursor()
    reports: List[MatrixColumnReport] = []
    try:
        mapping = load_mapping(cursor, mapping_table_full, normalize=req.normalize_keys)
        for col in columns:
            try:
                m = classify_column(
                    cursor, orig_schema, orig_table, anon_schema, anon_table,
                    req.key_column, col, mapping, normalize=req.normalize_keys,
                    max_sample_rows_kept=req.max_sample_rows_kept,
                    distinct_by_key=req.distinct_by_key,
                )
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            reports.append(MatrixColumnReport(
                column=m.column,
                verdict=m.verdict,
                total_rows=m.total_rows,
                non_null=m.non_null,
                verified_correct=m.verified_correct,
                mapped_wrong=m.mapped_wrong,
                leak_unchanged=m.leak_unchanged,
                changed_unmapped=m.changed_unmapped,
                unchanged_unmapped=m.unchanged_unmapped,
                both_null=m.both_null,
                anonymization_rate=m.anonymization_rate,
                coverage_rate=m.coverage_rate,
                verified_correct_rate=m.verified_correct_rate,
                leak_count=m.leak_count,
                sample_rows=m.sample_rows,
            ))
    finally:
        cursor.close()
        conn.close()
    return reports


def _csv_filename(prefix: str, table: str) -> str:
    """Build a safe, timestamped CSV filename."""
    safe_table = table.replace(".", "_")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{prefix}_{safe_table}_{ts}.csv"


@app.post("/matrix", response_model=MatrixResponse, tags=["validation"])
def matrix(req: MatrixRequest):
    """
    Build a 6-way correctness matrix for each column, quantifying anonymization
    quality beyond a simple pass/fail. Categories per row:

      - verified_correct    changed, mapped, matches mapping value    (good)
      - mapped_wrong        changed, mapped, wrong value              (bug)
      - leak_unchanged      mapping exists but value left unchanged   (LEAK)
      - changed_unmapped    changed by some other rule (not in map)   (unverifiable)
      - unchanged_unmapped  left as-is, not in mapping (pass-through)  (as-designed)
      - both_null           null on both sides                        (n/a)
    """
    reports = _build_matrix_reports(req)

    o_non_null = sum(c.non_null for c in reports)
    o_ok = sum(c.verified_correct for c in reports)
    o_wrong = sum(c.mapped_wrong for c in reports)
    o_leak = sum(c.leak_unchanged for c in reports)
    o_chg_unmapped = sum(c.changed_unmapped for c in reports)
    o_unchg_unmapped = sum(c.unchanged_unmapped for c in reports)
    o_both_null = sum(c.both_null for c in reports)
    o_mapped_total = o_ok + o_wrong + o_leak

    overall_correct_rate = 0.0 if o_mapped_total == 0 else round(100.0 * o_ok / o_mapped_total, 2)
    overall_coverage = 0.0 if o_non_null == 0 else round(100.0 * o_mapped_total / o_non_null, 2)

    return MatrixResponse(
        original_table=req.original_table,
        anonymized_table=req.anonymized_table,
        overall_non_null=o_non_null,
        overall_verified_correct=o_ok,
        overall_mapped_wrong=o_wrong,
        overall_leak_unchanged=o_leak,
        overall_changed_unmapped=o_chg_unmapped,
        overall_unchanged_unmapped=o_unchg_unmapped,
        overall_both_null=o_both_null,
        overall_verified_correct_rate=overall_correct_rate,
        overall_coverage_rate=overall_coverage,
        total_leaks=o_leak,
        columns=reports,
    )


@app.post("/matrix.csv", tags=["validation"],
          summary="Correctness matrix as a downloadable CSV (per-column scorecard)")
def matrix_csv(req: MatrixRequest):
    """
    Same analysis as /matrix, returned as a downloadable CSV report:
    one row per column with all six buckets and the derived scores,
    plus a TOTAL summary row at the bottom.
    """
    reports = _build_matrix_reports(req)

    buf = io.StringIO()
    writer = csv.writer(buf)

    # Report header block
    writer.writerow(["Anonymization Correctness Matrix"])
    writer.writerow(["Original table", req.original_table])
    writer.writerow(["Anonymized table", req.anonymized_table])
    writer.writerow(["Key column", req.key_column])
    writer.writerow(["Mapping table", req.mapping_table])
    writer.writerow(["Generated at", datetime.now().isoformat(timespec="seconds")])
    writer.writerow([])

    columns_header = [
        "column", "verdict", "total_rows", "non_null",
        "verified_correct", "mapped_wrong", "leak_unchanged",
        "changed_unmapped", "unchanged_unmapped", "both_null",
        "anonymization_rate_%", "coverage_rate_%", "verified_correct_rate_%", "leak_count",
    ]
    writer.writerow(columns_header)
    for c in reports:
        writer.writerow([
            c.column, c.verdict, c.total_rows, c.non_null,
            c.verified_correct, c.mapped_wrong, c.leak_unchanged,
            c.changed_unmapped, c.unchanged_unmapped, c.both_null,
            c.anonymization_rate, c.coverage_rate, c.verified_correct_rate, c.leak_count,
        ])

    # TOTAL row
    o_non_null = sum(c.non_null for c in reports)
    o_ok = sum(c.verified_correct for c in reports)
    o_wrong = sum(c.mapped_wrong for c in reports)
    o_leak = sum(c.leak_unchanged for c in reports)
    o_chg = sum(c.changed_unmapped for c in reports)
    o_unchg = sum(c.unchanged_unmapped for c in reports)
    o_both_null = sum(c.both_null for c in reports)
    o_total_rows = sum(c.total_rows for c in reports)
    o_mapped_total = o_ok + o_wrong + o_leak
    o_correct_rate = 0.0 if o_mapped_total == 0 else round(100.0 * o_ok / o_mapped_total, 2)
    o_coverage = 0.0 if o_non_null == 0 else round(100.0 * o_mapped_total / o_non_null, 2)
    writer.writerow([
        "TOTAL", "", o_total_rows, o_non_null,
        o_ok, o_wrong, o_leak, o_chg, o_unchg, o_both_null,
        "", o_coverage, o_correct_rate, o_leak,
    ])

    filename = _csv_filename("anonymization_matrix", req.original_table)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/matrix/defects.csv", tags=["validation"],
          summary="Flagged rows (mapped_wrong + leak_unchanged) as a downloadable CSV")
def matrix_defects_csv(req: MatrixRequest):
    """
    Returns only the problem rows found by the matrix — the sample of
    'mapped_wrong' and 'leak_unchanged' records per column — as a CSV,
    so defects can be triaged in Excel. Row count per column is capped by
    'max_sample_rows_kept' in the request.
    """
    reports = _build_matrix_reports(req)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "column", "key", "original_value", "anonymized_value", "expected_value", "category",
    ])
    total = 0
    for c in reports:
        for row in c.sample_rows:
            writer.writerow([
                row.get("column"), row.get("key"), row.get("original_value"),
                row.get("anonymized_value"), row.get("expected_value"), row.get("category"),
            ])
            total += 1
    if total == 0:
        # keep a marker row so the file isn't confusingly empty
        writer.writerow(["(no defects found)", "", "", "", "", ""])

    filename = _csv_filename("anonymization_defects", req.original_table)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ==========================================================================
#  Row lister
#  Pull the actual rows for a single column, filtered by matrix category
#  and/or restricted to rows whose anonymized value is empty (null/blank).
# ==========================================================================
class RowsRequest(BaseModel):
    original_table: str = Field(..., examples=["obi.emp_mstr"])
    anonymized_table: str = Field(..., examples=["obi.emp_mstr_anonymized"])
    key_column: Union[str, List[str]] = Field(
        ..., examples=["EmployeeId", ["EXECUTIONID", "TEAMMEMBERRECID", "PARTITION"]],
        description="Single column name, or a list of columns for a composite key.")
    column: str = Field(..., examples=["NameEN"], description="Single column to list rows for")
    categories: Optional[List[str]] = Field(
        None,
        examples=[["changed_unmapped"]],
        description=("Filter to these matrix categories. One or more of: "
                     + ", ".join(MATRIX_CATEGORIES) + ". Omit for all categories."),
    )
    only_empty_anonymized: bool = Field(
        False,
        description="If true, keep only rows whose anonymized value is null or blank.",
    )
    mapping_table: str = Field("obi.mapping_xref")
    max_rows: int = Field(1000, ge=1, description="Max rows to return")
    normalize_keys: bool = Field(
        False,
        description=("If true, match on normalized values (strip bracketed parts, "
                     "diacritics, and special characters) before categorizing rows."),
    )


class RowsResponse(BaseModel):
    column: str
    filters: dict
    matched: int = Field(..., description="Total joined rows scanned for this column")
    returned: int = Field(..., description="Rows returned after filtering")
    truncated: bool = Field(..., description="True if more rows matched than max_rows")
    rows: List[dict]


def _validate_categories(categories: Optional[List[str]]) -> Optional[List[str]]:
    if not categories:
        return None
    bad = [c for c in categories if c not in MATRIX_CATEGORIES]
    if bad:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown categories: {bad}. Valid: {MATRIX_CATEGORIES}",
        )
    return categories


def _run_fetch_rows(req: "RowsRequest") -> dict:
    """Shared DB work for the row-lister endpoints."""
    categories = _validate_categories(req.categories)
    try:
        orig_schema, orig_table = split_schema_table(req.original_table)
        anon_schema, anon_table = split_schema_table(req.anonymized_table)
        mapping_schema, mapping_table_name = split_schema_table(req.mapping_table)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    mapping_table_full = qualified(mapping_schema, mapping_table_name)

    try:
        conn = get_connection(DB_SERVER, DB_DATABASE, DB_USER, DB_PASSWORD, DB_DRIVER)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"DB connection failed: {e}")

    cursor = conn.cursor()
    try:
        try:
            mapping = load_mapping(cursor, mapping_table_full, normalize=req.normalize_keys)
            result = fetch_rows(
                cursor, orig_schema, orig_table, anon_schema, anon_table,
                req.key_column, req.column.strip(), mapping, normalize=req.normalize_keys,
                categories=categories,
                only_empty_anonymized=req.only_empty_anonymized,
                max_rows=req.max_rows,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    finally:
        cursor.close()
        conn.close()
    return result


@app.post("/rows", response_model=RowsResponse, tags=["validation"])
def rows(req: RowsRequest):
    """
    List the actual rows for a single column, filtered by matrix category
    and/or restricted to rows whose anonymized value is empty (null/blank).

    Examples:
      - the 705 unverifiable NameEN rows:  categories = ["changed_unmapped"]
      - names blank in the anonymized table: only_empty_anonymized = true
    """
    result = _run_fetch_rows(req)
    return RowsResponse(
        column=req.column,
        filters={
            "categories": req.categories,
            "only_empty_anonymized": req.only_empty_anonymized,
        },
        matched=result["matched"],
        returned=result["returned"],
        truncated=result["truncated"],
        rows=result["rows"],
    )


@app.post("/rows.csv", tags=["validation"],
          summary="Row list as a downloadable CSV (filtered by category / emptiness)")
def rows_csv(req: RowsRequest):
    """Same as /rows, returned as a downloadable CSV."""
    result = _run_fetch_rows(req)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "column", "key", "original_value", "anonymized_value", "expected_value", "category",
    ])
    for row in result["rows"]:
        writer.writerow([
            row.get("column"), row.get("key"), row.get("original_value"),
            row.get("anonymized_value"), row.get("expected_value"), row.get("category"),
        ])
    if not result["rows"]:
        writer.writerow(["(no matching rows)", "", "", "", "", ""])

    filename = _csv_filename(f"rows_{req.column}", req.original_table)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ==========================================================================
#  Key uniqueness checker
#  Test candidate columns (single or composite) to find a valid row key.
# ==========================================================================
class KeyCheckRequest(BaseModel):
    table: str = Field(..., examples=["obi.ts_mstr"], description="Table to test")
    candidates: List[List[str]] = Field(
        ...,
        examples=[[["SourceId"], ["EmployeeID", "TsDate", "ProjectId", "CategoryId",
                    "TimesheetNumber", "LineNumber", "TsType"]]],
        description="Each candidate is a list of columns forming a (possibly composite) key to test.",
    )


class KeyCandidateResult(BaseModel):
    columns: List[str]
    distinct_rows: int
    null_rows: int
    is_unique: bool = Field(..., description="True if distinct == total and no nulls (usable as a join key)")


class KeyCheckResponse(BaseModel):
    table: str
    total_rows: int
    candidates: List[KeyCandidateResult]


@app.post("/key-check", tags=["meta"],
          summary="Test candidate columns (single or composite) for uniqueness")
def key_check(req: KeyCheckRequest):
    """
    For each candidate key (a list of one or more columns), report the distinct
    combination count and how many rows have a null in any key column. A key is
    usable for row-matching when is_unique is true (distinct == total, no nulls).
    """
    if not req.candidates:
        raise HTTPException(status_code=400, detail="No candidates provided.")
    try:
        schema, table = split_schema_table(req.table)
        tbl = qualified(schema, table)
        safe_candidates = [[safe_ident(c) for c in cols] for cols in req.candidates]
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    try:
        conn = get_connection(DB_SERVER, DB_DATABASE, DB_USER, DB_PASSWORD, DB_DRIVER)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"DB connection failed: {e}")

    cur = conn.cursor()
    results: List[KeyCandidateResult] = []
    try:
        cur.execute(f"SELECT COUNT(*) FROM {tbl}")
        total = cur.fetchone()[0]

        for original_cols, safe_cols in zip(req.candidates, safe_candidates):
            collist = ", ".join(safe_cols)
            cur.execute(f"SELECT COUNT(*) FROM (SELECT DISTINCT {collist} FROM {tbl}) d")
            distinct = cur.fetchone()[0]
            null_cond = " OR ".join(f"{c} IS NULL" for c in safe_cols)
            cur.execute(f"SELECT COUNT(*) FROM {tbl} WHERE {null_cond}")
            nulls = cur.fetchone()[0]
            results.append(KeyCandidateResult(
                columns=original_cols,
                distinct_rows=distinct,
                null_rows=nulls,
                is_unique=(distinct == total and nulls == 0),
            ))
    finally:
        cur.close()
        conn.close()

    return KeyCheckResponse(table=req.table, total_rows=total, candidates=results)


# ==========================================================================
#  Key-free frequency validation
#  For tables without a unique key: reconcile value frequencies through the
#  global deterministic mapping instead of matching rows.
# ==========================================================================
class FrequencyRequest(BaseModel):
    original_table: str = Field(..., examples=["obi.ts_mstr"])
    anonymized_table: str = Field(..., examples=["obi.ts_mstr_anonymized"])
    columns: List[str] = Field(..., examples=[["EmployeeName", "ApproverEmployeeName"]],
                               description="Columns to validate by frequency reconciliation")
    mapping_table: str = Field("obi.mapping_xref")
    normalize_keys: bool = Field(True, description="Match on normalized values (recommended).")
    max_samples: int = Field(50, ge=0, description="Max leak/mismatch examples kept per column")


class FrequencyColumnReport(BaseModel):
    column: str
    original_rows: int
    anonymized_rows: int
    distinct_original: int
    distinct_anonymized: int
    mapped_rows: int
    passthrough_rows: int
    ambiguous_rows: int
    reconciled_rows: int
    missing_rows: int = Field(..., description="Expected anonymized values short in the anon table")
    extra_rows: int = Field(..., description="Anonymized values present beyond expectation")
    leaked_rows: int = Field(..., description="Original should-be-masked values still present in anon")
    reconciliation_rate: float = Field(..., description="% of rows whose value counts reconcile")
    leaked_values: List[dict]
    mismatch_samples: List[dict]


class FrequencyResponse(BaseModel):
    original_table: str
    anonymized_table: str
    overall_rows: int
    overall_reconciled: int
    overall_leaked: int
    overall_reconciliation_rate: float
    columns: List[FrequencyColumnReport]


def _run_frequency(req: "FrequencyRequest") -> List[FrequencyColumnReport]:
    columns = [c.strip() for c in req.columns if c and c.strip()]
    if not columns:
        raise HTTPException(status_code=400, detail="No columns provided.")
    try:
        orig_schema, orig_table = split_schema_table(req.original_table)
        anon_schema, anon_table = split_schema_table(req.anonymized_table)
        mapping_schema, mapping_table_name = split_schema_table(req.mapping_table)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    mapping_table_full = qualified(mapping_schema, mapping_table_name)

    try:
        conn = get_connection(DB_SERVER, DB_DATABASE, DB_USER, DB_PASSWORD, DB_DRIVER)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"DB connection failed: {e}")

    cur = conn.cursor()
    reports: List[FrequencyColumnReport] = []
    try:
        mapping = load_mapping(cur, mapping_table_full, normalize=req.normalize_keys)
        for col in columns:
            try:
                r = frequency_check_column(
                    cur, orig_schema, orig_table, anon_schema, anon_table,
                    col, mapping, normalize=req.normalize_keys, max_samples=req.max_samples,
                )
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            reports.append(FrequencyColumnReport(
                column=r.column,
                original_rows=r.original_rows,
                anonymized_rows=r.anonymized_rows,
                distinct_original=r.distinct_original,
                distinct_anonymized=r.distinct_anonymized,
                mapped_rows=r.mapped_rows,
                passthrough_rows=r.passthrough_rows,
                ambiguous_rows=r.ambiguous_rows,
                reconciled_rows=r.reconciled_rows,
                missing_rows=r.missing_rows,
                extra_rows=r.extra_rows,
                leaked_rows=r.leaked_rows,
                reconciliation_rate=r.reconciliation_rate,
                leaked_values=r.leaked_values,
                mismatch_samples=r.mismatch_samples,
            ))
    finally:
        cur.close()
        conn.close()
    return reports


@app.post("/frequency-check", response_model=FrequencyResponse, tags=["validation"],
          summary="Key-free validation by value-frequency reconciliation (for tables with no unique key)")
def frequency_check(req: FrequencyRequest):
    """
    Validate columns without needing a row key. Reconciles the frequency of each
    value between the original and anonymized tables through the global mapping:
    if a value occurs N times in the original, its mapped value must occur N
    times in the anonymized table (and the original must not remain -> leak).
    """
    reports = _run_frequency(req)
    overall_rows = sum(c.anonymized_rows for c in reports)
    overall_reconciled = sum(c.reconciled_rows for c in reports)
    overall_leaked = sum(c.leaked_rows for c in reports)
    rate = 0.0 if overall_rows == 0 else round(100.0 * overall_reconciled / overall_rows, 2)
    return FrequencyResponse(
        original_table=req.original_table,
        anonymized_table=req.anonymized_table,
        overall_rows=overall_rows,
        overall_reconciled=overall_reconciled,
        overall_leaked=overall_leaked,
        overall_reconciliation_rate=rate,
        columns=reports,
    )


@app.post("/frequency-check.csv", tags=["validation"],
          summary="Frequency reconciliation as a downloadable CSV scorecard")
def frequency_check_csv(req: FrequencyRequest):
    """Same as /frequency-check, returned as a downloadable CSV (per-column scorecard)."""
    reports = _run_frequency(req)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Anonymization Frequency Reconciliation"])
    writer.writerow(["Original table", req.original_table])
    writer.writerow(["Anonymized table", req.anonymized_table])
    writer.writerow(["Mapping table", req.mapping_table])
    writer.writerow(["Normalized", req.normalize_keys])
    writer.writerow(["Generated at", datetime.now().isoformat(timespec="seconds")])
    writer.writerow([])
    writer.writerow([
        "column", "original_rows", "anonymized_rows", "distinct_original", "distinct_anonymized",
        "mapped_rows", "passthrough_rows", "ambiguous_rows", "reconciled_rows",
        "missing_rows", "extra_rows", "leaked_rows", "reconciliation_rate_%",
    ])
    for c in reports:
        writer.writerow([
            c.column, c.original_rows, c.anonymized_rows, c.distinct_original, c.distinct_anonymized,
            c.mapped_rows, c.passthrough_rows, c.ambiguous_rows, c.reconciled_rows,
            c.missing_rows, c.extra_rows, c.leaked_rows, c.reconciliation_rate,
        ])

    filename = _csv_filename("anonymization_frequency", req.original_table)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/frequency-defects.csv", tags=["validation"],
          summary="Full value-level defect list from frequency reconciliation (for the fixing team)")
def frequency_defects_csv(req: FrequencyRequest):
    """
    Detailed defect file: every value-level discrepancy per column, no cap.
    defect_type is one of:
      - leak     : an original value that should have been masked is still present
      - missing  : a value expected in the anon table appears fewer times than expected
      - extra    : a value appears more times than expected
      - ambiguous: original value whose normalized key maps to >1 target (unverifiable)
    Rows are ordered leaks first (highest priority), then by column.
    """
    columns = [c.strip() for c in req.columns if c and c.strip()]
    if not columns:
        raise HTTPException(status_code=400, detail="No columns provided.")
    try:
        orig_schema, orig_table = split_schema_table(req.original_table)
        anon_schema, anon_table = split_schema_table(req.anonymized_table)
        mapping_schema, mapping_table_name = split_schema_table(req.mapping_table)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    mapping_table_full = qualified(mapping_schema, mapping_table_name)

    try:
        conn = get_connection(DB_SERVER, DB_DATABASE, DB_USER, DB_PASSWORD, DB_DRIVER)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"DB connection failed: {e}")

    cur = conn.cursor()
    all_defects = []
    try:
        mapping = load_mapping(cur, mapping_table_full, normalize=req.normalize_keys)
        for col in columns:
            try:
                all_defects.extend(frequency_defects(
                    cur, orig_schema, orig_table, anon_schema, anon_table,
                    col, mapping, normalize=req.normalize_keys,
                ))
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
    finally:
        cur.close()
        conn.close()

    # leaks first (highest priority), then missing, extra, ambiguous
    priority = {"leak": 0, "missing": 1, "extra": 2, "ambiguous": 3}
    all_defects.sort(key=lambda d: (priority.get(d["defect_type"], 9), d["column"]))

    buf = io.StringIO()
    fieldnames = ["column", "defect_type", "value", "original_value", "expected_value",
                  "original_count", "expected_count", "actual_count", "delta", "likely_true_leak"]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for d in all_defects:
        writer.writerow(d)
    if not all_defects:
        writer.writerow({"column": "(no defects found)"})

    filename = _csv_filename("anonymization_defects_detail", req.original_table)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
