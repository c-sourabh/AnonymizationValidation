# Anonymization Validation

Small Python utility for checking whether anonymized SQL Server table values match the expected values in a mapping table, usually `obi.mapping_xref`.

The project can be run in two ways:

- `validate_anonymization.py`: command-line validation with a console summary and failure CSV.
- `validate_anonymization_api.py`: FastAPI wrapper with Swagger UI, JSON responses, and downloadable CSV reports.

## What It Validates

For each selected column, the tool joins:

- the original table,
- the anonymized table,
- the mapping table containing `originalvalue` and `anonymizedvalue`.

Rows are matched between the original and anonymized tables by a key column that must exist in both tables. A value passes when the anonymized value equals the expected `anonymizedvalue` from the mapping table.

The API also supports a correctness matrix that classifies rows into these buckets:

- `verified_correct`: mapped value matches the anonymized value.
- `mapped_wrong`: mapping exists, but the anonymized value does not match it.
- `leak_unchanged`: mapping exists, but the anonymized value was left unchanged.
- `changed_unmapped`: no mapping exists, but the value changed.
- `unchanged_unmapped`: no mapping exists, and the value stayed the same.
- `both_null`: original and anonymized values are both null.

## Files

- `validate_anonymization.py` - core validation logic and CLI entry point.
- `validate_anonymization_api.py` - FastAPI API that reuses the CLI validation logic.
- `check_mapping_format.py` - quick helper for inspecting how sample values map after normalization.
- `.env` - local database settings for the API.
- `.gitignore` - keeps local credentials and generated Python cache files out of Git.
- `matrix_report.csv` - example matrix CSV output.
- `defects_report.csv` - example defects CSV output.
- `nameEN_changed_unmapped.csv` - example row-level CSV output.
- `ts_mstr_EmployeeName_defects.csv` - example frequency defect list (keyless table).

## Requirements

- Python 3.10 or newer.
- Microsoft ODBC Driver 18 for SQL Server.
- Network access to the Azure SQL Server / SQL Server database.
- Python packages:
  - `pyodbc`
  - `fastapi`
  - `uvicorn`
  - `pydantic`

Install the Python packages:

```powershell
py -m pip install pyodbc fastapi uvicorn pydantic
```

If `py` is not available, use:

```powershell
python -m pip install pyodbc fastapi uvicorn pydantic
```

## Database Setup

The validation expects:

1. An original source table, for example `obi.emp_mstr`.
2. An anonymized table, for example `obi.emp_mstr_anonymized`.
3. A row-matching key column present in both tables, for example `EmployeeId`.
4. A mapping table, defaulting to `obi.mapping_xref`, with these columns:

```text
originalvalue
anonymizedvalue
```

Table and column names are validated before being used in dynamic SQL.

## Run the API

First, confirm the database settings in `.env`:

```text
DB_SERVER=your-server.database.windows.net
DB_DATABASE=your-database
DB_USER=your-sql-user
DB_PASSWORD=your-sql-password
DB_DRIVER=ODBC Driver 18 for SQL Server
```

The API loads `.env` automatically when it starts. The `.env` file is ignored by Git because it contains local credentials.

Then start the API:

```powershell
py -m uvicorn validate_anonymization_api:app --reload --port 8000
```

Open Swagger UI:

```text
http://127.0.0.1:8000/docs
```

Useful endpoints:

- `GET /health` - confirms the API is running.
- `GET /db-check` - confirms the configured database credentials can connect.
- `POST /key-check` - test candidate columns (single or composite) for uniqueness.
- `POST /validate` - simple pass/fail validation per column (needs a unique key).
- `POST /matrix` - detailed correctness matrix per column (needs a unique key).
- `POST /matrix.csv` - downloadable matrix scorecard CSV.
- `POST /matrix/defects.csv` - downloadable CSV of `mapped_wrong` and `leak_unchanged` rows.
- `POST /rows` - list row-level results for one column, optionally filtered by category.
- `POST /rows.csv` - downloadable row-level CSV.
- `POST /frequency-check` - **key-free** validation for tables with no unique key.
- `POST /frequency-check.csv` - downloadable frequency scorecard CSV.
- `POST /frequency-defects.csv` - **full value-level defect list** for the fixing team.

Example `/matrix` request:

```json
{
  "original_table": "obi.emp_mstr",
  "anonymized_table": "obi.emp_mstr_anonymized",
  "key_column": "EmployeeId",
  "columns": ["Email", "NameEN", "LegalEntity", "Department"],
  "mapping_table": "obi.mapping_xref",
  "max_sample_rows_kept": 50,
  "normalize_keys": false
}
```

Use `"normalize_keys": true` when the anonymization process strips bracketed text, accents, or special characters before lookup and you want validation to match that same behavior.

## Run the CLI

The CLI can take connection details from environment variables:

```powershell
$env:AZURE_SQL_SERVER = "your-server.database.windows.net"
$env:AZURE_SQL_DATABASE = "your-database"
$env:AZURE_SQL_USER = "your-sql-user"
$env:AZURE_SQL_PASSWORD = "your-sql-password"
```

Then run validation:

```powershell
py validate_anonymization.py `
  --original-table obi.emp_mstr `
  --anonymized-table obi.emp_mstr_anonymized `
  --key-column EmployeeId `
  --columns Email,NameEN,LegalEntity,Department `
  --mapping-table obi.mapping_xref `
  --output-dir .
```

You can also pass credentials as flags:

```powershell
py validate_anonymization.py `
  --server your-server.database.windows.net `
  --database your-database `
  --user your-sql-user `
  --password your-sql-password `
  --original-table obi.emp_mstr `
  --anonymized-table obi.emp_mstr_anonymized `
  --key-column EmployeeId `
  --columns Email,NameEN
```

The CLI prints a summary and writes a timestamped CSV like:

```text
anonymization_failures_<table>_<YYYYMMDD_HHMMSS>.csv
```

## Reports

### CLI Failure CSV

The CLI failure report includes:

- `column`
- `key`
- `original_value`
- `anonymized_value`
- `expected_value`
- `status`

Common statuses:

- `FAIL_NO_MAPPING`: the original value has no mapping entry.
- `FAIL_MISMATCH`: the anonymized value does not equal the mapped expected value.

### Matrix CSV

The matrix report gives per-column counts and rates, including:

- total rows
- non-null values
- verified correct rows
- wrong mapped rows
- leak count
- mapping coverage rate
- verified correct rate
- anonymization rate

### Defects CSV

The defects report focuses on the highest-risk rows:

- `mapped_wrong`
- `leak_unchanged`

These rows either anonymized to the wrong value or failed to mask a value that had a mapping.

## The Key Column and `/key-check`

`/validate` and `/matrix` match each original row to its anonymized counterpart
with an `INNER JOIN` on a **`key_column`**. That column must be:

- **unique per row**, and
- **identical in both tables** (not changed by anonymization).

If the key is **not unique**, the join fans out. Example: an employee with 383
timesheet rows joins 383 x 383 = 146,689 times, so a ~1M-row table can report
~700M "rows" and every count becomes meaningless. Always confirm the key first.

`POST /key-check` tests one or more candidate keys (each candidate is a list of
columns, so composite keys are supported):

```json
{
  "table": "obi.ts_mstr",
  "candidates": [
    ["SourceId"],
    ["TimesheetNumber"],
    ["EmployeeID", "TsDate", "ProjectId", "CategoryId", "TimesheetNumber", "LineNumber", "TsType"]
  ]
}
```

For each candidate it returns `distinct_rows`, `null_rows`, and `is_unique`
(true only when `distinct_rows == total_rows` and `null_rows == 0`). If nothing is
unique, use frequency reconciliation instead.

## Key-Free Validation (Frequency Reconciliation)

Some tables (for example `obi.ts_mstr`) have **no unique key** - not even a
composite - so row-by-row matching is impossible. For a **global, deterministic**
mapping (a given value always maps to the same replacement), you do not need to
match rows: you can compare **value frequencies**.

Core idea:

> If `CHEN KHANG OOI` appears 383 times in the original and maps to
> `Bella Thompson`, then `Bella Thompson` must appear 383 times in the anonymized
> table, and `CHEN KHANG OOI` must appear 0 times (otherwise it is a leak).

Algorithm:

1. Count each value in the original table (`GROUP BY`).
2. Count each value in the anonymized table (`GROUP BY`).
3. Load the (optionally normalized) mapping.
4. Build the expected anonymized distribution: each original value's count is
   added to its mapped value (or to itself if unmapped / pass-through; set aside
   as *ambiguous* if it maps to more than one target).
5. Reconcile: `reconciled += min(expected_count, actual_count)` per value.
6. Leak check: any original value that should have changed but is still present.

This needs no key, is immune to fan-out, and scales to millions of rows because it
works on distinct values and counts.

Example `/frequency-check` request:

```json
{
  "original_table": "obi.ts_mstr",
  "anonymized_table": "obi.ts_mstr_anonymized",
  "columns": ["EmployeeName", "ApproverEmployeeName"],
  "mapping_table": "obi.mapping_xref",
  "normalize_keys": true,
  "max_samples": 50
}
```

### Frequency response fields

| Field | How it is computed | Meaning |
|---|---|---|
| `original_rows` | sum of original counts | rows in the original table |
| `anonymized_rows` | sum of anon counts | rows in the anonymized table |
| `distinct_original` / `distinct_anonymized` | distinct value counts | - |
| `mapped_rows` | original rows whose value is in the mapping | covered by the mapping |
| `passthrough_rows` | original rows with no mapping | expected unchanged |
| `ambiguous_rows` | original rows whose normalized key maps to >1 target | cannot be verified |
| `reconciled_rows` | sum of `min(expected, actual)` per value | rows whose counts line up |
| `missing_rows` | sum of `(expected - actual)` where short | expected values under-represented |
| `extra_rows` | sum of `(actual - expected)` where over | anon values beyond expectation |
| `leaked_rows` | original should-be-masked values still present | the privacy signal |
| `reconciliation_rate` | `reconciled_rows / max(original_rows, anonymized_rows)` | headline percentage |

Sanity check: `mapped_rows + passthrough_rows + ambiguous_rows = original_rows`.

**Read `reconciliation_rate` as a conservative lower bound.** Two things deflate
it without being anonymization failures:

1. **Stale `mapping_xref`.** If the anonymized table has transforms the mapping
   does not record (e.g. inserted middle names `Veda Goyal -> Veda Eesha Goyal`, or
   numeric suffixes `Ying He2`), then expected != actual, inflating
   `missing`/`extra`. That is a mapping problem, not bad data.
2. **Aggressive normalization** can over-collapse genuinely different people who
   share a romanized name, inflating `ambiguous`.

The directly trustworthy signal is `leaked_rows`.

## Frequency Defects File (`/frequency-defects.csv`)

`POST /frequency-defects.csv` returns **every** value-level defect (no cap), sorted
with leaks first. Columns:

| Column | Meaning |
|---|---|
| `column` | which column |
| `defect_type` | `leak` / `missing` / `extra` / `ambiguous` |
| `value` | the value in question |
| `original_value` | (leaks) the original value still present |
| `expected_value` | what the mapping says it should be |
| `original_count` | (leaks) how often the value appears in the original |
| `expected_count` | how many rows should have this value |
| `actual_count` | how many actually do |
| `delta` | `actual - expected` |
| `likely_true_leak` | (leaks) `True` when `actual_count` is close to `original_count` |

Defect type priority:

- `leak` - original value still present. The real, must-fix privacy defect.
- `missing` / `extra` - count mismatches; usually mapping staleness, not bad data.
- `ambiguous` - normalized name maps to more than one target; cannot auto-verify.

### Which defects to actually fix

For a keyless table, the shareable must-fix list is:

> `defect_type = leak` **and** `likely_true_leak = True`

Confidence tiers within the leaks (from `original_count` vs `actual_count`):

- **Exact match** (`actual` approximately equals `original`): strongest - those
  rows were never masked.
- **Partial** (`actual < original`): some rows slipped through.
- **`likely_true_leak = False`** (`actual` much greater than `original`): the
  anonymizer reused that name as a fake value; not a leak.

Without a unique key, leaks are **high-confidence candidates, not proof** - a name
can be both a real original and a generated fake name, so confirm against source.

## Choosing the Right Check

| Situation | Use |
|---|---|
| Table has a unique key | `/key-check` to confirm, then `/matrix` (with `normalize_keys: true`) |
| Table has no unique key | `/frequency-check`, then `/frequency-defects.csv` |
| Not sure if a key is unique | `/key-check` first - never trust a run on a non-unique key |

## Troubleshooting

- If the API starts but `/db-check` fails, verify server, database, username, password, firewall access, and the installed ODBC driver name.
- If totals look far larger than the real row count (for example ~700M on a ~1M-row table), the `key_column` is **not unique** and the join is fanning out. Run `/key-check`; if nothing is unique, switch to `/frequency-check`.
- If a large query times out (`Communication link failure` / `10060`), it is usually a non-unique key causing a massive join. Fix the key or use `/frequency-check`.
- If validation returns no rows, confirm the key column values match between the original and anonymized tables.
- If many rows are `changed_unmapped`, check whether `obi.mapping_xref` is missing source values or whether normalized matching should be enabled.
- If `pyodbc` cannot find the driver, install Microsoft ODBC Driver 18 for SQL Server and keep `DB_DRIVER` / `--driver` set to `ODBC Driver 18 for SQL Server`.
