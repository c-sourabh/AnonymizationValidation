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
- `POST /validate` - simple pass/fail validation per column.
- `POST /matrix` - detailed correctness matrix per column.
- `POST /matrix.csv` - downloadable matrix scorecard CSV.
- `POST /matrix/defects.csv` - downloadable CSV of `mapped_wrong` and `leak_unchanged` rows.
- `POST /rows` - list row-level results for one column, optionally filtered by category.
- `POST /rows.csv` - downloadable row-level CSV.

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

## Troubleshooting

- If the API starts but `/db-check` fails, verify server, database, username, password, firewall access, and the installed ODBC driver name.
- If validation returns no rows, confirm the key column values match between the original and anonymized tables.
- If many rows are `changed_unmapped`, check whether `obi.mapping_xref` is missing source values or whether normalized matching should be enabled.
- If `pyodbc` cannot find the driver, install Microsoft ODBC Driver 18 for SQL Server and keep `DB_DRIVER` / `--driver` set to `ODBC Driver 18 for SQL Server`.
