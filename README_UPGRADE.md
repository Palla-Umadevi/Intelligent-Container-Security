# ContainerGuard UI and Feature Upgrade

This update is based on the project source files supplied in the uploaded ZIP.

## Included improvements

1. White, minimal dashboard with a consistent navy/blue/teal palette and typography hierarchy.
2. Scan-specific findings: use **View findings** from Scan History to see only that scan's records.
3. Remediation details page with a saved recommendation. Older findings are backfilled with a recommendation when retrieved.
4. Live search across title, CVE, package, target, category, description, risk level, score, and remediation.
5. One sorting dropdown: risk score high-to-low, risk score low-to-high, finding name, or newest.
6. Scan comparison: choose two scans in Scan History and compare new, fixed, and recurring findings.
7. Per-scan PDF, CSV, and JSON report downloads.
8. Dashboard analytics: risk distribution and scan activity trend.
9. Recent scan shortcuts and scan timestamps in history.

## Run on Windows

Open PowerShell in the project directory:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

If PowerShell blocks activation, use:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Important risk-assessment note

The scan form no longer asks for the five deployment-context values. The current automatic assessment uses the default demonstration context in `static/js/scan.js`:

- Environment: DEVELOPMENT
- Network: INTERNAL
- Criticality: MEDIUM
- Data sensitivity: INTERNAL
- Exploitability: UNKNOWN

These are assumptions for a demonstration, not facts discovered by Trivy. Change them to match the actual deployment before using risk scores in experiments or the conference paper. The environment value must be one of DEVELOPMENT, TESTING, or PRODUCTION.

## Existing database

The application calls `db.create_all()` and does not delete the SQLite database. Keep your existing `instance/container_security.db` file in your working project. This upgrade does not require a destructive database reset.

## Verification note

Python source files were syntax-compiled during preparation. The runtime API tests could not be run in this preparation environment because Flask and the project's Python dependencies are not installed here. Run the project locally in its existing `.venv` and test the scan, history, comparison, and report flows.


## Authentication and public pages

This upgraded version adds:
- Public landing page at `/`
- Account registration at `/signup`
- Login at `/login`
- Authenticated dashboard at `/dashboard`
- Logout using a POST request
- Protected workspace pages and scan/risk APIs
- SQLite `users` table with Werkzeug password hashing

The existing `scans`, `findings`, and `risk_assessments` tables are retained.
`db.create_all()` creates the new `users` table automatically when the app starts;
it does not delete existing scan records.

### Run locally

Activate the existing virtual environment, install requirements if needed, then run:

```powershell
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000/`, choose **Get started**, create an account, and sign in.
For deployment, set a strong random `SECRET_KEY` environment variable. Do not use the
development fallback secret in a public deployment.
