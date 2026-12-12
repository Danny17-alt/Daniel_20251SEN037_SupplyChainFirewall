# Innovation: scheduled alerts and a web page

**Option:** Smart automation (named in Phase 0), plus a small user interface so the result can be seen live.

## What it does
- `01_alert_job.sql`: `DBMS_SCHEDULER` job `JOB_RAISE_ALERTS` runs every minute and copies new `BLOCKED` decisions into `security_alert`.
- `app.py` + `index.html`: a page that calls `pkg_shield.submit_request` and `evaluate_request`, and shows decisions, audit log and alerts.

## Tools
Oracle XE 21 (Docker `gvenzl/oracle-xe:21`), Python 3 with `python-oracledb` (thin mode), HTML/CSS/JavaScript.

## Connect and run
```powershell
docker start oracle-xe
pip install oracledb
$env:PKG_PW = "<my_password>"
python innovation/app.py
```
Open http://localhost:8000. Connection: `localhost:1521/tue_20251sen037_daniel_pkg_db`, user `daniel_admin`.

Run `01_alert_job.sql` once, as `daniel_admin`, after Phase VI.

## Security
- Rules stay in PL/SQL; the page cannot bypass the triggers. A weekday insert from the page is denied and logged.
- Values are passed as bind variables. The password comes from an environment variable.
- The server listens on 127.0.0.1 only.
- The "Pretend today is Monday" box uses the test override `pkg_rules.g_test_date`, for demonstration only.
- Limitation: it connects as the schema owner. A real deployment needs a least-privilege account.

## Screenshots
See `screenshots/`.
