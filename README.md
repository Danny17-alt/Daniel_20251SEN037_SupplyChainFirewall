![pkgShield: not every package is a good guest. Oracle PL/SQL scores every dependency request and keeps the evidence.](assets/banner.png)

# pkgShield: Open-Source Supply Chain Package Firewall in Oracle PL/SQL

**Student:** Ishimwe Semuhungu Daniel | **ID:** 20251SEN037
**Group:** tue | **PDB:** `tue_20251sen037_daniel_pkg_db`  
**Course:** INSY 8311 Database Development with PL/SQL | **Instructor:** Eric Maniraguha

## Problem statement
Developers add packages with `npm install` or `pip install` without checking them. Attackers use typosquatted names and vulnerable or malicious versions. Teams need a check when a dependency is requested, and a record of each attempt.

## Objectives
**Main:** an Oracle PL/SQL gate that scores each requested dependency and records the decision.

1. Load real advisory data into 3NF tables.
2. Score each request and return APPROVED, REVIEW or BLOCKED.
3. Enforce a weekday and holiday change rule with triggers.
4. Keep audit records of denied attempts, even after rollback.
5. Raise alerts automatically on a schedule.

## Data source
[GitHub Advisory Database](https://github.com/github/advisory-database), reviewed advisories January to March 2024, licence CC BY 4.0. 938 JSON files, 2.86 MB. Details: [data/dataset_card.md](data/dataset_card.md). Projects, requests and decisions are **synthetic, declared**.

## Phase I — Business Process Modeling

- **Process Name:** Dependency Request Evaluation and Security Gate
- **Description:** A security gate workflow modeled for open-source package intake. When a developer adds an external library to a project deployment manifest, an Oracle PL/SQL trigger evaluates the package against blacklists, known vulnerability advisories (OSV/GitHub Advisory Database), typosquatting patterns, and maintainer trust metrics. It assigns a risk score (0–100) to either approve the request or immediately block it, recording an autonomous audit trail and raising security alerts for review.
- **Modeling Tool:** diagrams.net (draw.io)
- **Diagram Type:** UML Activity Diagram with Swimlanes
- **Published Diagram Link:** `https://viewer.diagrams.net/?tags=%7B%7D&lightbox=1&highlight=0000ff&edit=_blank&layers=1&link-icons=1&tooltip-icons=1&nav=1&dark=auto#G1XCR7gtwiegES7D0YpWzX1oAf_1DurWEY`
- **Diagram PDF:** `docs/business_process/business_process_diagram.pdf`
- **Explanation Document:** [business_process_explanation.pdf](docs/business_process/business_process_explanation.pdf) 

## Phase II - Database design
![ERD](docs/design/erd.png)

[Normalization](docs/design/normalization.md) | [Data dictionary](docs/design/data_dictionary.md)

## How to run (in order)
Replace `<your_password>` in the setup scripts first.

1. **Phase III** (SYSDBA): `database/setup/01` to `06`.
2. **Phase IV** (`daniel_admin`): copy the raw files into the container (commands are in the header of `database/dml/05_staging_load.sql`), then run `database/ddl/01`, `02`, `03`, `04`, then `database/dml/05`, `06`, `07`.
3. **Phase V:** `plsql/functions/01-03`, `plsql/packages/04`, then `tests/01_phase5_tests.sql`.
4. **Phase VI:** `plsql/procedures/01`, `plsql/triggers/01`, `02`, then `tests/02_phase6_rule.sql`, `tests/03_security.sql`, `queries/01_audit_log_queries.sql`, `trace/trace.sql`.
5. **Phase VII:** `innovation/01_alert_job.sql`, then follow [innovation/README.md](innovation/README.md).

Load data before creating the triggers: they block changes on weekdays.

## PL/SQL, triggers and security
- **Functions:** `fn_get_package_id`, `fn_is_typosquat`, `fn_risk_score`.
- **Package:** `pkg_shield` (submit, evaluate, batch evaluate with explicit cursor, `BULK COLLECT` and `SAVEPOINT`; private `fn_verdict`).
- **Analytics:** `RANK`, `LAG`, running `COUNT`. Design answers: [plsql/README.md](plsql/README.md).
- **Triggers:** simple triggers on `build_project` and `decision`, compound trigger on `manifest_request`.
- **Rule:** no changes Monday to Friday or on stored holidays.
- **Audit:** `audit_log`, written by an autonomous transaction.
- **Access:** `role_developer` can only connect and execute.
- **SQL injection:** bind variable plus an allow-list for the sort column.
- Report: [docs/phase6_report.pdf](docs/phase6_report.pdf) | Results: [tests/results.md](tests/results.md)

## Innovation
A scheduler job writes alerts, and a web page calls the PL/SQL package live. See [innovation/](innovation/).

## Data pipeline
![Data pipeline](docs/pipeline/data_pipeline.png)

## Results
938 advisories and 659 packages loaded. 360 synthetic requests; of the 249 pre-decided ones, 140 were BLOCKED, and the job raised 140 alerts.

## Challenges and how they were solved
| Challenge | Solution |
|---|---|
| 278 advisories list the same package twice | Each affected entry is numbered by its position |
| 51 withdrawn advisories | Kept, but ignored when scoring |
| Few exact versions; most entries are ranges | Block exact matches, send other versions to REVIEW |
| Some names differ only by letter case | Lookup stays exact to avoid two matches |
| Weekday rule would stop the scheduler job | The job only reads protected tables and writes to `security_alert` |
| Oracle XE installer refused Windows Home | Used Oracle XE in Docker |

## Future work
- Compare version ranges properly, so patched versions are approved automatically.
- Refresh advisories regularly, so new threats are covered.
- Give the web page its own least-privilege account.
- Move scores and thresholds to a configuration table.

APPROVED means no known advisory in this data. It does not prove a package is safe.

## References
GitHub. (n.d.). *GitHub Advisory Database* [Data set]. https://github.com/github/advisory-database

Google. (n.d.). *Data sources*. OSV.dev documentation. https://google.github.io/osv.dev/data

Ohm, M., Plate, H., Sykosch, A., & Meier, M. (2020). *Backstabber's knife collection: A review of open source software supply chain attacks* (arXiv:2005.09535). arXiv. https://arxiv.org/abs/2005.09535

Oracle. (n.d.). *Autonomous transactions*. In *Oracle Database PL/SQL language reference, 19c*. https://docs.oracle.com/en/database/oracle/oracle-database/19/lnpls/autonomous-transactions.html

Full list: [docs/research/research_log.md](docs/research/research_log.md).
