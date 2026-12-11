-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : queries/phase4_test_queries.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
SET ECHO ON
SET LINESIZE 220
SET PAGESIZE 100
COLUMN package_name FORMAT A40
COLUMN cve_ids FORMAT A30
COLUMN version_events FORMAT A40
COLUMN requested_name FORMAT A30

PROMPT === View 1: vw_advisory_package_report (reporting join)
SELECT ghsa_id, cve_ids, severity_label, ecosystem, package_name, version_events
FROM   vw_advisory_package_report
WHERE  ecosystem IN ('npm', 'PyPI') AND advisory_status = 'ACTIVE'
ORDER  BY published_on DESC
FETCH FIRST 10 ROWS ONLY;

PROMPT === View 2: vw_severity_by_ecosystem (GROUP BY summary)
SELECT * FROM vw_severity_by_ecosystem ORDER BY ecosystem, severity_label;

PROMPT === View 3: vw_firewall_feed (READ ONLY) - riskiest packages
SELECT ecosystem, package_name, active_advisories, worst_severity_rank
FROM   vw_firewall_feed
ORDER  BY worst_severity_rank DESC, active_advisories DESC
FETCH FIRST 10 ROWS ONLY;

PROMPT === View 4: vw_active_project (CHECK OPTION)
SELECT project_code, project_name, team_label FROM vw_active_project ORDER BY project_code;

PROMPT === View 5: vw_request_latest_decision
SELECT verdict, COUNT(*) AS requests FROM vw_request_latest_decision GROUP BY verdict;

SELECT request_id, project_code, ecosystem, requested_name, requested_version, verdict
FROM   vw_request_latest_decision
WHERE  verdict = 'PENDING'
ORDER  BY requested_at
FETCH FIRST 10 ROWS ONLY;

PROMPT ======================================================
PROMPT INDEX PLAN: before vs after (Task 5)
PROMPT Query = the gate's case-insensitive package lookup.
PROMPT INVISIBLE index = optimizer ignores it -> plays "before".
PROMPT ======================================================
ALTER INDEX idx_software_package_lower_name INVISIBLE;

EXPLAIN PLAN SET STATEMENT_ID = 'before' FOR
SELECT package_id FROM software_package
WHERE  ecosystem = 'PyPI' AND LOWER(package_name) = 'django';
SELECT * FROM TABLE(DBMS_XPLAN.DISPLAY(NULL, 'before', 'BASIC +ROWS +COST'));

ALTER INDEX idx_software_package_lower_name VISIBLE;

EXPLAIN PLAN SET STATEMENT_ID = 'after' FOR
SELECT package_id FROM software_package
WHERE  ecosystem = 'PyPI' AND LOWER(package_name) = 'django';
SELECT * FROM TABLE(DBMS_XPLAN.DISPLAY(NULL, 'after', 'BASIC +ROWS +COST'));
-- Expect: before = TABLE ACCESS FULL, after = INDEX RANGE SCAN on
-- IDX_SOFTWARE_PACKAGE_LOWER_NAME. Real data has "Django" (capital D):
-- the function-based index still finds it.
