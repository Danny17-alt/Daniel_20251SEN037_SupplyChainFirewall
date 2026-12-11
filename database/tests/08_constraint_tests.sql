-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/tests/08_constraint_tests.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
-- Each test MUST fail. The Oracle error is the proof the constraint works.
-- Nothing is committed: every test ends with ROLLBACK.
-- =====================================================================
SET ECHO ON
SET LINESIZE 200
WHENEVER SQLERROR CONTINUE

PROMPT === T1 PRIMARY KEY: duplicate ghsa_id -> expect ORA-00001 (pk_advisory)
INSERT INTO advisory (ghsa_id, schema_version, summary, details, severity_label,
                      published_at, modified_at, github_reviewed_at)
SELECT ghsa_id, schema_version, summary, details, severity_label,
       published_at, modified_at, github_reviewed_at
FROM   advisory FETCH FIRST 1 ROW ONLY;
ROLLBACK;

PROMPT === T2 FOREIGN KEY: alias for a missing advisory -> expect ORA-02291 (fk_advisory_alias_advisory)
INSERT INTO advisory_alias (ghsa_id, alias) VALUES ('GHSA-zzzz-zzzz-zzzz', 'CVE-2099-0001');
ROLLBACK;

PROMPT === T3 NOT NULL: request without a name -> expect ORA-01400
INSERT INTO manifest_request (project_id, ecosystem, requested_name, requested_version, requested_by)
VALUES (1, 'npm', NULL, '1.0.0', 'dev01');
ROLLBACK;

PROMPT === T4 UNIQUE: same package twice in one ecosystem -> expect ORA-00001 (uq_software_package_ecosystem_name)
INSERT INTO software_package (ecosystem, package_name)
SELECT ecosystem, package_name FROM software_package FETCH FIRST 1 ROW ONLY;
ROLLBACK;

PROMPT === T5 CHECK: unknown severity -> expect ORA-02290 (ck_advisory_severity_label)
UPDATE advisory SET severity_label = 'EXTREME'
WHERE  ghsa_id = (SELECT MIN(ghsa_id) FROM advisory);
ROLLBACK;

PROMPT === T6 CHECK: risk score above 100 -> expect ORA-02290 (ck_decision_risk_score)
UPDATE decision SET risk_score = 150
WHERE  decision_id = (SELECT MIN(decision_id) FROM decision);
ROLLBACK;

PROMPT === T7 CHECK (project rule): BLOCKED with no reason -> expect ORA-02290 (ck_decision_reason)
UPDATE decision SET reason = NULL
WHERE  decision_id = (SELECT MIN(decision_id) FROM decision WHERE verdict = 'BLOCKED');
ROLLBACK;

PROMPT === T8 CHECK (project rule): modified before published -> expect ORA-02290 (ck_advisory_modified_at)
UPDATE advisory SET modified_at = published_at - INTERVAL '1' DAY
WHERE  ghsa_id = (SELECT MIN(ghsa_id) FROM advisory);
ROLLBACK;

PROMPT === T9 CHECK OPTION view: inactive project through vw_active_project -> expect ORA-01402
INSERT INTO vw_active_project (project_code, project_name, team_label, is_active)
VALUES ('PRJ-999', 'Should fail', 'team-x', 'N');
ROLLBACK;

PROMPT === T10 READ ONLY view: write through vw_firewall_feed -> expect ORA-42399
DELETE FROM vw_firewall_feed WHERE ROWNUM = 1;
ROLLBACK;

PROMPT === T11 DEFAULT works (this one SUCCEEDS): is_active and created_on filled by Oracle
INSERT INTO build_project (project_code, project_name, team_label)
VALUES ('PRJ-998', 'Default demo', 'team-z');
SELECT project_code, is_active, created_on FROM build_project WHERE project_code = 'PRJ-998';
ROLLBACK;

PROMPT === Constraint status (all must be ENABLED + VALIDATED)
COLUMN constraint_name FORMAT A40
COLUMN table_name FORMAT A20
SELECT table_name, constraint_name, constraint_type, status, validated
FROM   user_constraints
WHERE  table_name NOT LIKE 'STG%' AND table_name NOT LIKE 'BIN$%'
ORDER  BY table_name, constraint_type, constraint_name;

SELECT status, validated, COUNT(*) AS constraints
FROM   user_constraints
WHERE  table_name NOT LIKE 'STG%' AND table_name NOT LIKE 'BIN$%'
GROUP  BY status, validated;
