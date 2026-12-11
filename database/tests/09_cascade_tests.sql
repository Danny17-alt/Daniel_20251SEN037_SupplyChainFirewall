-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/tests/09_cascade_tests.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
-- Shows each delete rule in action, then ROLLBACK so real data stays.
--
-- Key updates (Oracle has no ON UPDATE CASCADE):
--   Primary keys here never change. Real data uses the GHSA id, which
--   GitHub never reuses or renames; other tables use identity numbers
--   with no business meaning. If a key ever had to change, we would
--   insert the parent with the new key, repoint the children with
--   UPDATE in the same transaction, then delete the old parent.
-- =====================================================================
SET ECHO ON
SET LINESIZE 200
SET SERVEROUTPUT ON
SET VERIFY OFF
WHENEVER SQLERROR CONTINUE

-- Test subject: the advisory matched by the most decisions.
COLUMN ghsa FORMAT A22 NEW_VALUE v_ghsa
SELECT matched_ghsa_id AS ghsa
FROM   decision
WHERE  matched_ghsa_id IS NOT NULL
GROUP  BY matched_ghsa_id
ORDER  BY COUNT(*) DESC, matched_ghsa_id
FETCH FIRST 1 ROW ONLY;

PROMPT ======================================================
PROMPT RULE 1 ON DELETE CASCADE  +  RULE 2 ON DELETE SET NULL
PROMPT Delete advisory &v_ghsa
PROMPT ======================================================
PROMPT Before:
SELECT (SELECT COUNT(*) FROM advisory_alias     WHERE ghsa_id = '&v_ghsa') AS aliases,
       (SELECT COUNT(*) FROM advisory_reference WHERE ghsa_id = '&v_ghsa') AS refs,
       (SELECT COUNT(*) FROM affected           WHERE ghsa_id = '&v_ghsa') AS affected_rows,
       (SELECT COUNT(*) FROM affected_event e JOIN affected f ON f.affected_id = e.affected_id
         WHERE f.ghsa_id = '&v_ghsa')                                      AS events,
       (SELECT COUNT(*) FROM decision WHERE matched_ghsa_id = '&v_ghsa')  AS decisions_matched
FROM   dual;

SAVEPOINT before_delete;
DELETE FROM advisory WHERE ghsa_id = '&v_ghsa';

PROMPT After (children = 0 by CASCADE; decisions still exist but matched_ghsa_id is NULL):
SELECT (SELECT COUNT(*) FROM advisory_alias     WHERE ghsa_id = '&v_ghsa') AS aliases,
       (SELECT COUNT(*) FROM advisory_reference WHERE ghsa_id = '&v_ghsa') AS refs,
       (SELECT COUNT(*) FROM affected           WHERE ghsa_id = '&v_ghsa') AS affected_rows,
       (SELECT COUNT(*) FROM decision WHERE matched_ghsa_id = '&v_ghsa')  AS decisions_matched,
       (SELECT COUNT(*) FROM decision WHERE matched_ghsa_id IS NULL
                                        AND reason LIKE '%&v_ghsa%')      AS decisions_now_null
FROM   dual;
ROLLBACK TO before_delete;

PROMPT ======================================================
PROMPT RULE 3 NO ACTION: delete a package that an advisory names
PROMPT Expect ORA-02292 (fk_affected_software_package)
PROMPT ======================================================
DELETE FROM software_package
WHERE  package_id = (SELECT MIN(package_id) FROM affected);
ROLLBACK;

PROMPT ======================================================
PROMPT RULE 3 NO ACTION: delete a request that has a decision
PROMPT Expect ORA-02292 (fk_decision_manifest_request)
PROMPT ======================================================
DELETE FROM manifest_request
WHERE  request_id = (SELECT MIN(request_id) FROM decision);
ROLLBACK;

PROMPT ======================================================
PROMPT RULE 2 SET NULL on software_package -> manifest_request
PROMPT Catalog packages are all protected by AFFECTED (NO ACTION), so we
PROMPT add a temporary package nobody's advisory names, request it, delete it.
PROMPT ======================================================
INSERT INTO software_package (package_id, ecosystem, package_name)
VALUES (999999, 'npm', 'pkgshield-demo-lib');
INSERT INTO manifest_request (request_id, project_id, package_id, ecosystem,
                              requested_name, requested_version, requested_by)
VALUES (999999, 1, 999999, 'npm', 'pkgshield-demo-lib', '1.0.0', 'dev01');
SELECT request_id, package_id, requested_name FROM manifest_request WHERE request_id = 999999;
DELETE FROM software_package WHERE package_id = 999999;
PROMPT After delete: request kept, package_id now NULL
SELECT request_id, package_id, requested_name FROM manifest_request WHERE request_id = 999999;
ROLLBACK;

PROMPT ======================================================
PROMPT RULE 1 CASCADE on build_project -> manifest_request
PROMPT Temporary project with one request and no decision.
PROMPT ======================================================
INSERT INTO build_project (project_id, project_code, project_name, team_label)
VALUES (999999, 'PRJ-997', 'Cascade demo', 'team-demo');
INSERT INTO manifest_request (request_id, project_id, ecosystem, requested_name,
                              requested_version, requested_by)
VALUES (999998, 999999, 'PyPI', 'demo-package', '0.1.0', 'dev02');
SELECT COUNT(*) AS requests_before FROM manifest_request WHERE project_id = 999999;
DELETE FROM build_project WHERE project_id = 999999;
SELECT COUNT(*) AS requests_after FROM manifest_request WHERE project_id = 999999;
ROLLBACK;

PROMPT ======================================================
PROMPT Chain effect: CASCADE stopped by a NO ACTION grandchild.
PROMPT Project 1 has requests WITH decisions -> expect ORA-02292
PROMPT ======================================================
DELETE FROM build_project WHERE project_id = 1;
ROLLBACK;
