-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/tests/10_validation.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
SET ECHO ON
SET LINESIZE 200
SET PAGESIZE 100

PROMPT === 1. Row counts: staging vs final table, with the difference
COLUMN tbl FORMAT A20
COLUMN note FORMAT A55
SELECT 'advisory' AS tbl,
       (SELECT COUNT(*) FROM stg_advisory)  AS staged,
       (SELECT COUNT(*) FROM advisory)      AS loaded,
       'equal: 0 rejected by cleaning' AS note FROM dual UNION ALL
SELECT 'advisory_alias', (SELECT COUNT(*) FROM stg_alias), (SELECT COUNT(*) FROM advisory_alias),
       'equal' FROM dual UNION ALL
SELECT 'advisory_severity', (SELECT COUNT(*) FROM stg_severity), (SELECT COUNT(*) FROM advisory_severity),
       'equal' FROM dual UNION ALL
SELECT 'advisory_cwe', (SELECT COUNT(*) FROM stg_cwe), (SELECT COUNT(*) FROM advisory_cwe),
       'equal' FROM dual UNION ALL
SELECT 'advisory_reference', 5290, (SELECT COUNT(*) FROM advisory_reference),
       '12 non-HTTP PACKAGE refs removed in 06_clean' FROM dual UNION ALL
SELECT 'software_package', (SELECT COUNT(*) FROM stg_affected), (SELECT COUNT(*) FROM software_package),
       '1733 entries -> distinct (ecosystem, name)' FROM dual UNION ALL
SELECT 'affected', (SELECT COUNT(*) FROM stg_affected), (SELECT COUNT(*) FROM affected),
       'equal' FROM dual UNION ALL
SELECT 'affected_event', (SELECT COUNT(*) FROM stg_event), (SELECT COUNT(*) FROM affected_event),
       'equal' FROM dual UNION ALL
SELECT 'affected_version', (SELECT COUNT(*) FROM stg_version), (SELECT COUNT(*) FROM affected_version),
       'equal' FROM dual;

PROMPT === 2. Cleaning log (Task 8 evidence)
COLUMN step_name FORMAT A45
SELECT step_no, step_name, table_name, rows_changed FROM stg_clean_log ORDER BY step_no;

PROMPT === 3. Orphan checks: every count must be 0
SELECT 'alias without advisory' AS check_name, COUNT(*) AS orphans
FROM   advisory_alias c WHERE NOT EXISTS (SELECT 1 FROM advisory p WHERE p.ghsa_id = c.ghsa_id)
UNION ALL
SELECT 'affected without advisory', COUNT(*)
FROM   affected c WHERE NOT EXISTS (SELECT 1 FROM advisory p WHERE p.ghsa_id = c.ghsa_id)
UNION ALL
SELECT 'affected without package', COUNT(*)
FROM   affected c WHERE NOT EXISTS (SELECT 1 FROM software_package p WHERE p.package_id = c.package_id)
UNION ALL
SELECT 'event without affected', COUNT(*)
FROM   affected_event c WHERE NOT EXISTS (SELECT 1 FROM affected p WHERE p.affected_id = c.affected_id)
UNION ALL
SELECT 'request without project', COUNT(*)
FROM   manifest_request c WHERE NOT EXISTS (SELECT 1 FROM build_project p WHERE p.project_id = c.project_id)
UNION ALL
SELECT 'decision without request', COUNT(*)
FROM   decision c WHERE NOT EXISTS (SELECT 1 FROM manifest_request p WHERE p.request_id = c.request_id);

PROMPT === 4. affected_no restarts at 1 for every advisory (loader correctness)
SELECT COUNT(*) AS advisories_with_gaps
FROM  (SELECT ghsa_id FROM affected GROUP BY ghsa_id
       HAVING MIN(affected_no) <> 1 OR MAX(affected_no) <> COUNT(*));

PROMPT === 5. Constraints still ENABLED + VALIDATED after the load
SELECT status, validated, COUNT(*) AS constraints
FROM   user_constraints
WHERE  table_name NOT LIKE 'STG%' AND table_name NOT LIKE 'BIN$%'
GROUP  BY status, validated;

PROMPT === 6. JOIN: blocked requests with project and matched advisory
COLUMN requested_name FORMAT A30
SELECT b.project_code, r.requested_name, r.requested_version, d.risk_score,
       d.matched_ghsa_id, a.severity_label
FROM   decision d
JOIN   manifest_request r ON r.request_id = d.request_id
JOIN   build_project    b ON b.project_id = r.project_id
LEFT JOIN advisory      a ON a.ghsa_id    = d.matched_ghsa_id
WHERE  d.verdict = 'BLOCKED'
ORDER  BY d.risk_score DESC, r.requested_at
FETCH FIRST 10 ROWS ONLY;

PROMPT === 7. GROUP BY: verdicts per project
SELECT b.project_code, d.verdict, COUNT(*) AS decisions, ROUND(AVG(d.risk_score)) AS avg_score
FROM   decision d
JOIN   manifest_request r ON r.request_id = d.request_id
JOIN   build_project    b ON b.project_id = r.project_id
GROUP  BY b.project_code, d.verdict
ORDER  BY b.project_code, d.verdict;

PROMPT === 8. SUBQUERY: packages named in more advisories than the average package
COLUMN package_name FORMAT A45
SELECT p.ecosystem, p.package_name, COUNT(DISTINCT f.ghsa_id) AS advisories
FROM   software_package p JOIN affected f ON f.package_id = p.package_id
GROUP  BY p.ecosystem, p.package_name
HAVING COUNT(DISTINCT f.ghsa_id) > (SELECT AVG(cnt) FROM
                                     (SELECT COUNT(DISTINCT ghsa_id) AS cnt
                                      FROM affected GROUP BY package_id))
ORDER  BY advisories DESC
FETCH FIRST 10 ROWS ONLY;

PROMPT === 9. SUBQUERY: pending requests (no decision yet) - work for Phase V
SELECT COUNT(*) AS pending_requests,
       SUM(CASE WHEN package_id IS NULL THEN 1 ELSE 0 END) AS unknown_names
FROM   manifest_request r
WHERE  NOT EXISTS (SELECT 1 FROM decision d WHERE d.request_id = r.request_id);
