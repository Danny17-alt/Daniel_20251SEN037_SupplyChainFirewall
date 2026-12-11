-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/dml/06_clean.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
-- Cleans the staging tables only. Raw files and stg_advisory_raw stay
-- untouched. Every step writes how many rows it changed into
-- STG_CLEAN_LOG (SQL%ROWCOUNT), so the report is evidence, not a claim.
-- A step that changes 0 rows is still logged: it proves the check ran.
-- Rows that cannot be fixed are marked clean_status = 'REJECTED: ...'
-- and are skipped by 07_load_tables.sql.
-- =====================================================================
SET ECHO ON
SET SERVEROUTPUT ON
WHENEVER SQLERROR EXIT SQL.SQLCODE

CREATE TABLE stg_clean_log (
  step_no       NUMBER(3),
  step_name     VARCHAR2(80),
  table_name    VARCHAR2(30),
  rows_changed  NUMBER,
  logged_at     TIMESTAMP DEFAULT SYSTIMESTAMP
) TABLESPACE pkgshield_data;

DECLARE
  v_step   PLS_INTEGER := 0;

  PROCEDURE log_step (p_name VARCHAR2, p_table VARCHAR2, p_rows NUMBER) IS
  BEGIN
    v_step := v_step + 1;
    INSERT INTO stg_clean_log (step_no, step_name, table_name, rows_changed)
    VALUES (v_step, p_name, p_table, p_rows);
    DBMS_OUTPUT.PUT_LINE(RPAD(v_step, 4) || RPAD(p_name, 52) || RPAD(p_table, 16) || p_rows);
  END log_step;
BEGIN
  -- 1. Trim leading/trailing whitespace (spaces, tabs, newlines).
  --    TRIM() only removes spaces, so REGEXP is used for summaries.
  UPDATE stg_advisory
  SET    summary = REGEXP_REPLACE(summary, '^\s+|\s+$', '')
  WHERE  summary <> REGEXP_REPLACE(summary, '^\s+|\s+$', '');
  log_step('Trim whitespace in summary', 'STG_ADVISORY', SQL%ROWCOUNT);

  UPDATE stg_advisory
  SET    ghsa_id = TRIM(ghsa_id), schema_version = TRIM(schema_version)
  WHERE  ghsa_id <> TRIM(ghsa_id) OR schema_version <> TRIM(schema_version);
  log_step('Trim ghsa_id, schema_version', 'STG_ADVISORY', SQL%ROWCOUNT);

  UPDATE stg_affected
  SET    ecosystem = TRIM(ecosystem), package_name = TRIM(package_name)
  WHERE  ecosystem <> TRIM(ecosystem) OR package_name <> TRIM(package_name);
  log_step('Trim ecosystem, package_name', 'STG_AFFECTED', SQL%ROWCOUNT);

  UPDATE stg_alias SET alias = TRIM(alias) WHERE alias <> TRIM(alias);
  log_step('Trim alias', 'STG_ALIAS', SQL%ROWCOUNT);

  UPDATE stg_reference SET url = TRIM(url) WHERE url <> TRIM(url);
  log_step('Trim url', 'STG_REFERENCE', SQL%ROWCOUNT);

  -- 2. Merge spelling variants into one canonical form.
  UPDATE stg_advisory
  SET    severity_label = UPPER(TRIM(severity_label))
  WHERE  severity_label <> UPPER(TRIM(severity_label));
  log_step('Severity label to upper case', 'STG_ADVISORY', SQL%ROWCOUNT);

  UPDATE stg_affected
  SET    ecosystem = CASE LOWER(ecosystem)
                       WHEN 'npm'            THEN 'npm'
                       WHEN 'pypi'           THEN 'PyPI'
                       WHEN 'maven'          THEN 'Maven'
                       WHEN 'go'             THEN 'Go'
                       WHEN 'nuget'          THEN 'NuGet'
                       WHEN 'packagist'      THEN 'Packagist'
                       WHEN 'rubygems'       THEN 'RubyGems'
                       WHEN 'crates.io'      THEN 'crates.io'
                       WHEN 'pub'            THEN 'Pub'
                       WHEN 'hex'            THEN 'Hex'
                       WHEN 'swifturl'       THEN 'SwiftURL'
                       WHEN 'github actions' THEN 'GitHub Actions'
                       ELSE ecosystem
                     END
  WHERE  ecosystem <> CASE LOWER(ecosystem)
                       WHEN 'npm' THEN 'npm' WHEN 'pypi' THEN 'PyPI' WHEN 'maven' THEN 'Maven'
                       WHEN 'go' THEN 'Go' WHEN 'nuget' THEN 'NuGet' WHEN 'packagist' THEN 'Packagist'
                       WHEN 'rubygems' THEN 'RubyGems' WHEN 'crates.io' THEN 'crates.io'
                       WHEN 'pub' THEN 'Pub' WHEN 'hex' THEN 'Hex' WHEN 'swifturl' THEN 'SwiftURL'
                       WHEN 'github actions' THEN 'GitHub Actions' ELSE ecosystem END;
  log_step('Ecosystem spelling to canonical form', 'STG_AFFECTED', SQL%ROWCOUNT);

  -- 3. Convert JSON booleans to the Y/N flag used by the table.
  UPDATE stg_advisory
  SET    reviewed_txt = CASE LOWER(reviewed_txt) WHEN 'true' THEN 'Y' WHEN 'false' THEN 'N' END
  WHERE  LOWER(reviewed_txt) IN ('true', 'false');
  log_step('github_reviewed true/false to Y/N', 'STG_ADVISORY', SQL%ROWCOUNT);

  -- 4. Unpivot events: each event object has one key; keep its name and value.
  UPDATE stg_event
  SET    event_type  = CASE
                         WHEN ev_introduced IS NOT NULL THEN 'introduced'
                         WHEN ev_fixed      IS NOT NULL THEN 'fixed'
                         WHEN ev_last       IS NOT NULL THEN 'last_affected'
                         WHEN ev_limit      IS NOT NULL THEN 'limit'
                       END,
         event_value = COALESCE(ev_introduced, ev_fixed, ev_last, ev_limit);
  log_step('Unpivot event key/value', 'STG_EVENT', SQL%ROWCOUNT);

  -- 5. Type check: every timestamp must convert. Bad rows are rejected,
  --    not silently set to NULL. VALIDATE_CONVERSION returns 1 for NULL.
  UPDATE stg_advisory
  SET    clean_status = 'REJECTED: bad timestamp'
  WHERE  clean_status = 'OK'
    AND (   published_txt IS NULL
         OR VALIDATE_CONVERSION(published_txt   AS TIMESTAMP, 'YYYY-MM-DD"T"HH24:MI:SS"Z"') = 0
         OR VALIDATE_CONVERSION(modified_txt    AS TIMESTAMP, 'YYYY-MM-DD"T"HH24:MI:SS"Z"') = 0
         OR VALIDATE_CONVERSION(withdrawn_txt   AS TIMESTAMP, 'YYYY-MM-DD"T"HH24:MI:SS"Z"') = 0
         OR VALIDATE_CONVERSION(reviewed_at_txt AS TIMESTAMP, 'YYYY-MM-DD"T"HH24:MI:SS"Z"') = 0
         OR VALIDATE_CONVERSION(nvd_txt         AS TIMESTAMP, 'YYYY-MM-DD"T"HH24:MI:SS"Z"') = 0);
  log_step('Reject rows with unconvertible timestamps', 'STG_ADVISORY', SQL%ROWCOUNT);

  -- 6. Domain check: severity must be one of the four labels.
  UPDATE stg_advisory
  SET    clean_status = 'REJECTED: unknown severity'
  WHERE  clean_status = 'OK'
    AND  NVL(severity_label, '?') NOT IN ('LOW', 'MODERATE', 'HIGH', 'CRITICAL');
  log_step('Reject rows with unknown severity', 'STG_ADVISORY', SQL%ROWCOUNT);

  -- 7. Remove duplicates (keep one row per natural key).
  DELETE FROM stg_advisory
  WHERE  ROWID NOT IN (SELECT MIN(ROWID) KEEP (DENSE_RANK LAST ORDER BY modified_txt)
                       FROM   stg_advisory GROUP BY ghsa_id);
  log_step('Remove duplicate advisories (keep latest)', 'STG_ADVISORY', SQL%ROWCOUNT);

  DELETE FROM stg_alias
  WHERE  ROWID NOT IN (SELECT MIN(ROWID) FROM stg_alias GROUP BY ghsa_id, alias);
  log_step('Remove duplicate aliases', 'STG_ALIAS', SQL%ROWCOUNT);

  DELETE FROM stg_severity
  WHERE  ROWID NOT IN (SELECT MIN(ROWID) FROM stg_severity GROUP BY ghsa_id, severity_type);
  log_step('Remove duplicate severity vectors', 'STG_SEVERITY', SQL%ROWCOUNT);

  DELETE FROM stg_cwe
  WHERE  ROWID NOT IN (SELECT MIN(ROWID) FROM stg_cwe GROUP BY ghsa_id, cwe);
  log_step('Remove duplicate CWE ids', 'STG_CWE', SQL%ROWCOUNT);

  DELETE FROM stg_reference
  WHERE  ROWID NOT IN (SELECT MIN(ROWID) FROM stg_reference GROUP BY ghsa_id, url);
  log_step('Remove duplicate references', 'STG_REFERENCE', SQL%ROWCOUNT);

  DELETE FROM stg_version
  WHERE  ROWID NOT IN (SELECT MIN(ROWID) FROM stg_version
                       GROUP BY ghsa_id, affected_no, version_value);
  log_step('Remove duplicate explicit versions', 'STG_VERSION', SQL%ROWCOUNT);

  -- 8. Drop non-HTTP reference URLs (bare repo slugs like github.com/...)
  --    so CK_ADVISORY_REFERENCE_URL stays strict and enabled.
  DELETE FROM stg_reference
  WHERE  url NOT LIKE 'http://%' AND url NOT LIKE 'https://%';
  log_step('Remove non-HTTP reference URLs', 'STG_REFERENCE', SQL%ROWCOUNT);

  COMMIT;
END;
/

-- Information only (no change): withdrawn advisories are KEPT, because
-- withdrawn_at is part of the design. The firewall ignores them later.
SELECT COUNT(*) AS withdrawn_kept FROM stg_advisory WHERE withdrawn_txt IS NOT NULL;

-- Package de-duplication happens in 07: 1733 affected entries name
-- only 659 distinct (ecosystem, package_name) pairs.
SELECT COUNT(*) AS affected_entries,
       COUNT(DISTINCT ecosystem || '|' || package_name) AS distinct_packages
FROM   stg_affected;

COLUMN step_name FORMAT A45
SELECT step_no, step_name, table_name, rows_changed
FROM   stg_clean_log
ORDER  BY step_no;

SELECT clean_status, COUNT(*) FROM stg_advisory GROUP BY clean_status;
