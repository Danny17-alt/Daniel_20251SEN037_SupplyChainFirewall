-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/dml/07_load_tables.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
-- Order = parents first: advisory -> its details -> software_package ->
-- affected -> events/versions -> build_project -> manifest_request -> decision.
-- All constraints stay ENABLED during the load: a bad row fails loudly.
-- Part A = real data (staging, clean_status = 'OK').
-- Part B = declared synthetic firewall data (fixed random seed, so the
--          same rows come out every run).
-- =====================================================================
SET ECHO ON
SET SERVEROUTPUT ON
WHENEVER SQLERROR EXIT SQL.SQLCODE

-- =====================================================================
-- PART A: real advisory data
-- =====================================================================
INSERT INTO advisory (ghsa_id, schema_version, summary, details, severity_label,
                      published_at, modified_at, withdrawn_at,
                      github_reviewed, github_reviewed_at, nvd_published_at)
SELECT ghsa_id, schema_version, summary, details, severity_label,
       TO_TIMESTAMP(published_txt,   'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
       TO_TIMESTAMP(modified_txt,    'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
       TO_TIMESTAMP(withdrawn_txt,   'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
       reviewed_txt,
       TO_TIMESTAMP(reviewed_at_txt, 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
       TO_TIMESTAMP(nvd_txt,         'YYYY-MM-DD"T"HH24:MI:SS"Z"')
FROM   stg_advisory
WHERE  clean_status = 'OK';

-- Child rows only for advisories that were loaded (semi-join).
INSERT INTO advisory_alias (ghsa_id, alias)
SELECT s.ghsa_id, s.alias FROM stg_alias s
WHERE  EXISTS (SELECT 1 FROM advisory a WHERE a.ghsa_id = s.ghsa_id);

INSERT INTO advisory_severity (ghsa_id, severity_type, cvss_vector)
SELECT s.ghsa_id, s.severity_type, s.cvss_vector FROM stg_severity s
WHERE  EXISTS (SELECT 1 FROM advisory a WHERE a.ghsa_id = s.ghsa_id);

INSERT INTO advisory_cwe (ghsa_id, cwe)
SELECT s.ghsa_id, s.cwe FROM stg_cwe s
WHERE  EXISTS (SELECT 1 FROM advisory a WHERE a.ghsa_id = s.ghsa_id);

INSERT INTO advisory_reference (ghsa_id, url, ref_type)
SELECT s.ghsa_id, s.url, s.ref_type FROM stg_reference s
WHERE  EXISTS (SELECT 1 FROM advisory a WHERE a.ghsa_id = s.ghsa_id);

-- De-duplication: 1733 affected entries -> 659 distinct packages.
INSERT INTO software_package (ecosystem, package_name)
SELECT DISTINCT s.ecosystem, s.package_name
FROM   stg_affected s
WHERE  EXISTS (SELECT 1 FROM advisory a WHERE a.ghsa_id = s.ghsa_id);

INSERT INTO affected (ghsa_id, affected_no, package_id, range_type, last_known_range)
SELECT s.ghsa_id, TO_NUMBER(s.affected_no), p.package_id, s.range_type, s.last_known_range
FROM   stg_affected s
JOIN   software_package p ON p.ecosystem    = s.ecosystem
                         AND p.package_name = s.package_name
WHERE  EXISTS (SELECT 1 FROM advisory a WHERE a.ghsa_id = s.ghsa_id);

-- Events: BULK COLLECT ... LIMIT + FORALL ... SAVE EXCEPTIONS (L06/L08).
-- One bad row does not kill the batch: it is reported and the rest load.
DECLARE
  CURSOR c_events IS
    SELECT f.affected_id, TO_NUMBER(e.event_no) AS event_no, e.event_type, e.event_value
    FROM   stg_event e
    JOIN   affected f ON f.ghsa_id     = e.ghsa_id
                     AND f.affected_no = TO_NUMBER(e.affected_no);

  TYPE t_event_tab IS TABLE OF c_events%ROWTYPE INDEX BY PLS_INTEGER;
  v_rows      t_event_tab;
  v_loaded    PLS_INTEGER := 0;
  v_failed    PLS_INTEGER := 0;
  e_bulk_errors EXCEPTION;
  PRAGMA EXCEPTION_INIT(e_bulk_errors, -24381);
BEGIN
  OPEN c_events;
  LOOP
    FETCH c_events BULK COLLECT INTO v_rows LIMIT 500;
    EXIT WHEN v_rows.COUNT = 0;
    BEGIN
      FORALL i IN 1 .. v_rows.COUNT SAVE EXCEPTIONS
        INSERT INTO affected_event (affected_id, event_no, event_type, event_value)
        VALUES (v_rows(i).affected_id, v_rows(i).event_no,
                v_rows(i).event_type,  v_rows(i).event_value);
      v_loaded := v_loaded + v_rows.COUNT;
    EXCEPTION
      WHEN e_bulk_errors THEN
        v_failed := v_failed + SQL%BULK_EXCEPTIONS.COUNT;
        v_loaded := v_loaded + v_rows.COUNT - SQL%BULK_EXCEPTIONS.COUNT;
        FOR j IN 1 .. SQL%BULK_EXCEPTIONS.COUNT LOOP
          DBMS_OUTPUT.PUT_LINE('Event row rejected, affected_id '
            || v_rows(SQL%BULK_EXCEPTIONS(j).ERROR_INDEX).affected_id
            || ': ' || SQLERRM(-SQL%BULK_EXCEPTIONS(j).ERROR_CODE));
        END LOOP;
    END;
  END LOOP;
  CLOSE c_events;
  DBMS_OUTPUT.PUT_LINE('affected_event loaded: ' || v_loaded || ', rejected: ' || v_failed);
END;
/

INSERT INTO affected_version (affected_id, version_value)
SELECT f.affected_id, v.version_value
FROM   stg_version v
JOIN   affected f ON f.ghsa_id     = v.ghsa_id
                 AND f.affected_no = TO_NUMBER(v.affected_no);

COMMIT;

-- =====================================================================
-- PART B: declared synthetic firewall data
-- No public dataset of company build manifests exists. Team and user
-- labels are pseudonyms; no real people, no emails.
-- =====================================================================
INSERT INTO build_project (project_code, project_name, team_label, is_active, created_on)
SELECT 'PRJ-' || LPAD(LEVEL, 3, '0'),
       CASE LEVEL
         WHEN 1  THEN 'Mobile money wallet API'    WHEN 2  THEN 'Clinic booking portal'
         WHEN 3  THEN 'School fees tracker'        WHEN 4  THEN 'Farm produce marketplace'
         WHEN 5  THEN 'Bus ticketing backend'      WHEN 6  THEN 'Payroll microservice'
         WHEN 7  THEN 'Customer support chatbot'   WHEN 8  THEN 'Inventory sync worker'
         WHEN 9  THEN 'Data warehouse ETL'         WHEN 10 THEN 'Internal admin dashboard'
         WHEN 11 THEN 'Legacy reporting tool'      ELSE         'Retired loyalty app'
       END,
       'team-' || CHR(96 + LEVEL),                       -- team-a .. team-l
       CASE WHEN LEVEL >= 11 THEN 'N' ELSE 'Y' END,      -- 2 inactive projects
       DATE '2026-06-01' + (LEVEL * 7)
FROM   dual
CONNECT BY LEVEL <= 12;

DECLARE
  TYPE t_id_tab   IS TABLE OF software_package.package_id%TYPE INDEX BY PLS_INTEGER;
  TYPE t_name_rec IS RECORD (ecosystem VARCHAR2(30), name VARCHAR2(214));
  TYPE t_name_tab IS TABLE OF t_name_rec INDEX BY PLS_INTEGER;

  v_catalog   t_id_tab;    -- every catalog package id, for random picks
  v_popular   t_name_tab;  -- well-known names developers really request
  v_typo      t_name_tab;  -- look-alike names (typosquat patterns)
  v_pkg_id    software_package.package_id%TYPE;
  v_eco       VARCHAR2(30);
  v_name      VARCHAR2(214);
  v_version   VARCHAR2(100);
  v_project   NUMBER;
  v_k         PLS_INTEGER;
  v_total     PLS_INTEGER := 360;

  FUNCTION nm (p_eco VARCHAR2, p_name VARCHAR2) RETURN t_name_rec IS
    r t_name_rec;
  BEGIN
    r.ecosystem := p_eco; r.name := p_name; RETURN r;
  END nm;

  -- Case-insensitive catalog lookup (uses idx_software_package_lower_name).
  FUNCTION find_pkg (p_eco VARCHAR2, p_name VARCHAR2) RETURN NUMBER IS
    v_id NUMBER;
  BEGIN
    SELECT package_id INTO v_id
    FROM   software_package
    WHERE  ecosystem = p_eco AND LOWER(package_name) = LOWER(p_name)
    FETCH FIRST 1 ROW ONLY;
    RETURN v_id;
  EXCEPTION
    WHEN NO_DATA_FOUND THEN RETURN NULL;   -- unknown name: package_id stays NULL
  END find_pkg;
BEGIN
  DBMS_RANDOM.SEED(20251037);

  SELECT package_id BULK COLLECT INTO v_catalog
  FROM   software_package ORDER BY package_id;

  v_popular(1)  := nm('npm',  'express');      v_popular(2)  := nm('npm',  'lodash');
  v_popular(3)  := nm('npm',  'react');        v_popular(4)  := nm('npm',  'axios');
  v_popular(5)  := nm('npm',  'chalk');        v_popular(6)  := nm('npm',  'webpack');
  v_popular(7)  := nm('PyPI', 'requests');     v_popular(8)  := nm('PyPI', 'numpy');
  v_popular(9)  := nm('PyPI', 'django');       v_popular(10) := nm('PyPI', 'flask');
  v_popular(11) := nm('PyPI', 'pillow');       v_popular(12) := nm('PyPI', 'cryptography');
  v_popular(13) := nm('PyPI', 'jinja2');       v_popular(14) := nm('PyPI', 'pandas');

  v_typo(1) := nm('PyPI', 'reqeusts');   v_typo(2) := nm('PyPI', 'djnago');
  v_typo(3) := nm('PyPI', 'numpyy');     v_typo(4) := nm('PyPI', 'colourama');
  v_typo(5) := nm('npm',  'lodahs');     v_typo(6) := nm('npm',  'expresss');
  v_typo(7) := nm('npm',  'axois');      v_typo(8) := nm('npm',  'reactt');

  FOR i IN 1 .. v_total LOOP
    v_project := TRUNC(DBMS_RANDOM.VALUE(1, 11));      -- active projects 1..10

    IF MOD(i, 10) < 6 THEN                              -- 60%: package from advisories
      v_pkg_id := v_catalog(TRUNC(DBMS_RANDOM.VALUE(1, v_catalog.COUNT + 1)));
      SELECT ecosystem, package_name INTO v_eco, v_name
      FROM   software_package WHERE package_id = v_pkg_id;

      -- A real version from that package's advisories (fixed or introduced),
      -- so some requests hit a vulnerable version and some a patched one.
      SELECT NVL(MAX(e.event_value) KEEP (DENSE_RANK FIRST ORDER BY ORA_HASH(e.event_value, 1000, i)), '1.0.0')
      INTO   v_version
      FROM   affected f JOIN affected_event e ON e.affected_id = f.affected_id
      WHERE  f.package_id = v_pkg_id AND e.event_value <> '0';

    ELSIF MOD(i, 10) < 9 THEN                           -- 30%: popular names
      v_k    := TRUNC(DBMS_RANDOM.VALUE(1, v_popular.COUNT + 1));
      v_eco  := v_popular(v_k).ecosystem;
      v_name := v_popular(v_k).name;
      v_pkg_id  := find_pkg(v_eco, v_name);
      v_version := TRUNC(DBMS_RANDOM.VALUE(1, 6)) || '.' || TRUNC(DBMS_RANDOM.VALUE(0, 20)) || '.0';

    ELSE                                                -- 10%: look-alike names
      v_k    := TRUNC(DBMS_RANDOM.VALUE(1, v_typo.COUNT + 1));
      v_eco  := v_typo(v_k).ecosystem;
      v_name := v_typo(v_k).name;
      v_pkg_id  := find_pkg(v_eco, v_name);
      v_version := '1.0.' || TRUNC(DBMS_RANDOM.VALUE(0, 5));
    END IF;

    INSERT INTO manifest_request (project_id, package_id, ecosystem, requested_name,
                                  requested_version, requested_by, requested_at)
    SELECT project_id, v_pkg_id, v_eco, v_name, v_version,
           'dev' || LPAD(TRUNC(DBMS_RANDOM.VALUE(1, 16)), 2, '0'),
           TIMESTAMP '2026-09-01 07:00:00'
             + NUMTODSINTERVAL(TRUNC(DBMS_RANDOM.VALUE(0, 100)), 'DAY')
             + NUMTODSINTERVAL(TRUNC(DBMS_RANDOM.VALUE(0, 11 * 3600)), 'SECOND')
    FROM   build_project
    WHERE  project_code = 'PRJ-' || LPAD(v_project, 3, '0');
  END LOOP;

  DBMS_OUTPUT.PUT_LINE('manifest_request rows: ' || v_total);
END;
/

-- Baseline decisions for the OLDEST 260 requests whose package is in
-- the catalog. Simple rule, no PL/SQL engine yet:
--   worst active severity CRITICAL/HIGH -> BLOCKED, MODERATE/LOW -> REVIEW,
--   no active advisory -> APPROVED.
-- Unknown names (package_id NULL, incl. look-alikes) and the newest
-- requests stay PENDING for the Phase V engine (typosquat check, scoring).
INSERT INTO decision (request_id, verdict, risk_score, reason, matched_ghsa_id,
                      decided_by, decided_at)
SELECT r.request_id,
       CASE WHEN w.sev_rank >= 3 THEN 'BLOCKED'
            WHEN w.sev_rank >= 1 THEN 'REVIEW'
            ELSE 'APPROVED' END,
       CASE w.sev_rank WHEN 4 THEN 90 WHEN 3 THEN 75 WHEN 2 THEN 45 WHEN 1 THEN 25 ELSE 5 END,
       CASE WHEN w.ghsa_id IS NOT NULL
            THEN 'Baseline: named in active advisory ' || w.ghsa_id
            ELSE 'Baseline: no active advisory' END,
       w.ghsa_id,
       'LOAD_BASELINE',
       r.requested_at + INTERVAL '5' MINUTE
FROM  (SELECT mr.*, ROW_NUMBER() OVER (ORDER BY mr.requested_at, mr.request_id) AS rn
       FROM   manifest_request mr
       WHERE  mr.package_id IS NOT NULL) r
LEFT JOIN (
       SELECT f.package_id,
              MAX(CASE a.severity_label WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3
                                        WHEN 'MODERATE' THEN 2 ELSE 1 END) AS sev_rank,
              MAX(a.ghsa_id) KEEP (DENSE_RANK LAST ORDER BY
                    CASE a.severity_label WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3
                                          WHEN 'MODERATE' THEN 2 ELSE 1 END,
                    a.published_at) AS ghsa_id
       FROM   affected f
       JOIN   advisory a ON a.ghsa_id = f.ghsa_id
       WHERE  a.withdrawn_at IS NULL
       GROUP  BY f.package_id
     ) w ON w.package_id = r.package_id
WHERE  r.rn <= 260;

COMMIT;

-- Fresh optimizer statistics after a bulk load (L11).
EXEC DBMS_STATS.GATHER_SCHEMA_STATS(ownname => USER, cascade => TRUE)

SELECT 'advisory'           AS table_name, COUNT(*) AS row_count FROM advisory           UNION ALL
SELECT 'advisory_alias',     COUNT(*) FROM advisory_alias     UNION ALL
SELECT 'advisory_severity',  COUNT(*) FROM advisory_severity  UNION ALL
SELECT 'advisory_cwe',       COUNT(*) FROM advisory_cwe       UNION ALL
SELECT 'advisory_reference', COUNT(*) FROM advisory_reference UNION ALL
SELECT 'software_package',   COUNT(*) FROM software_package   UNION ALL
SELECT 'affected',           COUNT(*) FROM affected           UNION ALL
SELECT 'affected_event',     COUNT(*) FROM affected_event     UNION ALL
SELECT 'affected_version',   COUNT(*) FROM affected_version   UNION ALL
SELECT 'build_project',      COUNT(*) FROM build_project      UNION ALL
SELECT 'manifest_request',   COUNT(*) FROM manifest_request   UNION ALL
SELECT 'decision',           COUNT(*) FROM decision;
