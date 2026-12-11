-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/dml/05_staging_load.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
-- Load method: EXTERNAL TABLE (ORACLE_LOADER) with LOBFILE.
-- The raw data is 938 JSON files. file_list.txt holds one file name per
-- line; LOBFILE reads each named file whole into a CLOB. The JSON bytes
-- are never edited or re-serialised.
--
-- BEFORE running, from the repo root on the host (PowerShell is fine):
--   docker exec oracle-xe mkdir -p /opt/oracle/pkgshield_load
--   docker cp data/raw oracle-xe:/tmp/pkgshield_raw
--   docker exec oracle-xe bash -c "find /tmp/pkgshield_raw -name '*.json' -exec cp {} /opt/oracle/pkgshield_load/ \; && cd /opt/oracle/pkgshield_load && ls *.json > file_list.txt && wc -l file_list.txt"
-- Expected last line: 938 file_list.txt
--
-- Staging rule from the brief: every staging column is text, so no row
-- can be rejected at load time. Types are checked in 06_clean.sql.
-- =====================================================================
SET ECHO ON
SET SERVEROUTPUT ON
WHENEVER SQLERROR EXIT SQL.SQLCODE

CREATE OR REPLACE DIRECTORY pkg_load_dir AS '/opt/oracle/pkgshield_load';

-- ---------------------------------------------------------------------
-- Step 1: external table -> raw staging (one row per JSON file)
-- ---------------------------------------------------------------------
CREATE TABLE stg_advisory_ext (
  file_name  VARCHAR2(100),
  doc        CLOB
)
ORGANIZATION EXTERNAL (
  TYPE ORACLE_LOADER
  DEFAULT DIRECTORY pkg_load_dir
  ACCESS PARAMETERS (
    RECORDS DELIMITED BY NEWLINE CHARACTERSET AL32UTF8
    NOBADFILE NOLOGFILE NODISCARDFILE
    FIELDS TERMINATED BY ','
    MISSING FIELD VALUES ARE NULL
    ( file_name CHAR(100) )
    COLUMN TRANSFORMS ( doc FROM LOBFILE (file_name) FROM (pkg_load_dir) CLOB )
  )
  LOCATION ('file_list.txt')
)
REJECT LIMIT 0;

CREATE TABLE stg_advisory_raw (
  file_name  VARCHAR2(100),
  doc        CLOB,
  loaded_at  TIMESTAMP DEFAULT SYSTIMESTAMP
) TABLESPACE pkgshield_data;

INSERT INTO stg_advisory_raw (file_name, doc)
SELECT file_name, doc FROM stg_advisory_ext;
COMMIT;

-- Every file must be valid JSON before we shred it.
SELECT COUNT(*) AS files_loaded,
       SUM(CASE WHEN doc IS JSON THEN 1 ELSE 0 END) AS valid_json
FROM   stg_advisory_raw;

-- ---------------------------------------------------------------------
-- Step 2: shred JSON into text staging tables (JSON_TABLE)
-- Each JSON_TABLE call is evaluated once per document, so FOR ORDINALITY
-- restarts at 1 for every file: affected_no = position in affected[].
-- ---------------------------------------------------------------------
CREATE TABLE stg_advisory (
  file_name        VARCHAR2(100),
  ghsa_id          VARCHAR2(100),
  schema_version   VARCHAR2(100),
  summary          VARCHAR2(4000),
  details          CLOB,
  severity_label   VARCHAR2(100),
  published_txt    VARCHAR2(100),
  modified_txt     VARCHAR2(100),
  withdrawn_txt    VARCHAR2(100),
  reviewed_txt     VARCHAR2(100),
  reviewed_at_txt  VARCHAR2(100),
  nvd_txt          VARCHAR2(100),
  clean_status     VARCHAR2(200) DEFAULT 'OK'
) TABLESPACE pkgshield_data;

INSERT INTO stg_advisory (file_name, ghsa_id, schema_version, summary, details,
                          severity_label, published_txt, modified_txt, withdrawn_txt,
                          reviewed_txt, reviewed_at_txt, nvd_txt)
SELECT r.file_name, j.*
FROM   stg_advisory_raw r,
       JSON_TABLE(r.doc, '$'
         COLUMNS (
           ghsa_id          VARCHAR2(100)  PATH '$.id',
           schema_version   VARCHAR2(100)  PATH '$.schema_version',
           summary          VARCHAR2(4000) PATH '$.summary',
           details          CLOB           PATH '$.details',
           severity_label   VARCHAR2(100)  PATH '$.database_specific.severity',
           published_txt    VARCHAR2(100)  PATH '$.published',
           modified_txt     VARCHAR2(100)  PATH '$.modified',
           withdrawn_txt    VARCHAR2(100)  PATH '$.withdrawn',
           reviewed_txt     VARCHAR2(100)  PATH '$.database_specific.github_reviewed',
           reviewed_at_txt  VARCHAR2(100)  PATH '$.database_specific.github_reviewed_at',
           nvd_txt          VARCHAR2(100)  PATH '$.database_specific.nvd_published_at'
         )) j;

CREATE TABLE stg_alias (
  ghsa_id  VARCHAR2(100),
  alias    VARCHAR2(100)
) TABLESPACE pkgshield_data;

INSERT INTO stg_alias (ghsa_id, alias)
SELECT JSON_VALUE(r.doc, '$.id'), j.alias
FROM   stg_advisory_raw r,
       JSON_TABLE(r.doc, '$.aliases[*]'
         COLUMNS (alias VARCHAR2(100) PATH '$')) j;

CREATE TABLE stg_severity (
  ghsa_id        VARCHAR2(100),
  severity_type  VARCHAR2(100),
  cvss_vector    VARCHAR2(400)
) TABLESPACE pkgshield_data;

INSERT INTO stg_severity (ghsa_id, severity_type, cvss_vector)
SELECT JSON_VALUE(r.doc, '$.id'), j.severity_type, j.cvss_vector
FROM   stg_advisory_raw r,
       JSON_TABLE(r.doc, '$.severity[*]'
         COLUMNS (severity_type VARCHAR2(100) PATH '$.type',
                  cvss_vector   VARCHAR2(400) PATH '$.score')) j;

CREATE TABLE stg_cwe (
  ghsa_id  VARCHAR2(100),
  cwe      VARCHAR2(100)
) TABLESPACE pkgshield_data;

INSERT INTO stg_cwe (ghsa_id, cwe)
SELECT JSON_VALUE(r.doc, '$.id'), j.cwe
FROM   stg_advisory_raw r,
       JSON_TABLE(r.doc, '$.database_specific.cwe_ids[*]'
         COLUMNS (cwe VARCHAR2(100) PATH '$')) j;

CREATE TABLE stg_reference (
  ghsa_id   VARCHAR2(100),
  url       VARCHAR2(1000),
  ref_type  VARCHAR2(100)
) TABLESPACE pkgshield_data;

INSERT INTO stg_reference (ghsa_id, url, ref_type)
SELECT JSON_VALUE(r.doc, '$.id'), j.url, j.ref_type
FROM   stg_advisory_raw r,
       JSON_TABLE(r.doc, '$.references[*]'
         COLUMNS (url      VARCHAR2(1000) PATH '$.url',
                  ref_type VARCHAR2(100)  PATH '$.type')) j;

-- events_json / versions_json keep the nested arrays as JSON text, so a
-- second JSON_TABLE (below) can number events inside each affected entry.
CREATE TABLE stg_affected (
  ghsa_id           VARCHAR2(100),
  affected_no       VARCHAR2(10),
  ecosystem         VARCHAR2(100),
  package_name      VARCHAR2(400),
  range_type        VARCHAR2(100),
  last_known_range  VARCHAR2(200),
  events_json       VARCHAR2(4000),
  versions_json     VARCHAR2(4000)
) TABLESPACE pkgshield_data;

INSERT INTO stg_affected (ghsa_id, affected_no, ecosystem, package_name, range_type,
                          last_known_range, events_json, versions_json)
SELECT JSON_VALUE(r.doc, '$.id'),
       TO_CHAR(j.affected_no),
       j.ecosystem, j.package_name, j.range_type, j.last_known_range,
       j.events_json, j.versions_json
FROM   stg_advisory_raw r,
       JSON_TABLE(r.doc, '$.affected[*]'
         COLUMNS (affected_no       FOR ORDINALITY,
                  ecosystem         VARCHAR2(100)  PATH '$.package.ecosystem',
                  package_name      VARCHAR2(400)  PATH '$.package.name',
                  range_type        VARCHAR2(100)  PATH '$.ranges[0].type',
                  last_known_range  VARCHAR2(200)  PATH '$.database_specific.last_known_affected_version_range',
                  events_json       VARCHAR2(4000) FORMAT JSON PATH '$.ranges[0].events',
                  versions_json     VARCHAR2(4000) FORMAT JSON PATH '$.versions')) j;

-- One row per event. Each event object has exactly one key
-- (introduced / fixed / last_affected / limit); 06_clean.sql unpivots it.
CREATE TABLE stg_event (
  ghsa_id        VARCHAR2(100),
  affected_no    VARCHAR2(10),
  event_no       VARCHAR2(10),
  ev_introduced  VARCHAR2(200),
  ev_fixed       VARCHAR2(200),
  ev_last        VARCHAR2(200),
  ev_limit       VARCHAR2(200),
  event_type     VARCHAR2(100),
  event_value    VARCHAR2(200)
) TABLESPACE pkgshield_data;

INSERT INTO stg_event (ghsa_id, affected_no, event_no, ev_introduced, ev_fixed, ev_last, ev_limit)
SELECT a.ghsa_id, a.affected_no, TO_CHAR(j.event_no),
       j.ev_introduced, j.ev_fixed, j.ev_last, j.ev_limit
FROM   stg_affected a,
       JSON_TABLE(a.events_json, '$[*]'
         COLUMNS (event_no      FOR ORDINALITY,
                  ev_introduced VARCHAR2(200) PATH '$.introduced',
                  ev_fixed      VARCHAR2(200) PATH '$.fixed',
                  ev_last       VARCHAR2(200) PATH '$.last_affected',
                  ev_limit      VARCHAR2(200) PATH '$.limit')) j
WHERE  a.events_json IS NOT NULL;

CREATE TABLE stg_version (
  ghsa_id        VARCHAR2(100),
  affected_no    VARCHAR2(10),
  version_value  VARCHAR2(200)
) TABLESPACE pkgshield_data;

INSERT INTO stg_version (ghsa_id, affected_no, version_value)
SELECT a.ghsa_id, a.affected_no, j.version_value
FROM   stg_affected a,
       JSON_TABLE(a.versions_json, '$[*]'
         COLUMNS (version_value VARCHAR2(200) PATH '$')) j
WHERE  a.versions_json IS NOT NULL;

COMMIT;

-- Expected (from data/profile_report.txt): 938 advisories,
-- 1733 affected, 3420 events (1716 introduced + 1545 fixed + 159 last_affected),
-- 812 aliases, 981 severity vectors, 1038 CWE ids, 5290 references,
-- 94 explicit versions.
SELECT 'stg_advisory'  AS staging_table, COUNT(*) AS row_count FROM stg_advisory  UNION ALL
SELECT 'stg_alias',     COUNT(*) FROM stg_alias     UNION ALL
SELECT 'stg_severity',  COUNT(*) FROM stg_severity  UNION ALL
SELECT 'stg_cwe',       COUNT(*) FROM stg_cwe       UNION ALL
SELECT 'stg_reference', COUNT(*) FROM stg_reference UNION ALL
SELECT 'stg_affected',  COUNT(*) FROM stg_affected  UNION ALL
SELECT 'stg_event',     COUNT(*) FROM stg_event     UNION ALL
SELECT 'stg_version',   COUNT(*) FROM stg_version;
