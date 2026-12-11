-- =====================================================================
-- Name    : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : Tue
-- Project : pkgShield (open-source supply chain package firewall)
-- Script  : 05_verify.sql  (Phase III, Task 6)
-- Run as  : SYS as SYSDBA, connected to CDB$ROOT (service XE).
--           Hit F5 (Run Script) and snap a screenshot of each part.
-- =====================================================================

-- Make the output neat so columns don't wrap into a messy soup.
SET LINESIZE 200
SET PAGESIZE 100
COLUMN current_container FORMAT A32
COLUMN run_at            FORMAT A20
COLUMN name              FORMAT A32
COLUMN con_name          FORMAT A32
COLUMN username          FORMAT A15
COLUMN default_tablespace   FORMAT A20
COLUMN temporary_tablespace FORMAT A20
COLUMN tablespace_name   FORMAT A20
COLUMN autoextensible    FORMAT A4

-- ---------------------------------------------------------------------
-- A) Root check: is our PDB alive, open, saved, and archiving logs?
-- ---------------------------------------------------------------------
SELECT SYS_CONTEXT('USERENV','CON_NAME') AS current_container,
       TO_CHAR(SYSDATE,'YYYY-MM-DD HH24:MI:SS') AS run_at
FROM dual;

SELECT name, open_mode FROM v$pdbs;
SELECT con_name, state FROM dba_pdb_saved_states;
SELECT log_mode FROM v$database;

-- ---------------------------------------------------------------------
-- Now step inside our PDB for the rest of the roll call
-- ---------------------------------------------------------------------
ALTER SESSION SET CONTAINER = tue_20251sen037_daniel_pkg_db;

-- B) Check that daniel_admin has the right default and temp buckets
SELECT SYS_CONTEXT('USERENV','CON_NAME') AS current_container,
       TO_CHAR(SYSDATE,'YYYY-MM-DD HH24:MI:SS') AS run_at
FROM dual;

SELECT username, default_tablespace, temporary_tablespace
FROM dba_users
WHERE username = 'DANIEL_ADMIN';

-- C) Check each tablespace: starting size, auto-grow, and max size
SELECT SYS_CONTEXT('USERENV','CON_NAME') AS current_container,
       TO_CHAR(SYSDATE,'YYYY-MM-DD HH24:MI:SS') AS run_at
FROM dual;

SELECT tablespace_name, ROUND(bytes/1024/1024) AS mb, autoextensible,
       ROUND(maxbytes/1024/1024) AS max_mb
FROM dba_data_files
WHERE tablespace_name LIKE 'PKGSHIELD%'
UNION ALL
SELECT tablespace_name, ROUND(bytes/1024/1024), autoextensible,
       ROUND(maxbytes/1024/1024)
FROM dba_temp_files
WHERE tablespace_name LIKE 'PKGSHIELD%';

-- D) Check daniel_admin's space limit on data and index (-1 = sky's the limit!)
SELECT SYS_CONTEXT('USERENV','CON_NAME') AS current_container,
       TO_CHAR(SYSDATE,'YYYY-MM-DD HH24:MI:SS') AS run_at
FROM dual;

SELECT tablespace_name, max_bytes
FROM dba_ts_quotas
WHERE username = 'DANIEL_ADMIN';
