-- =====================================================================
-- Name    : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : Tue
-- Project : pkgShield (open-source supply chain package firewall)
-- Script  : 06_em_express.sql  (Phase III, Task 5)
-- Run as  : SYS as SYSDBA, connected to CDB$ROOT (service XE)
-- =====================================================================

-- Port math: 55 + last two digits of my ID (20251SEN037) = port 5537.
-- Every container needs its own door number. If root hogs 5537, our PDB
-- throws ORA-44718 ("hey, that's my port!"), so move root back to 5500.
ALTER SESSION SET CONTAINER = CDB$ROOT;
EXEC DBMS_XDB_CONFIG.SETHTTPSPORT(5500);
SELECT DBMS_XDB_CONFIG.GETHTTPSPORT AS root_https_port FROM dual;

-- Now hop into our PDB and give it port 5537 for itself.
ALTER SESSION SET CONTAINER = tue_20251sen037_daniel_pkg_db;
EXEC DBMS_XDB_CONFIG.SETHTTPSPORT(5537);
SELECT DBMS_XDB_CONFIG.GETHTTPSPORT AS pdb_https_port FROM dual;
SELECT SYS_CONTEXT('USERENV','CON_NAME') AS con,
       TO_CHAR(SYSDATE,'YYYY-MM-DD HH24:MI:SS') AS now
FROM dual;

-- Don't forget Docker also needs `-p 5537:5537` so the browser can reach it.
-- EM Express wouldn't load in my browser, so I used SQL Developer's
-- DBA panel to show the same info (which the brief says is totally fine!).
