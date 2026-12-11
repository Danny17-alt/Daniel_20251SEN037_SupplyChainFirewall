-- =====================================================================
-- Name    : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : Tue
-- Project : pkgShield (open-source supply chain package firewall)
-- Script  : 04_archive_log.sql  (Phase III, Task 4)
-- Run as  : SYS as SYSDBA, connected to CDB$ROOT, in SQL*Plus
--           (docker exec -it oracle-xe sqlplus / as sysdba).
--           SQL Developer gets fussy with SHUTDOWN and STARTUP.
-- Where   : My own local Docker install (gvenzl/oracle-xe:21).
--           Hands off the shared lab server—never run this there!
-- =====================================================================

-- WHY ARCHIVE LOGGING CANNOT BE TURNED ON FOR JUST ONE PDB
-- Think of the CDB as one big house and each PDB as a bedroom inside it.
-- Every room shares the exact same redo-log notebook and control file.
-- Since archiving copies that one shared notebook, you can't flip it on
-- for just one room—you need SYSDBA in CDB$ROOT and a full CDB restart.

-- Step 0 (in PowerShell, just once): make a folder to hold the saved logs.
--   docker exec oracle-xe mkdir -p /opt/oracle/oradata/fra

-- Step 1: peek at the current mode (spoiler: it starts as NOARCHIVELOG).
ARCHIVE LOG LIST;
SELECT log_mode FROM v$database;

-- Step 2: pick a spot for the backup logs. Set the size cap first!
-- The 2G ceiling stops old logs from eating the whole hard drive.
ALTER SYSTEM SET db_recovery_file_dest_size=2G SCOPE=BOTH;
ALTER SYSTEM SET db_recovery_file_dest='/opt/oracle/oradata/fra' SCOPE=BOTH;

-- Step 3: turn the whole database off, start it in MOUNT mode, flip the
-- archive switch on, and open all the doors again.
SHUTDOWN IMMEDIATE
STARTUP MOUNT
ALTER DATABASE ARCHIVELOG;
ALTER DATABASE OPEN;
ALTER PLUGGABLE DATABASE ALL OPEN;

-- Step 4: double-check our work (we want Archive Mode, ARCHIVELOG, READ WRITE).
ARCHIVE LOG LIST;
SELECT log_mode FROM v$database;
SELECT name, open_mode FROM v$pdbs;
SELECT SYSDATE FROM dual;
SHOW PARAMETER db_recovery_file_dest
