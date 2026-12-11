-- =====================================================================
-- Name    : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : Tue
-- Project : pkgShield (open-source supply chain package firewall)
-- Script  : 03_tablespaces.sql  (Phase III, Task 3)
-- Run as  : SYS as SYSDBA, connected to CDB$ROOT (service XE)
-- =====================================================================

-- Hop into our PDB before building storage rooms.
ALTER SESSION SET CONTAINER = tue_20251sen037_daniel_pkg_db;

-- Main data bucket: starts at 100M, grows by 10M chunks, stops at 1G.
-- We spell out the full file path because this Oracle XE box doesn't
-- have a default folder set (skip it and Oracle yells ORA-02236).
CREATE TABLESPACE pkgshield_data
  DATAFILE '/opt/oracle/oradata/XE/tue_20251sen037_daniel_pkg_db/pkgshield_data01.dbf'
  SIZE 100M AUTOEXTEND ON NEXT 10M MAXSIZE 1G;

-- Index bucket (helps us find stuff fast): starts at 50M, +10M at a time, max 500M.
CREATE TABLESPACE pkgshield_idx
  DATAFILE '/opt/oracle/oradata/XE/tue_20251sen037_daniel_pkg_db/pkgshield_idx01.dbf'
  SIZE 50M AUTOEXTEND ON NEXT 10M MAXSIZE 500M;

-- Scratchpad bucket for sorting & temp work: starts at 50M, +10M at a time, max 500M.
CREATE TEMPORARY TABLESPACE pkgshield_temp
  TEMPFILE '/opt/oracle/oradata/XE/tue_20251sen037_daniel_pkg_db/pkgshield_temp01.dbf'
  SIZE 50M AUTOEXTEND ON NEXT 10M MAXSIZE 500M;

-- Give daniel_admin these new buckets as their home base and remove
-- the space limits on data and indexes so they never run out of room.
ALTER USER daniel_admin
  DEFAULT TABLESPACE pkgshield_data
  TEMPORARY TABLESPACE pkgshield_temp
  QUOTA UNLIMITED ON pkgshield_data
  QUOTA UNLIMITED ON pkgshield_idx;
