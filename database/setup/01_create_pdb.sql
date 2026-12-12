-- =====================================================================
-- Name    : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : Tue
-- Project : pkgShield (open-source supply chain package firewall)
-- Script  : 01_create_pdb.sql  (Phase III, Task 1)
-- Run as  : SYS as SYSDBA, connected to CDB$ROOT (service XE)
-- =====================================================================

-- First, stand in the main lobby (CDB$ROOT). You cannot build a new room
-- while standing inside another room, or Oracle gets grumpy.
ALTER SESSION SET CONTAINER = CDB$ROOT;

-- Name rule: group_studentid_firstname_project_db (29 letters, max is 30).
-- We trimmed the project name to "pkg" so it squeezes in under the wire.
-- Oracle forces us to name a starter admin here, so pdb_adm is just a
-- temporary placeholder until we make the real boss in 02_create_user.sql.
-- FILE_NAME_CONVERT copies the starter template files into a brand-new folder.
CREATE PLUGGABLE DATABASE tue_20251sen037_daniel_pkg_db
  ADMIN USER pdb_adm IDENTIFIED BY <your_password>
  FILE_NAME_CONVERT = (
    '/opt/oracle/oradata/XE/pdbseed/',
    '/opt/oracle/oradata/XE/tue_20251sen037_daniel_pkg_db/'
  );

-- A brand-new PDB wakes up locked (MOUNTED), so let's unlock the door.
ALTER PLUGGABLE DATABASE tue_20251sen037_daniel_pkg_db OPEN;

-- Tell Oracle to remember the door is open so it stays open after a reboot.
ALTER PLUGGABLE DATABASE tue_20251sen037_daniel_pkg_db SAVE STATE;
