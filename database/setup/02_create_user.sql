-- =====================================================================
-- Name    : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : Tue
-- Project : pkgShield (open-source supply chain package firewall)
-- Script  : 02_create_user.sql  (Phase III, Task 2)
-- Run as  : SYS as SYSDBA, connected to CDB$ROOT (service XE)
-- =====================================================================

-- Step inside our new PDB. Remember to run this from the XE root service,
-- not XEPDB1, or this door won't open.
ALTER SESSION SET CONTAINER = tue_20251sen037_daniel_pkg_db;

-- Class rule: username is firstname_admin. Put your own password below.
-- Super easy to guess—fine for school labs, terrible idea in real life!
CREATE USER daniel_admin IDENTIFIED BY <your_password>;

-- Hand daniel_admin the DBA keys, but only inside this PDB.
GRANT DBA TO daniel_admin;
