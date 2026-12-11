-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/ddl/03_indexes.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
-- Rule: every FK column needs an index whose LEADING column is the FK.
-- Already covered by a PK/UQ index (no extra index needed):
--   advisory_alias/severity/cwe/reference.ghsa_id -> leading col of PK
--   affected.ghsa_id          -> leading col of uq_affected_ghsa_id_affected_no
--   affected_event/version.affected_id -> leading col of PK
-- The indexes below cover the remaining FKs and the hot search paths.
-- Execution plan before/after: queries/index_plan_demo.sql (needs data).
-- =====================================================================
SET ECHO ON
WHENEVER SQLERROR EXIT SQL.SQLCODE

-- FK. Without it, deleting a package (NO ACTION check) scans all of AFFECTED.
CREATE INDEX idx_affected_package_id
  ON affected (package_id) TABLESPACE pkgshield_idx;

-- FK. ON DELETE CASCADE from build_project must find child rows fast.
CREATE INDEX idx_manifest_request_project_id
  ON manifest_request (project_id) TABLESPACE pkgshield_idx;

-- FK. ON DELETE SET NULL from software_package must find child rows fast.
CREATE INDEX idx_manifest_request_package_id
  ON manifest_request (package_id) TABLESPACE pkgshield_idx;

-- COMPOSITE. Covers FK request_id (leading column) AND the "latest
-- decision per request" lookup (ORDER BY decided_at DESC).
CREATE INDEX idx_decision_request_id_decided_at
  ON decision (request_id, decided_at) TABLESPACE pkgshield_idx;

-- FK. ON DELETE SET NULL from advisory.
CREATE INDEX idx_decision_matched_ghsa_id
  ON decision (matched_ghsa_id) TABLESPACE pkgshield_idx;

-- FUNCTION-BASED + composite. The gate looks up a requested name
-- case-insensitively: PyPI treats "Django" and "django" as one package.
-- A plain index on package_name cannot serve LOWER(package_name) = ...
CREATE INDEX idx_software_package_lower_name
  ON software_package (ecosystem, LOWER(package_name)) TABLESPACE pkgshield_idx;

-- Date-range reporting (advisories per month, BI views later).
CREATE INDEX idx_advisory_published_at
  ON advisory (published_at) TABLESPACE pkgshield_idx;

-- Firewall history per project and time window.
CREATE INDEX idx_manifest_request_requested_at
  ON manifest_request (requested_at) TABLESPACE pkgshield_idx;

COLUMN index_name FORMAT A38
COLUMN table_name FORMAT A20
COLUMN tablespace_name FORMAT A14
SELECT table_name, index_name, index_type, uniqueness, tablespace_name, status
FROM   user_indexes
WHERE  table_name NOT LIKE 'SYS%'
  AND  index_type <> 'LOB'
ORDER  BY table_name, index_name;
