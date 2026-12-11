-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/ddl/04_views.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
SET ECHO ON
WHENEVER SQLERROR EXIT SQL.SQLCODE

-- 1. REPORTING VIEW (joins 5 tables)
-- One readable line per (advisory, affected package): CVE ids, severity,
-- package and its version events. What an analyst reads first.
CREATE OR REPLACE VIEW vw_advisory_package_report AS
SELECT a.ghsa_id,
       (SELECT LISTAGG(al.alias, ', ') WITHIN GROUP (ORDER BY al.alias)
        FROM   advisory_alias al
        WHERE  al.ghsa_id = a.ghsa_id)                         AS cve_ids,
       a.severity_label,
       p.ecosystem,
       p.package_name,
       (SELECT LISTAGG(e.event_type || ' ' || e.event_value, '; ')
                 WITHIN GROUP (ORDER BY e.event_no)
        FROM   affected_event e
        WHERE  e.affected_id = f.affected_id)                  AS version_events,
       f.last_known_range,
       CAST(a.published_at AS DATE)                            AS published_on,
       CASE WHEN a.withdrawn_at IS NULL THEN 'ACTIVE' ELSE 'WITHDRAWN' END AS advisory_status
FROM   advisory a
JOIN   affected f          ON f.ghsa_id    = a.ghsa_id
JOIN   software_package p  ON p.package_id = f.package_id;

-- 2. SUMMARY VIEW (GROUP BY)
-- Active (not withdrawn) advisories and packages per ecosystem and severity.
CREATE OR REPLACE VIEW vw_severity_by_ecosystem AS
SELECT p.ecosystem,
       a.severity_label,
       COUNT(DISTINCT a.ghsa_id)    AS advisories,
       COUNT(DISTINCT p.package_id) AS packages_hit
FROM   advisory a
JOIN   affected f          ON f.ghsa_id    = a.ghsa_id
JOIN   software_package p  ON p.package_id = f.package_id
WHERE  a.withdrawn_at IS NULL
GROUP  BY p.ecosystem, a.severity_label;

-- 3. PROTECTED VIEW: WITH READ ONLY
-- The feed the firewall reads: one row per package with its worst active
-- severity. Read-only because the gate must never change evidence
-- through it; writes go to the base tables via the PL/SQL package only.
CREATE OR REPLACE VIEW vw_firewall_feed AS
SELECT p.package_id,
       p.ecosystem,
       p.package_name,
       COUNT(DISTINCT a.ghsa_id) AS active_advisories,
       MAX(CASE a.severity_label
             WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3
             WHEN 'MODERATE' THEN 2 ELSE 1 END) AS worst_severity_rank
FROM   software_package p
JOIN   affected f ON f.package_id = p.package_id
JOIN   advisory a ON a.ghsa_id    = f.ghsa_id
WHERE  a.withdrawn_at IS NULL
GROUP  BY p.package_id, p.ecosystem, p.package_name
WITH READ ONLY;

-- 4. PROTECTED VIEW: WITH CHECK OPTION
-- Teams only see and add ACTIVE projects. CHECK OPTION rejects any insert
-- or update through the view that would produce an inactive project
-- (a row the view itself could not show) -> ORA-01402.
CREATE OR REPLACE VIEW vw_active_project AS
SELECT project_id, project_code, project_name, team_label, is_active, created_on
FROM   build_project
WHERE  is_active = 'Y'
WITH CHECK OPTION CONSTRAINT ck_vw_active_project;

-- 5. Latest decision per request (window function, L13 preview).
-- Requests with no decision yet show verdict PENDING.
CREATE OR REPLACE VIEW vw_request_latest_decision AS
SELECT r.request_id,
       b.project_code,
       r.ecosystem,
       r.requested_name,
       r.requested_version,
       r.requested_at,
       NVL(d.verdict, 'PENDING') AS verdict,
       d.risk_score,
       d.matched_ghsa_id,
       d.decided_at
FROM   manifest_request r
JOIN   build_project b ON b.project_id = r.project_id
LEFT JOIN (
       SELECT dd.*,
              ROW_NUMBER() OVER (PARTITION BY dd.request_id
                                 ORDER BY dd.decided_at DESC, dd.decision_id DESC) AS rn
       FROM   decision dd
     ) d ON d.request_id = r.request_id AND d.rn = 1;

COLUMN view_name FORMAT A30
SELECT view_name, read_only FROM user_views ORDER BY view_name;
