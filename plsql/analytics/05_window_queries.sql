-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : V - PL/SQL Development
-- Script  : 05_window_queries.sql
-- Purpose : Business analytics using SQL window functions
-- =====================================================================

-- Q1: Which projects request the most blocked packages?
SELECT p.project_code,
       COUNT(*) AS blocked,
       RANK() OVER (ORDER BY COUNT(*) DESC) AS rnk
FROM build_project p
JOIN manifest_request r
  ON r.project_id = p.project_id
JOIN decision d
  ON d.request_id = r.request_id
WHERE d.verdict = 'BLOCKED'
GROUP BY p.project_code
ORDER BY rnk;

-- PRJ-003 has most blocked requests (20): review that team's dependencies first.


-- Q2: Are advisories rising month to month?
SELECT mth,
       n,
       n - LAG(n) OVER (ORDER BY mth) AS change
FROM (
    SELECT TRUNC(published_at, 'MM') AS mth,
           COUNT(*) AS n
    FROM advisory
    WHERE withdrawn_at IS NULL
    GROUP BY TRUNC(published_at, 'MM')
)
ORDER BY mth;

-- Feb +84, Mar -73: varies by month, too short for a trend.


-- Q3: How does each project's request volume build up?
SELECT project_id,
       requested_at,
       requested_name,
       COUNT(*) OVER (
           PARTITION BY project_id
           ORDER BY requested_at
       ) AS running_total
FROM manifest_request
ORDER BY project_id, requested_at
FETCH FIRST 15 ROWS ONLY;

-- Running total shows how fast a project adds dependencies.