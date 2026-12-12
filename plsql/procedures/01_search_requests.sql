
-- ============================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : tue
-- Course  : INSY 8311 - Database Development with PL/SQL
-- Phase   : VI - Advanced Programming and Auditing
-- Script  : 01_search_requests.sql
-- ============================================================

CREATE OR REPLACE PROCEDURE search_requests(
  p_project_code IN  build_project.project_code%TYPE,
  p_sort         IN  VARCHAR2,
  p_result       OUT SYS_REFCURSOR) IS
BEGIN
  IF LOWER(p_sort) NOT IN ('requested_name','requested_at') THEN
    RAISE_APPLICATION_ERROR(-20030, 'Invalid sort column.');
  END IF;

  OPEN p_result FOR
    'SELECT r.requested_name, r.requested_version FROM manifest_request r
     JOIN build_project p ON p.project_id = r.project_id
     WHERE p.project_code = :code ORDER BY ' || p_sort ||
    ' FETCH FIRST 5 ROWS ONLY'
    USING p_project_code;
END;
/
SHOW ERRORS
