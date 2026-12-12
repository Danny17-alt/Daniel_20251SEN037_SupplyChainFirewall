
-- ============================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : tue
-- Course  : INSY 8311 - Database Development with PL/SQL
-- Phase   : VI - Advanced Programming and Auditing
-- Script  : 02_phase6_rule.sql
-- ============================================================

SET SERVEROUTPUT ON

DECLARE
  PROCEDURE t(p_label VARCHAR2, p_date DATE, p_sql VARCHAR2) IS
  BEGIN
    pkg_rules.g_test_date := p_date;
    EXECUTE IMMEDIATE p_sql;
    DBMS_OUTPUT.PUT_LINE(p_label || ': allowed');
    ROLLBACK;
  EXCEPTION
    WHEN OTHERS THEN
      DBMS_OUTPUT.PUT_LINE(p_label || ': ' || SQLERRM);
  END;
BEGIN
  t('Mon INSERT', DATE '2026-12-14',
    q'[INSERT INTO manifest_request (project_id,ecosystem,requested_name,requested_version,requested_by) VALUES (1,'npm','react','1.0','dev_test')]');

  t('Mon UPDATE', DATE '2026-12-14',
    'UPDATE build_project SET team_label = team_label WHERE project_id = 1');

  t('Mon DELETE', DATE '2026-12-14',
    'DELETE FROM decision WHERE ROWNUM = 1');

  t('Weekend INSERT', DATE '2026-12-13',
    q'[INSERT INTO manifest_request (project_id,ecosystem,requested_name,requested_version,requested_by) VALUES (1,'npm','react','1.0','dev_test')]');

  t('Holiday Sat INSERT', DATE '2027-01-02',
    q'[INSERT INTO manifest_request (project_id,ecosystem,requested_name,requested_version,requested_by) VALUES (1,'npm','react','1.0','dev_test')]');

  pkg_rules.g_test_date := NULL;
END;
/

SELECT db_user, logged_at, table_name, operation, result
FROM audit_log
ORDER BY log_id;
