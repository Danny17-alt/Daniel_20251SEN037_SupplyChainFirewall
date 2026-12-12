
-- ============================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : tue
-- Course  : INSY 8311 - Database Development with PL/SQL
-- Phase   : VI - Advanced Programming and Auditing
-- Script  : 02_triggers.sql
-- ============================================================

CREATE OR REPLACE TRIGGER trg_project_rule
BEFORE INSERT OR UPDATE OR DELETE ON build_project
BEGIN
  pkg_rules.check_dml('BUILD_PROJECT',
    CASE WHEN INSERTING THEN 'INSERT' WHEN UPDATING THEN 'UPDATE' ELSE 'DELETE' END);
END;
/

CREATE OR REPLACE TRIGGER trg_decision_rule
BEFORE INSERT OR UPDATE OR DELETE ON decision
BEGIN
  pkg_rules.check_dml('DECISION',
    CASE WHEN INSERTING THEN 'INSERT' WHEN UPDATING THEN 'UPDATE' ELSE 'DELETE' END);
END;
/

CREATE OR REPLACE TRIGGER trg_request_rule
FOR INSERT OR UPDATE OR DELETE ON manifest_request
COMPOUND TRIGGER
  v_op VARCHAR2(10);

  BEFORE STATEMENT IS
  BEGIN
    v_op := CASE WHEN INSERTING THEN 'INSERT' WHEN UPDATING THEN 'UPDATE' ELSE 'DELETE' END;

    IF pkg_rules.fn_is_restricted(NVL(pkg_rules.g_test_date, SYSDATE)) = 'Y' THEN
      pkg_rules.check_dml('MANIFEST_REQUEST', v_op);
    END IF;
  END BEFORE STATEMENT;

  AFTER STATEMENT IS
  BEGIN
    pkg_rules.log_attempt('MANIFEST_REQUEST', v_op, 'ALLOWED');
  END AFTER STATEMENT;
END;
/

SHOW ERRORS
