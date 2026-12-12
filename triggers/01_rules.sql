
-- ============================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : tue
-- Course  : INSY 8311 - Database Development with PL/SQL
-- Phase   : VI - Advanced Programming and Auditing
-- Script  : 01_rules.sql
-- ============================================================

CREATE TABLE holidays (
  holiday_date DATE CONSTRAINT pk_holidays PRIMARY KEY,
  holiday_name VARCHAR2(60) NOT NULL);

INSERT INTO holidays VALUES (DATE '2027-01-01', 'New Year');
INSERT INTO holidays VALUES (DATE '2027-01-02', 'Day after New Year');
COMMIT;

CREATE TABLE audit_log (
  log_id     NUMBER GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_audit_log PRIMARY KEY,
  db_user    VARCHAR2(128) DEFAULT USER NOT NULL,
  logged_at  TIMESTAMP DEFAULT SYSTIMESTAMP NOT NULL,
  table_name VARCHAR2(30) NOT NULL,
  operation  VARCHAR2(10) NOT NULL,
  result     VARCHAR2(7) NOT NULL
             CONSTRAINT ck_audit_log_result CHECK (result IN ('ALLOWED','DENIED')));

CREATE OR REPLACE PACKAGE pkg_rules AS
  g_test_date DATE;  -- tests only; NULL = real date
  FUNCTION fn_is_restricted(p_date DATE) RETURN VARCHAR2;
  PROCEDURE log_attempt(p_table VARCHAR2, p_op VARCHAR2, p_result VARCHAR2);
  PROCEDURE check_dml(p_table VARCHAR2, p_op VARCHAR2);
END;
/

CREATE OR REPLACE PACKAGE BODY pkg_rules AS
  FUNCTION fn_is_restricted(p_date DATE) RETURN VARCHAR2 IS
    v_hol PLS_INTEGER;
  BEGIN
    SELECT COUNT(*)
    INTO v_hol
    FROM holidays
    WHERE holiday_date = TRUNC(p_date);

    IF v_hol > 0
       OR TO_CHAR(p_date, 'DY', 'NLS_DATE_LANGUAGE=ENGLISH') NOT IN ('SAT', 'SUN')
    THEN
      RETURN 'Y';
    END IF;

    RETURN 'N';
  END;

  PROCEDURE log_attempt(p_table VARCHAR2, p_op VARCHAR2, p_result VARCHAR2) IS
    PRAGMA AUTONOMOUS_TRANSACTION;
  BEGIN
    INSERT INTO audit_log (table_name, operation, result)
    VALUES (p_table, p_op, p_result);

    COMMIT;
  END;

  PROCEDURE check_dml(p_table VARCHAR2, p_op VARCHAR2) IS
  BEGIN
    IF fn_is_restricted(NVL(g_test_date, SYSDATE)) = 'Y' THEN
      log_attempt(p_table, p_op, 'DENIED');

      RAISE_APPLICATION_ERROR(
        -20100,
        'Changes are not allowed on weekdays or public holidays.'
      );
    ELSE
      log_attempt(p_table, p_op, 'ALLOWED');
    END IF;
  END;
END;
/

SHOW ERRORS
