-- Project: pkgShield
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037
-- Phase: V - PL/SQL tests
-- Script: 01_phase5_tests.sql
SET SERVEROUTPUT ON
SELECT SYS_CONTEXT('USERENV','CON_NAME') AS pdb, SYSDATE FROM dual;

DECLARE
  v_id     manifest_request.request_id%TYPE;
  v_v      decision.verdict%TYPE;
  v_before PLS_INTEGER;
  v_after  PLS_INTEGER;
  PROCEDURE try_submit(p_label VARCHAR2, p_proj NUMBER, p_eco VARCHAR2) IS
  BEGIN
    pkg_shield.submit_request(p_proj, p_eco, 'react', '1.0', 'dev_test', v_id);
    DBMS_OUTPUT.PUT_LINE(p_label || ': accepted');
  EXCEPTION
    WHEN OTHERS THEN DBMS_OUTPUT.PUT_LINE(p_label || ': ' || SQLERRM);
  END;
BEGIN
  try_submit('T1 no project (expect -20002)', 999999, 'npm');
  UPDATE build_project SET is_active = 'N' WHERE project_code = 'PRJ-001';
  SELECT project_id INTO v_id FROM build_project WHERE project_code = 'PRJ-001';
  try_submit('T2 inactive (expect -20001)', v_id, 'npm');
  ROLLBACK;
  try_submit('T3 bad ecosystem (expect -20004)', 1, 'badeco');
  BEGIN
    pkg_shield.evaluate_request(999999, v_v);
  EXCEPTION
    WHEN OTHERS THEN DBMS_OUTPUT.PUT_LINE('T4 (expect -20003): ' || SQLERRM);
  END;
  SELECT COUNT(*) INTO v_before FROM manifest_request;
  try_submit('T5 valid', 1, 'npm');
  ROLLBACK;
  SELECT COUNT(*) INTO v_after FROM manifest_request;
  DBMS_OUTPUT.PUT_LINE('T5 rollback: before ' || v_before || ', after ' || v_after);
  DBMS_OUTPUT.PUT_LINE('T6 typo (expect Y): ' || fn_is_typosquat('PyPI','djnago'));
  DBMS_OUTPUT.PUT_LINE('T7 real (expect N): ' || fn_is_typosquat('PyPI','django'));
END;
/