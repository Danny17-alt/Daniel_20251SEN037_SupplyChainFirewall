ALTER SESSION SET tracefile_identifier = 'tx1';
EXEC DBMS_SESSION.SESSION_TRACE_ENABLE(waits => TRUE, binds => TRUE);
DECLARE v_id NUMBER; v_v VARCHAR2(10);
BEGIN
  pkg_shield.submit_request(1,'npm','react','1.0','dev_test',v_id);
  pkg_shield.evaluate_request(v_id, v_v);
  ROLLBACK;
END;
/
EXEC DBMS_SESSION.SESSION_TRACE_DISABLE;
SELECT value FROM v$diag_info WHERE name = 'Default Trace File';

ALTER SESSION SET tracefile_identifier = 'tx2';
EXEC DBMS_SESSION.SESSION_TRACE_ENABLE(waits => TRUE, binds => TRUE);
DECLARE v_n PLS_INTEGER := 0;
BEGIN
  pkg_shield.evaluate_pending(v_n);
  ROLLBACK;
END;
/
EXEC DBMS_SESSION.SESSION_TRACE_DISABLE;
SELECT value FROM v$diag_info WHERE name = 'Default Trace File';