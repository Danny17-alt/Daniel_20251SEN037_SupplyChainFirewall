
-- ============================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel
-- ID      : 20251SEN037
-- Group   : tue
-- Course  : INSY 8311 - Database Development with PL/SQL
-- Phase   : VII - Documentation, Innovation and Final Presentation
-- Script  : 01_alert_job.sql
-- ============================================================

CREATE TABLE security_alert (
  alert_id    NUMBER GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_security_alert PRIMARY KEY,
  decision_id NUMBER NOT NULL CONSTRAINT uq_security_alert_decision_id UNIQUE,
  message     VARCHAR2(400) NOT NULL,
  created_at  TIMESTAMP DEFAULT SYSTIMESTAMP NOT NULL);

CREATE OR REPLACE PROCEDURE raise_alerts IS
BEGIN
  INSERT INTO security_alert (decision_id, message)
  SELECT d.decision_id,
         'BLOCKED: ' || r.requested_name || ' ' || r.requested_version
  FROM decision d
  JOIN manifest_request r ON r.request_id = d.request_id
  WHERE d.verdict = 'BLOCKED'
  AND NOT EXISTS (SELECT 1 FROM security_alert a
                  WHERE a.decision_id = d.decision_id);
  COMMIT;
EXCEPTION
  WHEN OTHERS THEN ROLLBACK; RAISE;
END;
/

BEGIN
  DBMS_SCHEDULER.CREATE_JOB(
    job_name => 'JOB_RAISE_ALERTS', job_type => 'STORED_PROCEDURE',
    job_action => 'RAISE_ALERTS', repeat_interval => 'FREQ=MINUTELY',
    enabled => TRUE);
END;
/
