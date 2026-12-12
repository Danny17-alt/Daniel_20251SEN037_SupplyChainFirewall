-- ============================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : VI - Auditing
-- Script  : queries/01_audit_log_queries.sql
-- ============================================================

-- 1. Full audit trail, newest first
SELECT log_id, db_user, logged_at, table_name, operation, result
FROM   audit_log
ORDER  BY log_id DESC;

-- 2. Only denied attempts
SELECT db_user, logged_at, table_name, operation
FROM   audit_log
WHERE  result = 'DENIED'
ORDER  BY logged_at DESC;

-- 3. Attempts per user, table and result
SELECT db_user, table_name, result, COUNT(*) AS attempts
FROM   audit_log
GROUP  BY db_user, table_name, result
ORDER  BY db_user, table_name, result;

-- 4. Denied attempts per user per day (database time is UTC)
SELECT db_user, TRUNC(logged_at) AS day, COUNT(*) AS denied
FROM   audit_log
WHERE  result = 'DENIED'
GROUP  BY db_user, TRUNC(logged_at)
ORDER  BY day DESC, db_user;
