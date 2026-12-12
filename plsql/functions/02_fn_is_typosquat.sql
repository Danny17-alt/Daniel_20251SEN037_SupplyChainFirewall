-- Project: pkgShield
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037
-- Phase: V - PL/SQL Development
-- Script: 02_fn_is_typosquat.sql

CREATE OR REPLACE FUNCTION fn_is_typosquat (
    p_ecosystem IN software_package.ecosystem%TYPE,
    p_name      IN software_package.package_name%TYPE
)
RETURN BOOLEAN
IS
    v_package_id software_package.package_id%TYPE;
    v_matches    PLS_INTEGER;
BEGIN
    v_package_id := fn_get_package_id(p_ecosystem, p_name);

    IF v_package_id IS NOT NULL THEN
        RETURN FALSE;
    END IF;

    SELECT COUNT(*)
    INTO v_matches
    FROM software_package
    WHERE ecosystem = p_ecosystem
      AND UTL_MATCH.EDIT_DISTANCE(package_name, p_name) <= 2;

    RETURN v_matches > 0;

EXCEPTION
    WHEN OTHERS THEN
        RAISE;
END fn_is_typosquat;
/
SHOW ERRORS