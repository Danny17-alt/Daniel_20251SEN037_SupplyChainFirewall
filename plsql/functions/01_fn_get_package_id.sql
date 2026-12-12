-- Project: pkgShield
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037
-- Phase: V - PL/SQL Development
-- Script: 01_fn_get_package_id.sql

CREATE OR REPLACE FUNCTION fn_get_package_id (
    p_ecosystem IN software_package.ecosystem%TYPE,
    p_name      IN software_package.package_name%TYPE
)
RETURN software_package.package_id%TYPE
IS
    v_package_id software_package.package_id%TYPE;
BEGIN
    SELECT package_id
    INTO v_package_id
    FROM software_package
    WHERE ecosystem = p_ecosystem
      AND package_name = p_name;

    RETURN v_package_id;

EXCEPTION
    WHEN NO_DATA_FOUND THEN
        RETURN NULL;

    WHEN TOO_MANY_ROWS THEN
        RAISE_APPLICATION_ERROR(
            -20010,
            'Multiple matching packages found.'
        );

    WHEN OTHERS THEN
        RAISE;
END fn_get_package_id;
/
SHOW ERRORS