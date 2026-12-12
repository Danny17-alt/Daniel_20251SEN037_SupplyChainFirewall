-- Project: pkgShield - Open-Source Supply Chain Package Firewall
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037 | Group: tue
-- Phase: V - PL/SQL Development
-- Script: 01_fn_get_package_id.sql

CREATE OR REPLACE FUNCTION fn_get_package_id (
  p_ecosystem IN software_package.ecosystem%TYPE,
  p_name      IN software_package.package_name%TYPE
) RETURN software_package.package_id%TYPE
IS
  v_id software_package.package_id%TYPE;
BEGIN
  SELECT package_id
  INTO v_id
  FROM software_package
  WHERE LOWER(ecosystem) = LOWER(p_ecosystem)
    AND LOWER(package_name) = LOWER(p_name);

  RETURN v_id;

EXCEPTION
  WHEN NO_DATA_FOUND THEN
    RETURN NULL;
  WHEN OTHERS THEN
    RAISE_APPLICATION_ERROR(
      -20010, 'Package lookup failed: ' || SQLERRM
    );
END;
/
SHOW ERRORS
