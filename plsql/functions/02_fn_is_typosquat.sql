-- Project: pkgShield - Open-Source Supply Chain Package Firewall
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037 | Group: tue
-- Phase: V - PL/SQL Development
-- Script: 02_fn_is_typosquat.sql

CREATE OR REPLACE FUNCTION fn_is_typosquat (
  p_ecosystem IN software_package.ecosystem%TYPE,
  p_name      IN software_package.package_name%TYPE
) RETURN VARCHAR2
IS
  c_max_distance CONSTANT PLS_INTEGER := 2;
  v_hits PLS_INTEGER;
BEGIN
  IF fn_get_package_id(p_ecosystem, p_name) IS NOT NULL THEN
    RETURN 'N';
  END IF;

  SELECT COUNT(*)
  INTO v_hits
  FROM software_package
  WHERE LOWER(ecosystem) = LOWER(p_ecosystem)
    AND UTL_MATCH.EDIT_DISTANCE(
          LOWER(package_name),
          LOWER(p_name)
        ) BETWEEN 1 AND c_max_distance;

  RETURN CASE WHEN v_hits > 0 THEN 'Y' ELSE 'N' END;

EXCEPTION
  WHEN OTHERS THEN
    RAISE_APPLICATION_ERROR(
      -20010, 'Typosquat check failed: ' || SQLERRM
    );
END;
/
SHOW ERRORS
