-- Project: pkgShield - Open-Source Supply Chain Package Firewall
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037 | Group: tue
-- Phase: V - PL/SQL Development
-- Script: 03_fn_risk_score.sql

CREATE OR REPLACE FUNCTION fn_risk_score (
  p_ecosystem IN software_package.ecosystem%TYPE,
  p_name      IN software_package.package_name%TYPE,
  p_version   IN affected_version.version_value%TYPE
) RETURN NUMBER
IS
  v_exact PLS_INTEGER;
  v_any   PLS_INTEGER;
BEGIN

  -- Exact vulnerable version or an unbounded affected range
  SELECT COUNT(DISTINCT a.affected_id)
  INTO v_exact
  FROM software_package sp
  JOIN affected a
    ON a.package_id = sp.package_id
  JOIN advisory adv
    ON adv.ghsa_id = a.ghsa_id
  WHERE LOWER(sp.ecosystem) = LOWER(p_ecosystem)
    AND LOWER(sp.package_name) = LOWER(p_name)
    AND adv.withdrawn_at IS NULL
    AND (
      EXISTS (
        SELECT 1
        FROM affected_version av
        WHERE av.affected_id = a.affected_id
          AND av.version_value = p_version
      )
      OR EXISTS (
        SELECT 1
        FROM affected_event e
        WHERE e.affected_id = a.affected_id
          AND e.event_type IN ('introduced', 'last_affected')
          AND e.event_value = p_version
      )
      OR (
        EXISTS (
          SELECT 1
          FROM affected_event e
          WHERE e.affected_id = a.affected_id
            AND e.event_type = 'introduced'
            AND e.event_value = '0'
        )
        AND NOT EXISTS (
          SELECT 1
          FROM affected_event e
          WHERE e.affected_id = a.affected_id
            AND e.event_type IN ('fixed', 'last_affected', 'limit')
        )
      )
    );

  -- Any active advisory affecting this package
  SELECT COUNT(DISTINCT a.affected_id)
  INTO v_any
  FROM software_package sp
  JOIN affected a
    ON a.package_id = sp.package_id
  JOIN advisory adv
    ON adv.ghsa_id = a.ghsa_id
  WHERE LOWER(sp.ecosystem) = LOWER(p_ecosystem)
    AND LOWER(sp.package_name) = LOWER(p_name)
    AND adv.withdrawn_at IS NULL;

  IF v_exact > 0 THEN
    RETURN 100;

  ELSIF fn_is_typosquat(p_ecosystem, p_name) = 'Y' THEN
    RETURN 60;

  ELSIF v_any > 0 THEN
    RETURN 50;

  ELSE
    RETURN 0;
  END IF;

EXCEPTION
  WHEN OTHERS THEN
    RAISE_APPLICATION_ERROR(
      -20010, 'Risk check failed: ' || SQLERRM
    );
END;
/
SHOW ERRORS
