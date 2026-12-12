-- Project: pkgShield
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037
-- Phase: V - PL/SQL Development
-- Script: 03_fn_risk_score.sql

CREATE OR REPLACE FUNCTION fn_risk_score (
    p_ecosystem IN software_package.ecosystem%TYPE,
    p_name      IN software_package.package_name%TYPE,
    p_version   IN manifest_request.requested_version%TYPE
)
RETURN NUMBER
IS
    v_package_id software_package.package_id%TYPE;
    v_matches    PLS_INTEGER;
BEGIN
    v_package_id := fn_get_package_id(p_ecosystem, p_name);

    IF v_package_id IS NULL THEN
        IF fn_is_typosquat(p_ecosystem, p_name) THEN
            RETURN 60;
        ELSE
            RETURN 0;
        END IF;
    END IF;

    -- Check explicit affected versions and vulnerable event boundaries.
    SELECT COUNT(*)
    INTO v_matches
    FROM affected a
    JOIN advisory ad
      ON ad.ghsa_id = a.ghsa_id
    WHERE a.package_id = v_package_id
      AND ad.withdrawn_at IS NULL
      AND (
          EXISTS (
              SELECT 1
              FROM affected_version av
              WHERE av.affected_id = a.affected_id
                AND av.version_value = p_version
          )
          OR EXISTS (
              SELECT 1
              FROM affected_event ae
              WHERE ae.affected_id = a.affected_id
                AND ae.event_type IN ('introduced', 'last_affected')
                AND ae.event_value = p_version
          )
          OR (
              EXISTS (
                  SELECT 1
                  FROM affected_event ae
                  WHERE ae.affected_id = a.affected_id
                    AND ae.event_type = 'introduced'
                    AND ae.event_value = '0'
              )
              AND NOT EXISTS (
                  SELECT 1
                  FROM affected_event ae
                  WHERE ae.affected_id = a.affected_id
                    AND ae.event_type IN ('fixed', 'last_affected', 'limit')
              )
          )
      );

    IF v_matches > 0 THEN
        RETURN 100;
    END IF;

    -- The package has an active advisory, but the requested version
    -- did not match the explicit vulnerable-version checks above.
    SELECT COUNT(*)
    INTO v_matches
    FROM affected a
    JOIN advisory ad
      ON ad.ghsa_id = a.ghsa_id
    WHERE a.package_id = v_package_id
      AND ad.withdrawn_at IS NULL;

    IF v_matches > 0 THEN
        RETURN 50;
    END IF;

    RETURN 0;

EXCEPTION
    WHEN OTHERS THEN
        RAISE;
END fn_risk_score;
/
SHOW ERRORS