-- Project: pkgShield
-- Student: Ishimwe Semuhungu Daniel | 20251SEN037 | Group: tue
-- Phase: V - PL/SQL Development
-- Script: 04_pkg_shield.sql

CREATE OR REPLACE PACKAGE pkg_shield AUTHID DEFINER AS

    PROCEDURE submit_request (
        p_project_id IN build_project.project_id%TYPE,
        p_ecosystem  IN manifest_request.ecosystem%TYPE,
        p_name       IN manifest_request.requested_name%TYPE,
        p_version    IN manifest_request.requested_version%TYPE,
        p_user       IN manifest_request.requested_by%TYPE,
        p_request_id OUT manifest_request.request_id%TYPE
    );

    PROCEDURE evaluate_request (
        p_request_id IN manifest_request.request_id%TYPE,
        p_verdict OUT decision.verdict%TYPE
    );

    PROCEDURE evaluate_pending (
        p_count IN OUT PLS_INTEGER
    );

END pkg_shield;
/

CREATE OR REPLACE PACKAGE BODY pkg_shield AS

    -- Values that may change later are kept in one place.
    c_block_score  CONSTANT PLS_INTEGER := 80;
    c_review_score CONSTANT PLS_INTEGER := 40;

    FUNCTION fn_verdict (
        p_score IN NUMBER
    )
    RETURN VARCHAR2
    IS
    BEGIN
        IF p_score >= c_block_score THEN
            RETURN 'BLOCKED';
        ELSIF p_score >= c_review_score THEN
            RETURN 'REVIEW';
        ELSE
            RETURN 'APPROVED';
        END IF;
    END fn_verdict;


    PROCEDURE submit_request (
        p_project_id IN build_project.project_id%TYPE,
        p_ecosystem  IN manifest_request.ecosystem%TYPE,
        p_name       IN manifest_request.requested_name%TYPE,
        p_version    IN manifest_request.requested_version%TYPE,
        p_user       IN manifest_request.requested_by%TYPE,
        p_request_id OUT manifest_request.request_id%TYPE
    )
    IS
        v_active build_project.is_active%TYPE;
        e_inactive EXCEPTION;
        e_check EXCEPTION;
        PRAGMA EXCEPTION_INIT(e_check, -2290);
    BEGIN
        SELECT is_active
        INTO v_active
        FROM build_project
        WHERE project_id = p_project_id;

        IF v_active <> 'Y' THEN
            RAISE e_inactive;
        END IF;

        INSERT INTO manifest_request (
            project_id,
            package_id,
            ecosystem,
            requested_name,
            requested_version,
            requested_by
        )
        VALUES (
            p_project_id,
            fn_get_package_id(p_ecosystem, TRIM(p_name)),
            p_ecosystem,
            TRIM(p_name),
            p_version,
            p_user
        )
        RETURNING request_id INTO p_request_id;

    EXCEPTION
        WHEN e_inactive THEN
            RAISE_APPLICATION_ERROR(-20001, 'Project is inactive.');

        WHEN NO_DATA_FOUND THEN
            RAISE_APPLICATION_ERROR(-20002, 'Project does not exist.');

        WHEN e_check THEN
            RAISE_APPLICATION_ERROR(-20004, 'Invalid ecosystem or name.');

        WHEN OTHERS THEN
            RAISE;
    END submit_request;


    PROCEDURE evaluate_request (
        p_request_id IN manifest_request.request_id%TYPE,
        p_verdict OUT decision.verdict%TYPE
    )
    IS
        v_req   manifest_request%ROWTYPE;
        v_score decision.risk_score%TYPE;
    BEGIN
        SELECT *
        INTO v_req
        FROM manifest_request
        WHERE request_id = p_request_id
        FOR UPDATE;

        v_score := fn_risk_score(
            v_req.ecosystem,
            v_req.requested_name,
            v_req.requested_version
        );

        p_verdict := fn_verdict(v_score);

        INSERT INTO decision (
            request_id,
            verdict,
            risk_score,
            reason
        )
        VALUES (
            p_request_id,
            p_verdict,
            v_score,
            'Risk score ' || v_score
        );

    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            RAISE_APPLICATION_ERROR(-20003, 'Request does not exist.');

        WHEN OTHERS THEN
            RAISE;
    END evaluate_request;


    PROCEDURE evaluate_pending (
        p_count IN OUT PLS_INTEGER
    )
    IS
        CURSOR c_pending IS
            SELECT r.request_id
            FROM manifest_request r
            WHERE NOT EXISTS (
                SELECT 1
                FROM decision d
                WHERE d.request_id = r.request_id
            );

        TYPE t_ids IS TABLE OF manifest_request.request_id%TYPE;

        v_ids     t_ids;
        v_verdict decision.verdict%TYPE;
    BEGIN
        OPEN c_pending;

        LOOP
            FETCH c_pending BULK COLLECT INTO v_ids LIMIT 50;

            EXIT WHEN v_ids.COUNT = 0;

            FOR i IN 1 .. v_ids.COUNT LOOP
                SAVEPOINT sp_one;

                BEGIN
                    evaluate_request(v_ids(i), v_verdict);
                    p_count := p_count + 1;

                EXCEPTION
                    WHEN OTHERS THEN
                        ROLLBACK TO sp_one;

                        DBMS_OUTPUT.PUT_LINE(
                            'Request ' || v_ids(i) || ': ' || SQLERRM
                        );
                END;
            END LOOP;
        END LOOP;

        CLOSE c_pending;

    EXCEPTION
        WHEN OTHERS THEN
            IF c_pending%ISOPEN THEN
                CLOSE c_pending;
            END IF;
            RAISE;
    END evaluate_pending;

END pkg_shield;
/
SHOW ERRORS