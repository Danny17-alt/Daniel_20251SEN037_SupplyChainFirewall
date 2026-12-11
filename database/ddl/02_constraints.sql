-- =====================================================================
-- Project : pkgShield - Open-Source Supply Chain Package Firewall
-- Student : Ishimwe Semuhungu Daniel | ID: 20251SEN037 | Group: tue
-- Course  : INSY 8311 Database Development with PL/SQL
-- Phase   : IV - Tables, data loading and validation
-- Script  : database/ddl/02_constraints.sql
-- Run as  : daniel_admin in tue_20251sen037_daniel_pkg_db
-- =====================================================================
-- Naming: pk_<table>, fk_<child>_<parent>, uq_<table>_<column>,
--         ck_<table>_<column>. No SYS_C... names.
-- Every constraint is created ENABLE VALIDATE (Oracle's default, written
-- out so it is visible). PK/UQ indexes go to the index tablespace.
--
-- Delete rules (decision table in data_dictionary.md):
--   CASCADE  : advisory -> its detail rows; affected -> events/versions;
--              build_project -> manifest_request
--   SET NULL : software_package -> manifest_request.package_id;
--              advisory -> decision.matched_ghsa_id
--   NO ACTION: software_package -> affected; manifest_request -> decision
-- =====================================================================
SET ECHO ON
WHENEVER SQLERROR EXIT SQL.SQLCODE

-- ---------------------------------------------------------------- ADVISORY
ALTER TABLE advisory ADD (
  CONSTRAINT pk_advisory PRIMARY KEY (ghsa_id)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT ck_advisory_ghsa_id
    CHECK (REGEXP_LIKE(ghsa_id, '^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$')) ENABLE VALIDATE,
  CONSTRAINT ck_advisory_severity_label
    CHECK (severity_label IN ('LOW', 'MODERATE', 'HIGH', 'CRITICAL')) ENABLE VALIDATE,
  CONSTRAINT ck_advisory_github_reviewed
    CHECK (github_reviewed IN ('Y', 'N')) ENABLE VALIDATE,
  CONSTRAINT ck_advisory_modified_at
    CHECK (modified_at >= published_at) ENABLE VALIDATE,
  CONSTRAINT ck_advisory_withdrawn_at
    CHECK (withdrawn_at IS NULL OR withdrawn_at >= published_at) ENABLE VALIDATE,
  CONSTRAINT ck_advisory_summary
    CHECK (summary = TRIM(summary)) ENABLE VALIDATE
);

-- ---------------------------------------------------------- ADVISORY_ALIAS
ALTER TABLE advisory_alias ADD (
  CONSTRAINT pk_advisory_alias PRIMARY KEY (ghsa_id, alias)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_advisory_alias_advisory FOREIGN KEY (ghsa_id)
    REFERENCES advisory (ghsa_id) ON DELETE CASCADE ENABLE VALIDATE,
  CONSTRAINT ck_advisory_alias_alias
    CHECK (REGEXP_LIKE(alias, '^[A-Z]{2,10}-[A-Za-z0-9.-]+$')) ENABLE VALIDATE
);

-- ------------------------------------------------------- ADVISORY_SEVERITY
ALTER TABLE advisory_severity ADD (
  CONSTRAINT pk_advisory_severity PRIMARY KEY (ghsa_id, severity_type)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_advisory_severity_advisory FOREIGN KEY (ghsa_id)
    REFERENCES advisory (ghsa_id) ON DELETE CASCADE ENABLE VALIDATE,
  CONSTRAINT ck_advisory_severity_severity_type
    CHECK (severity_type IN ('CVSS_V2', 'CVSS_V3', 'CVSS_V4')) ENABLE VALIDATE,
  CONSTRAINT ck_advisory_severity_cvss_vector
    CHECK (cvss_vector LIKE 'CVSS:%') ENABLE VALIDATE
);

-- ------------------------------------------------------------ ADVISORY_CWE
ALTER TABLE advisory_cwe ADD (
  CONSTRAINT pk_advisory_cwe PRIMARY KEY (ghsa_id, cwe)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_advisory_cwe_advisory FOREIGN KEY (ghsa_id)
    REFERENCES advisory (ghsa_id) ON DELETE CASCADE ENABLE VALIDATE,
  CONSTRAINT ck_advisory_cwe_cwe
    CHECK (REGEXP_LIKE(cwe, '^CWE-[0-9]+$')) ENABLE VALIDATE
);

-- ------------------------------------------------------ ADVISORY_REFERENCE
ALTER TABLE advisory_reference ADD (
  CONSTRAINT pk_advisory_reference PRIMARY KEY (ghsa_id, url)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_advisory_reference_advisory FOREIGN KEY (ghsa_id)
    REFERENCES advisory (ghsa_id) ON DELETE CASCADE ENABLE VALIDATE,
  CONSTRAINT ck_advisory_reference_ref_type
    CHECK (ref_type IN ('ADVISORY', 'ARTICLE', 'DETECTION', 'DISCUSSION', 'EVIDENCE',
                        'FIX', 'GIT', 'INTRODUCED', 'PACKAGE', 'REPORT', 'WEB')) ENABLE VALIDATE,
  CONSTRAINT ck_advisory_reference_url
    CHECK (url LIKE 'http://%' OR url LIKE 'https://%') ENABLE VALIDATE
);

-- -------------------------------------------------------- SOFTWARE_PACKAGE
-- Ecosystem list = the 12 found in the raw data (profile report).
ALTER TABLE software_package ADD (
  CONSTRAINT pk_software_package PRIMARY KEY (package_id)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT uq_software_package_ecosystem_name UNIQUE (ecosystem, package_name)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT ck_software_package_ecosystem
    CHECK (ecosystem IN ('npm', 'PyPI', 'Maven', 'Go', 'NuGet', 'Packagist', 'RubyGems',
                         'crates.io', 'Pub', 'Hex', 'SwiftURL', 'GitHub Actions')) ENABLE VALIDATE,
  CONSTRAINT ck_software_package_package_name
    CHECK (package_name = TRIM(package_name)) ENABLE VALIDATE
);

-- ---------------------------------------------------------------- AFFECTED
-- ghsa_id -> CASCADE : an affected entry is part of its advisory.
-- package_id -> NO ACTION : a package that an advisory names must not
-- disappear while that evidence exists.
ALTER TABLE affected ADD (
  CONSTRAINT pk_affected PRIMARY KEY (affected_id)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT uq_affected_ghsa_id_affected_no UNIQUE (ghsa_id, affected_no)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_affected_advisory FOREIGN KEY (ghsa_id)
    REFERENCES advisory (ghsa_id) ON DELETE CASCADE ENABLE VALIDATE,
  CONSTRAINT fk_affected_software_package FOREIGN KEY (package_id)
    REFERENCES software_package (package_id) ENABLE VALIDATE,
  CONSTRAINT ck_affected_affected_no
    CHECK (affected_no >= 1) ENABLE VALIDATE,
  CONSTRAINT ck_affected_range_type
    CHECK (range_type IN ('ECOSYSTEM', 'SEMVER', 'GIT')) ENABLE VALIDATE
);

-- ---------------------------------------------------------- AFFECTED_EVENT
ALTER TABLE affected_event ADD (
  CONSTRAINT pk_affected_event PRIMARY KEY (affected_id, event_no)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_affected_event_affected FOREIGN KEY (affected_id)
    REFERENCES affected (affected_id) ON DELETE CASCADE ENABLE VALIDATE,
  CONSTRAINT ck_affected_event_event_no
    CHECK (event_no >= 1) ENABLE VALIDATE,
  CONSTRAINT ck_affected_event_event_type
    CHECK (event_type IN ('introduced', 'fixed', 'last_affected', 'limit')) ENABLE VALIDATE
);

-- -------------------------------------------------------- AFFECTED_VERSION
ALTER TABLE affected_version ADD (
  CONSTRAINT pk_affected_version PRIMARY KEY (affected_id, version_value)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_affected_version_affected FOREIGN KEY (affected_id)
    REFERENCES affected (affected_id) ON DELETE CASCADE ENABLE VALIDATE
);

-- ----------------------------------------------------------- BUILD_PROJECT
ALTER TABLE build_project ADD (
  CONSTRAINT pk_build_project PRIMARY KEY (project_id)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT uq_build_project_project_code UNIQUE (project_code)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT ck_build_project_project_code
    CHECK (REGEXP_LIKE(project_code, '^PRJ-[0-9]{3}$')) ENABLE VALIDATE,
  CONSTRAINT ck_build_project_is_active
    CHECK (is_active IN ('Y', 'N')) ENABLE VALIDATE
);

-- -------------------------------------------------------- MANIFEST_REQUEST
-- project_id -> CASCADE : a request has no meaning without its project.
-- package_id -> SET NULL: if a catalog row is removed, the request stays;
--                         requested_name still says what was asked for.
ALTER TABLE manifest_request ADD (
  CONSTRAINT pk_manifest_request PRIMARY KEY (request_id)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_manifest_request_build_project FOREIGN KEY (project_id)
    REFERENCES build_project (project_id) ON DELETE CASCADE ENABLE VALIDATE,
  CONSTRAINT fk_manifest_request_software_package FOREIGN KEY (package_id)
    REFERENCES software_package (package_id) ON DELETE SET NULL ENABLE VALIDATE,
  CONSTRAINT ck_manifest_request_ecosystem
    CHECK (ecosystem IN ('npm', 'PyPI', 'Maven', 'Go', 'NuGet', 'Packagist', 'RubyGems',
                         'crates.io', 'Pub', 'Hex', 'SwiftURL', 'GitHub Actions')) ENABLE VALIDATE,
  CONSTRAINT ck_manifest_request_requested_name
    CHECK (requested_name = TRIM(requested_name)) ENABLE VALIDATE
);

-- ---------------------------------------------------------------- DECISION
-- request_id -> NO ACTION : a decision is security evidence. Deleting a
--                           request that has decisions must be refused.
-- matched_ghsa_id -> SET NULL : the decision survives if an advisory is
--                           removed; reason still holds the explanation.
ALTER TABLE decision ADD (
  CONSTRAINT pk_decision PRIMARY KEY (decision_id)
    USING INDEX TABLESPACE pkgshield_idx ENABLE VALIDATE,
  CONSTRAINT fk_decision_manifest_request FOREIGN KEY (request_id)
    REFERENCES manifest_request (request_id) ENABLE VALIDATE,
  CONSTRAINT fk_decision_advisory FOREIGN KEY (matched_ghsa_id)
    REFERENCES advisory (ghsa_id) ON DELETE SET NULL ENABLE VALIDATE,
  CONSTRAINT ck_decision_verdict
    CHECK (verdict IN ('APPROVED', 'REVIEW', 'BLOCKED')) ENABLE VALIDATE,
  CONSTRAINT ck_decision_risk_score
    CHECK (risk_score BETWEEN 0 AND 100) ENABLE VALIDATE,
  CONSTRAINT ck_decision_reason
    CHECK (verdict <> 'BLOCKED' OR reason IS NOT NULL) ENABLE VALIDATE
);

-- Status of every constraint (screenshot for Task 3)
COLUMN constraint_name FORMAT A40
COLUMN table_name FORMAT A20
SELECT table_name, constraint_name, constraint_type, status, validated
FROM   user_constraints
WHERE  constraint_name NOT LIKE 'SYS%'
ORDER  BY table_name, constraint_type, constraint_name;
