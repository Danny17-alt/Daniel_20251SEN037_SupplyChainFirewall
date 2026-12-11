# pkgShield: Physical and Logical Data Dictionary (Phase IV)

Oracle physical implementation of the Phase II 3NF design, extended with three declared synthetic firewall tables (`BUILD_PROJECT`, `MANIFEST_REQUEST`, `DECISION`). All 12 tables reside in tablespace `pkgshield_data` (indexes in `pkgshield_idx`) inside PDB `tue_20251sen037_daniel_pkg_db`. See `normalization.md` for how the 9 source tables were derived and `erd.png` for the updated crow's-foot ERD.

## Changes from Phase II Logical Design

| Phase II Name | Phase IV Physical Name | Reason for Change |
|---|---|---|
| `PACKAGE` | `SOFTWARE_PACKAGE` | `PACKAGE` is a PL/SQL reserved keyword; this project also builds PL/SQL packages. |
| `ADVISORY_SEVERITY.Vector` | `ADVISORY_SEVERITY.cvss_vector` | `VECTOR` is a data type keyword in Oracle 23ai/26ai. |
| `AFFECTED_VERSION.Version` | `AFFECTED_VERSION.version_value` | Avoids generic keyword-like column naming. |
| `AFFECTED` (no item order) | Added `affected_no NUMBER(3)` | Captures the 1-based position in the JSON `affected[]` array (`uq_affected_ghsa_id_affected_no`) so the loader can attach child events and versions deterministically. |
| — | `BUILD_PROJECT`, `MANIFEST_REQUEST`, `DECISION` | Declared synthetic firewall tables (no raw OSV source exists) required so the firewall can receive package requests, record risk verdicts, and support Phase V/VI DML. |

---

## Part A: Real Data Tables — GitHub Advisory Database (OSV JSON)

### 1. ADVISORY

- **Purpose:** Stores one GitHub Security Advisory (one source OSV JSON file).
- **Normalization (3NF):** Every non-key attribute depends solely on `ghsa_id`. Multi-valued attributes (aliases, CVSS vectors, CWEs, references, affected packages) are separated into child tables.
- **Keys:** Natural primary key `ghsa_id` (`GHSA-xxxx-xxxx-xxxx`), globally unique across GitHub Advisories.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `ghsa_id` | `VARCHAR2(30)` | No | `pk_advisory`, `ck_advisory_ghsa_id` | Natural PK from OSV `id`; `CHECK` enforces `^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$`. |
| `schema_version` | `VARCHAR2(10)` | No | `NOT NULL` | OSV schema version (e.g. `1.4.0`) for format traceability. |
| `summary` | `VARCHAR2(300)` | No | `NOT NULL`, `ck_advisory_summary` | One-line title of the advisory; `CHECK (summary = TRIM(summary))` prevents untrimmed whitespace. |
| `details` | `CLOB` | No | `NOT NULL` | Full advisory description text (exceeds `VARCHAR2` 4000-byte limit on long advisories). |
| `severity_label` | `VARCHAR2(10)` | No | `ck_advisory_severity_label` | Categorical severity (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`) from `database_specific.severity`. |
| `published_at` | `TIMESTAMP` | No | `NOT NULL` | UTC timestamp when the advisory was first published. |
| `modified_at` | `TIMESTAMP` | No | `ck_advisory_modified_at` | UTC timestamp of last update; `CHECK (modified_at >= published_at)` enforces timeline integrity. |
| `withdrawn_at` | `TIMESTAMP` | Yes | `ck_advisory_withdrawn_at` | UTC timestamp when retracted (NULL if active); `CHECK (withdrawn_at IS NULL OR withdrawn_at >= published_at)`. |
| `github_reviewed` | `CHAR(1)` | No | `DEFAULT 'Y'`, `ck_advisory_github_reviewed` | Boolean flag (`Y`/`N`) indicating GitHub review status. |
| `github_reviewed_at` | `TIMESTAMP` | No | `NOT NULL` | UTC timestamp when GitHub reviewed the advisory. |
| `nvd_published_at` | `TIMESTAMP` | Yes | — | UTC timestamp when NVD published the matching CVE; NULL if none. |

---

### 2. ADVISORY_ALIAS

- **Purpose:** Stores alternate identifiers (primarily CVE IDs) for an advisory.
- **Normalization (3NF):** Removes the repeating `aliases[]` array from `ADVISORY`; all-key table.
- **Keys:** Composite PK `(ghsa_id, alias)` prevents duplicate alias mappings for the same advisory.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `ghsa_id` | `VARCHAR2(30)` | No | `pk_advisory_alias`, `fk_advisory_alias_advisory` | Parent advisory (`ON DELETE CASCADE`). |
| `alias` | `VARCHAR2(30)` | No | `pk_advisory_alias`, `ck_advisory_alias_alias` | Alternate ID (e.g. `CVE-2023-50974`); `CHECK` enforces `^[A-Z]{2,10}-[A-Za-z0-9.-]+$`. |

---

### 3. ADVISORY_SEVERITY

- **Purpose:** Stores one CVSS severity vector per scoring system for an advisory.
- **Normalization (3NF):** Removes the repeating `severity[]` array from `ADVISORY`; `cvss_vector` depends on `(ghsa_id, severity_type)`.
- **Keys:** Composite PK `(ghsa_id, severity_type)` allows at most one vector per scoring version per advisory.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `ghsa_id` | `VARCHAR2(30)` | No | `pk_advisory_severity`, `fk_advisory_severity_advisory` | Parent advisory (`ON DELETE CASCADE`). |
| `severity_type` | `VARCHAR2(10)` | No | `pk_advisory_severity`, `ck_advisory_severity_severity_type` | Scoring system (`CVSS_V2`, `CVSS_V3`, `CVSS_V4`). |
| `cvss_vector` | `VARCHAR2(200)` | No | `ck_advisory_severity_cvss_vector` | Full CVSS vector string; `CHECK (cvss_vector LIKE 'CVSS:%')`. |

---

### 4. ADVISORY_CWE

- **Purpose:** Stores Common Weakness Enumeration (CWE) IDs linked to an advisory.
- **Normalization (3NF):** Removes repeating `cwe_ids[]` from `ADVISORY`; all-key table.
- **Keys:** Composite PK `(ghsa_id, cwe)` prevents duplicate CWE tags per advisory.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `ghsa_id` | `VARCHAR2(30)` | No | `pk_advisory_cwe`, `fk_advisory_cwe_advisory` | Parent advisory (`ON DELETE CASCADE`). |
| `cwe` | `VARCHAR2(15)` | No | `pk_advisory_cwe`, `ck_advisory_cwe_cwe` | Weakness ID (e.g. `CWE-798`); `CHECK` enforces `^CWE-[0-9]+$`. |

---

### 5. ADVISORY_REFERENCE

- **Purpose:** Stores external reference links attached to an advisory.
- **Normalization (3NF):** Removes repeating `references[]` from `ADVISORY`; `ref_type` depends on `(ghsa_id, url)`.
- **Keys:** Composite PK `(ghsa_id, url)` ensures each URL appears once per advisory.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `ghsa_id` | `VARCHAR2(30)` | No | `pk_advisory_reference`, `fk_advisory_reference_advisory` | Parent advisory (`ON DELETE CASCADE`). |
| `url` | `VARCHAR2(500)` | No | `pk_advisory_reference`, `ck_advisory_reference_url` | Reference link; `CHECK` enforces `http://%` or `https://%`. |
| `ref_type` | `VARCHAR2(20)` | No | `ck_advisory_reference_ref_type` | Link category (`ADVISORY`, `ARTICLE`, `DETECTION`, `DISCUSSION`, `EVIDENCE`, `FIX`, `GIT`, `INTRODUCED`, `PACKAGE`, `REPORT`, `WEB`). |

---

### 6. SOFTWARE_PACKAGE

- **Purpose:** Catalog of open-source packages by ecosystem (the entity the firewall evaluates).
- **Normalization (3NF):** Separates package identity from `AFFECTED` so package names are not repeated across advisories and safe packages with no advisories can also exist in the catalog.
- **Keys:** Surrogate PK `package_id` (`GENERATED BY DEFAULT ON NULL AS IDENTITY`) for compact integer joins; natural unique key `(ecosystem, package_name)` prevents duplicate catalog entries.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `package_id` | `NUMBER(10)` | No | `pk_software_package` | Surrogate identity PK (`GENERATED BY DEFAULT ON NULL AS IDENTITY`). |
| `ecosystem` | `VARCHAR2(30)` | No | `uq_software_package_ecosystem_name`, `ck_software_package_ecosystem` | Package manager (`npm`, `PyPI`, `Maven`, `Go`, `NuGet`, `Packagist`, `RubyGems`, `crates.io`, `Pub`, `Hex`, `SwiftURL`, `GitHub Actions`). |
| `package_name` | `VARCHAR2(214)` | No | `uq_software_package_ecosystem_name`, `ck_software_package_package_name` | Package name inside its ecosystem (214 = npm max length); `CHECK (package_name = TRIM(package_name))`. |

---

### 7. AFFECTED

- **Purpose:** Junction table resolving the many-to-many relationship between `ADVISORY` and `SOFTWARE_PACKAGE`. One row per `affected[]` entry.
- **Normalization (3NF):** One advisory can name the same package multiple times (e.g. different version ranges), so `affected_id` gives each range entry its own identity while `range_type` and `last_known_range` depend on `affected_id`.
- **Keys:** Surrogate PK `affected_id` (`GENERATED ALWAYS AS IDENTITY`); natural unique key `(ghsa_id, affected_no)` preserves source array order.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `affected_id` | `NUMBER(10)` | No | `pk_affected` | Surrogate identity PK (`GENERATED ALWAYS AS IDENTITY`). |
| `ghsa_id` | `VARCHAR2(30)` | No | `uq_affected_ghsa_id_affected_no`, `fk_affected_advisory` | Advisory reporting the affected package (`ON DELETE CASCADE`). |
| `affected_no` | `NUMBER(3)` | No | `uq_affected_ghsa_id_affected_no`, `ck_affected_affected_no` | 1-based index of the entry in `affected[]`; `CHECK (affected_no >= 1)`. |
| `package_id` | `NUMBER(10)` | No | `fk_affected_software_package` | Affected package (`NO ACTION` protects advisory evidence). |
| `range_type` | `VARCHAR2(20)` | Yes | `ck_affected_range_type` | Version range scheme (`ECOSYSTEM`, `SEMVER`, `GIT`); NULL when entry has no range. |
| `last_known_range` | `VARCHAR2(100)` | Yes | — | Textual summary such as `<= 3.4.9` from `last_known_affected_version_range`. |

---

### 8. AFFECTED_EVENT

- **Purpose:** Stores ordered version range boundary events (`introduced`, `fixed`, `last_affected`, `limit`) for an `AFFECTED` entry.
- **Normalization (3NF):** Removes repeating `ranges[].events[]` from `AFFECTED`; `event_type` and `event_value` depend on `(affected_id, event_no)`.
- **Keys:** Composite PK `(affected_id, event_no)` preserves the exact event sequence.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `affected_id` | `NUMBER(10)` | No | `pk_affected_event`, `fk_affected_event_affected` | Parent affected entry (`ON DELETE CASCADE`). |
| `event_no` | `NUMBER(3)` | No | `pk_affected_event`, `ck_affected_event_event_no` | 1-based position in the events list; `CHECK (event_no >= 1)`. |
| `event_type` | `VARCHAR2(15)` | No | `ck_affected_event_event_type` | Event kind (`introduced`, `fixed`, `last_affected`, `limit`). |
| `event_value` | `VARCHAR2(100)` | No | `NOT NULL` | Version string or commit hash (e.g. `0`, `3.0.0`). |

---

### 9. AFFECTED_VERSION

- **Purpose:** Stores explicit enumerated affected versions from `versions[]` when present.
- **Normalization (3NF):** Removes repeating `versions[]` array from `AFFECTED`; all-key table.
- **Keys:** Composite PK `(affected_id, version_value)` prevents duplicate version entries per affected record.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `affected_id` | `NUMBER(10)` | No | `pk_affected_version`, `fk_affected_version_affected` | Parent affected entry (`ON DELETE CASCADE`). |
| `version_value` | `VARCHAR2(100)` | No | `pk_affected_version` | Explicit affected version string. |

---

## Part B: Declared Synthetic Firewall Tables (No Raw Source)

### 10. BUILD_PROJECT

- **Purpose:** Represents internal software projects/teams submitting package installation requests to the pkgShield firewall.
- **Normalization (3NF):** Stores project metadata once rather than repeating `project_code`, `project_name`, and `team_label` on every `MANIFEST_REQUEST`.
- **Keys:** Surrogate PK `project_id` (`GENERATED BY DEFAULT ON NULL AS IDENTITY`); natural unique key `project_code` (`PRJ-001`, etc.).

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `project_id` | `NUMBER(10)` | No | `pk_build_project` | Surrogate identity PK (`GENERATED BY DEFAULT ON NULL AS IDENTITY`). |
| `project_code` | `VARCHAR2(10)` | No | `uq_build_project_project_code`, `ck_build_project_project_code` | Human-readable code; `CHECK` enforces `^PRJ-[0-9]{3}$`. |
| `project_name` | `VARCHAR2(100)` | No | `NOT NULL` | Display name of the build project. |
| `team_label` | `VARCHAR2(30)` | No | `NOT NULL` | Team pseudonym (never a real personal name or email). |
| `is_active` | `CHAR(1)` | No | `DEFAULT 'Y'`, `ck_build_project_is_active` | Active status flag (`Y`/`N`) used by `vw_active_project`. |
| `created_on` | `DATE` | No | `DEFAULT SYSDATE` | Date the project was registered. |

---

### 11. MANIFEST_REQUEST

- **Purpose:** Logs each package install/upgrade request submitted by a `BUILD_PROJECT` to the firewall.
- **Normalization (3NF):** Captures the request event once; evaluation outcomes are stored in `DECISION` so re-evaluations do not overwrite history.
- **Keys:** Surrogate PK `request_id` (`GENERATED BY DEFAULT ON NULL AS IDENTITY`). `package_id` is nullable because unknown or typosquatted package names may not exist in `SOFTWARE_PACKAGE`.

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `request_id` | `NUMBER(10)` | No | `pk_manifest_request` | Surrogate identity PK (`GENERATED BY DEFAULT ON NULL AS IDENTITY`). |
| `project_id` | `NUMBER(10)` | No | `fk_manifest_request_build_project` | Requesting project (`ON DELETE CASCADE`). |
| `package_id` | `NUMBER(10)` | Yes | `fk_manifest_request_software_package` | Matched catalog package (`ON DELETE SET NULL`), NULL if unknown/typosquatted. |
| `ecosystem` | `VARCHAR2(30)` | No | `ck_manifest_request_ecosystem` | Requested ecosystem (same 12-value check as `SOFTWARE_PACKAGE`). |
| `requested_name` | `VARCHAR2(214)` | No | `ck_manifest_request_requested_name` | Exact package name requested; `CHECK (requested_name = TRIM(requested_name))`. |
| `requested_version` | `VARCHAR2(100)` | No | `NOT NULL` | Exact version string requested. |
| `requested_by` | `VARCHAR2(30)` | No | `NOT NULL` | Developer pseudonym submitting the request. |
| `requested_at` | `TIMESTAMP` | No | `DEFAULT SYSTIMESTAMP` | Timestamp when the request entered the firewall. |

---

### 12. DECISION

- **Purpose:** Audit history of firewall evaluations (`APPROVED`, `REVIEW`, `BLOCKED`) for each `MANIFEST_REQUEST`.
- **Normalization (3NF):** Separated from `MANIFEST_REQUEST` because one request can be re-scored multiple times by the scheduler, and `verdict`/`risk_score`/`reason` belong to each evaluation event.
- **Keys:** Surrogate PK `decision_id` (`GENERATED BY DEFAULT ON NULL AS IDENTITY`).

| Column | Data type | Null? | Constraint | Why / description |
|---|---|---|---|---|
| `decision_id` | `NUMBER(10)` | No | `pk_decision` | Surrogate identity PK (`GENERATED BY DEFAULT ON NULL AS IDENTITY`). |
| `request_id` | `NUMBER(10)` | No | `fk_decision_manifest_request` | Evaluated request (`NO ACTION` preserves security audit evidence). |
| `verdict` | `VARCHAR2(10)` | No | `ck_decision_verdict` | Firewall outcome (`APPROVED`, `REVIEW`, `BLOCKED`). |
| `risk_score` | `NUMBER(3)` | No | `ck_decision_risk_score` | Computed score (`BETWEEN 0 AND 100`). |
| `reason` | `VARCHAR2(400)` | Yes | `ck_decision_reason` | Explanation for the verdict; `CHECK (verdict <> 'BLOCKED' OR reason IS NOT NULL)` ensures every block is justified. |
| `matched_ghsa_id` | `VARCHAR2(30)` | Yes | `fk_decision_advisory` | Matching advisory if vulnerable (`ON DELETE SET NULL`), NULL if safe or typosquatting. |
| `decided_by` | `VARCHAR2(30)` | No | `DEFAULT 'PKG_SHIELD'` | Actor or automated gate that issued the verdict. |
| `decided_at` | `TIMESTAMP` | No | `DEFAULT SYSTIMESTAMP` | Timestamp when the decision was recorded. |

---

## Part C: Referential Actions and Foreign-Key Decision Table (Task 4)

### Oracle Referential Action Rules

| Rule | Oracle support | What happens when the parent changes | When and why to apply it |
|---|---|---|---|
| **ON DELETE CASCADE** | Supported | Deleting a parent row automatically deletes all referencing child rows. | Use when child rows are dependent detail records that have no meaning without their parent (e.g., `ADVISORY_ALIAS` without `ADVISORY`). |
| **ON DELETE SET NULL** | Supported (FK column must be nullable) | Deleting a parent row sets the child's foreign-key column to `NULL`, keeping the child row intact. | Use when the child record must survive as history even if the referenced parent is removed (e.g., `DECISION` keeps its `reason` even if an advisory is deleted). |
| **NO ACTION / RESTRICT** | `NO ACTION` is Oracle's default (no clause written). `RESTRICT` is not supported in Oracle. | Oracle rejects the `DELETE` on the parent (`ORA-02292`) if any child row references it. | Use when deleting a parent would destroy required evidence or break audit integrity (e.g., deleting a `SOFTWARE_PACKAGE` cited by an advisory or a `MANIFEST_REQUEST` that already has decisions). |
| **ON UPDATE CASCADE** | Not supported in Oracle | Oracle raises `ORA-02292` if a referenced parent PK/UK value is updated while child rows exist. | Not available in Oracle; designs must either use immutable surrogate keys or update child rows explicitly. |

**Handling key updates in Oracle without `ON UPDATE CASCADE`:**
In pkgShield, tables that could ever be renamed (`SOFTWARE_PACKAGE`, `BUILD_PROJECT`, `MANIFEST_REQUEST`, `DECISION`) use immutable surrogate identity primary keys (`package_id`, `project_id`, `request_id`, `decision_id`), so their primary keys never need to change. For natural keys such as `ghsa_id`, a key change is handled inside a single transaction by inserting the new parent row, updating all child foreign keys to point to the new key, and deleting the old parent row (or using deferred constraints `INITIALLY DEFERRED` where appropriate).

### Foreign-Key Decision Table (All 12 Foreign Keys)

| Foreign key name | Child table | Parent table | Rule chosen | Why this rule |
|---|---|---|---|---|
| `fk_advisory_alias_advisory` | `ADVISORY_ALIAS` | `ADVISORY` | `ON DELETE CASCADE` | Alias rows are part of the advisory and have no meaning without it. |
| `fk_advisory_severity_advisory` | `ADVISORY_SEVERITY` | `ADVISORY` | `ON DELETE CASCADE` | Severity vectors belong exclusively to their parent advisory. |
| `fk_advisory_cwe_advisory` | `ADVISORY_CWE` | `ADVISORY` | `ON DELETE CASCADE` | CWE tags belong exclusively to their parent advisory. |
| `fk_advisory_reference_advisory` | `ADVISORY_REFERENCE` | `ADVISORY` | `ON DELETE CASCADE` | Reference links belong exclusively to their parent advisory. |
| `fk_affected_advisory` | `AFFECTED` | `ADVISORY` | `ON DELETE CASCADE` | Affected entries are part of the advisory that reported them. |
| `fk_affected_software_package` | `AFFECTED` | `SOFTWARE_PACKAGE` | `NO ACTION` | A package named in advisory evidence must not be deleted while advisories reference it. |
| `fk_affected_event_affected` | `AFFECTED_EVENT` | `AFFECTED` | `ON DELETE CASCADE` | Version events cannot exist without their parent `AFFECTED` range entry. |
| `fk_affected_version_affected` | `AFFECTED_VERSION` | `AFFECTED` | `ON DELETE CASCADE` | Explicit version rows cannot exist without their parent `AFFECTED` entry. |
| `fk_manifest_request_build_project` | `MANIFEST_REQUEST` | `BUILD_PROJECT` | `ON DELETE CASCADE` | Decommissioning a test project cleans up its manifest requests (provided no `DECISION` locks them). |
| `fk_manifest_request_software_package` | `MANIFEST_REQUEST` | `SOFTWARE_PACKAGE` | `ON DELETE SET NULL` | If a catalog entry is removed, the request record survives and `requested_name` still shows what was asked for. |
| `fk_decision_manifest_request` | `DECISION` | `MANIFEST_REQUEST` | `NO ACTION` | A decision is security audit evidence; deleting a request that has decisions must be rejected. |
| `fk_decision_advisory` | `DECISION` | `ADVISORY` | `ON DELETE SET NULL` | The decision audit record survives if an advisory is removed; `reason` still preserves the explanation. |

---

## Part D: Relationships, Cardinality and Optionality

Notation: crow's-foot. The parent end is one (`1` or `0..1`); the child end is zero or many (`0..many`).

| Parent | Child | Parent end | Child end | Reading |
|---|---|---|---|---|
| `ADVISORY` | `ADVISORY_ALIAS` | `1` (mandatory) | `0..many` | An advisory has zero or many aliases; each alias belongs to one advisory. |
| `ADVISORY` | `ADVISORY_SEVERITY` | `1` (mandatory) | `0..many` | An advisory has zero or many CVSS vectors (87 advisories have none). |
| `ADVISORY` | `ADVISORY_CWE` | `1` (mandatory) | `0..many` | An advisory has zero or many CWE tags (83 advisories have none). |
| `ADVISORY` | `ADVISORY_REFERENCE` | `1` (mandatory) | `0..many` | An advisory has zero or many reference URLs. |
| `ADVISORY` | `AFFECTED` | `1` (mandatory) | `0..many` | An advisory lists one or many affected entries. |
| `SOFTWARE_PACKAGE` | `AFFECTED` | `1` (mandatory) | `0..many` | A package may be named in many advisories, or none (safe catalog packages). |
| `AFFECTED` | `AFFECTED_EVENT` | `1` (mandatory) | `0..many` | An affected entry has zero or many version events (17 entries have no range). |
| `AFFECTED` | `AFFECTED_VERSION` | `1` (mandatory) | `0..many` | An affected entry has zero or many explicit version strings. |
| `BUILD_PROJECT` | `MANIFEST_REQUEST` | `1` (mandatory) | `0..many` | A build project submits zero or many manifest requests. |
| `SOFTWARE_PACKAGE` | `MANIFEST_REQUEST` | `0..1` (optional) | `0..many` | A catalog package may appear in many requests; a request may have `package_id = NULL` if unknown/typosquatted. |
| `MANIFEST_REQUEST` | `DECISION` | `1` (mandatory) | `0..many` | A request has zero (pending) or many firewall evaluation decisions. |
| `ADVISORY` | `DECISION` | `0..1` (optional) | `0..many` | An advisory may be matched by many decisions; safe/typosquat decisions have `matched_ghsa_id = NULL`. |
