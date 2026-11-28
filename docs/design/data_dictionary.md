# pkgShield: Logical Data Dictionary

Logical design only. Oracle data types and sizes are added in Phase IV.
Source: GitHub Advisory Database (OSV JSON). Nine tables, all in 3NF. See `normalization.md` for how they were derived and `erd.png` for the diagram (crow's-foot notation).

Legend: **PK** primary key, **FK** foreign key, **UK** unique key. *Required* = must have a value (not null). *Unique* = no two rows share it; for a composite key the combination is unique.

---

## 1. ADVISORY

**Purpose:** one security advisory (one source JSON file).
**Primary key:** `GHSA_ID`

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| GHSA_ID | GitHub Security Advisory id (`id` in the JSON) | PK | Yes | Yes |
| Schema_Version | Version of the OSV schema used by the file | | Yes | No |
| Summary | One-line title of the advisory | | Yes | No |
| Details | Full description text | | Yes | No |
| Published_At | When the advisory was published | | Yes | No |
| Modified_At | When the advisory was last changed | | Yes | No |
| Withdrawn_At | When the advisory was retracted; empty if still valid | | No | No |
| Severity_Label | LOW, MODERATE, HIGH or CRITICAL (`database_specific.severity`) | | Yes | No |
| GitHub_Reviewed | Whether GitHub reviewed it (always true in this dataset) | | Yes | No |
| GitHub_Reviewed_At | When GitHub reviewed it | | Yes | No |
| NVD_Published_At | When the NVD published the matching CVE; empty if none | | No | No |

## 2. ADVISORY_ALIAS

**Purpose:** other ids for the same advisory, mostly CVE ids.
**Primary key:** `(GHSA_ID, Alias)`. **Foreign key:** `GHSA_ID` references `ADVISORY`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| GHSA_ID | The advisory | PK, FK | Yes | With Alias |
| Alias | Other id, such as CVE-2023-50974 | PK | Yes | With GHSA_ID |

## 3. ADVISORY_SEVERITY

**Purpose:** one severity vector per scoring system for an advisory.
**Primary key:** `(GHSA_ID, Severity_Type)`. **Foreign key:** `GHSA_ID` references `ADVISORY`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| GHSA_ID | The advisory | PK, FK | Yes | With Severity_Type |
| Severity_Type | Scoring system: CVSS_V3 or CVSS_V4 | PK | Yes | With GHSA_ID |
| Vector | The full CVSS vector text, kept whole (it is not a number) | | Yes | No |

## 4. ADVISORY_CWE

**Purpose:** weakness types (CWE ids) linked to an advisory.
**Primary key:** `(GHSA_ID, CWE)`. **Foreign key:** `GHSA_ID` references `ADVISORY`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| GHSA_ID | The advisory | PK, FK | Yes | With CWE |
| CWE | Weakness id, such as CWE-798 | PK | Yes | With GHSA_ID |

## 5. ADVISORY_REFERENCE

**Purpose:** links attached to an advisory.
**Primary key:** `(GHSA_ID, URL)`. **Foreign key:** `GHSA_ID` references `ADVISORY`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| GHSA_ID | The advisory | PK, FK | Yes | With URL |
| URL | The link, copied exactly | PK | Yes | With GHSA_ID |
| Ref_Type | Kind of link: ADVISORY, WEB, PACKAGE and others | | Yes | No |

## 6. PACKAGE

**Purpose:** one software package in one ecosystem. It is the entity the firewall will check in Phase IV.
**Primary key:** `Package_ID`. **Unique key:** `(Ecosystem, Package_Name)`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| Package_ID | Generated identifier | PK | Yes | Yes |
| Ecosystem | Package manager: npm, PyPI, Maven, Go and others | UK | Yes | With Package_Name |
| Package_Name | Name of the package inside its ecosystem | UK | Yes | With Ecosystem |

## 7. AFFECTED

**Purpose:** junction table between ADVISORY and PACKAGE. One row per `affected[]` entry: "this advisory affects this package in this version range". The same package can appear several times for one advisory (one row per range), so it has its own key.
**Primary key:** `Affected_ID`. **Foreign keys:** `GHSA_ID` references `ADVISORY`; `Package_ID` references `PACKAGE`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| Affected_ID | Generated identifier (the JSON has none) | PK | Yes | Yes |
| GHSA_ID | The advisory that reports the problem | FK | Yes | No |
| Package_ID | The package that is affected | FK | Yes | No |
| Range_Type | Kind of version range, such as ECOSYSTEM; empty when the entry has no range | | No | No |
| Last_Known_Range | Text such as `<= 3.4.9` from `last_known_affected_version_range` | | No | No |

## 8. AFFECTED_EVENT

**Purpose:** the version events of one affected entry: `introduced`, `fixed`, `last_affected`.
**Primary key:** `(Affected_ID, Event_No)`. **Foreign key:** `Affected_ID` references `AFFECTED`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| Affected_ID | The affected entry | PK, FK | Yes | With Event_No |
| Event_No | Position of the event in its list (1, 2, ...); keeps the order | PK | Yes | With Affected_ID |
| Event_Type | introduced, fixed or last_affected | | Yes | No |
| Event_Value | The version text, such as `0` or `3.0.0` | | Yes | No |

## 9. AFFECTED_VERSION

**Purpose:** explicit affected versions, when the source lists them in `versions[]`.
**Primary key:** `(Affected_ID, Version)`. **Foreign key:** `Affected_ID` references `AFFECTED`.

| Column | Meaning | Key | Required | Unique |
|---|---|---|---|---|
| Affected_ID | The affected entry | PK, FK | Yes | With Version |
| Version | One listed affected version | PK | Yes | With Affected_ID |

---

## 10. Relationships, cardinality and optionality

Notation: crow's-foot. The parent end is exactly one; the child end is zero or many.

| Parent | Child | Parent end | Child end | Reading |
|---|---|---|---|---|
| ADVISORY | ADVISORY_ALIAS | exactly 1 | 0..many | An advisory has no alias or many; each alias row belongs to one advisory |
| ADVISORY | ADVISORY_SEVERITY | exactly 1 | 0..many | 87 advisories have no vector |
| ADVISORY | ADVISORY_CWE | exactly 1 | 0..many | 83 advisories have no CWE id |
| ADVISORY | ADVISORY_REFERENCE | exactly 1 | 0..many | An advisory may have no reference |
| ADVISORY | AFFECTED | exactly 1 | 0..many | An advisory lists one or many affected entries; each entry belongs to one advisory |
| PACKAGE | AFFECTED | exactly 1 | 0..many | A package may be named in many advisories. Child end is optional because Phase IV will add packages that no advisory names yet |
| AFFECTED | AFFECTED_EVENT | exactly 1 | 0..many | 0 because 17 entries have no range and so no events |
| AFFECTED | AFFECTED_VERSION | exactly 1 | 0..many | Most entries have no explicit version list |

Many-to-many: ADVISORY and PACKAGE, resolved by the junction table AFFECTED.
Every child row must point to an existing parent row (foreign keys are never empty).
