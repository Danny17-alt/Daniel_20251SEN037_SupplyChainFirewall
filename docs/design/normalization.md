# pkgShield: Database Normalization (UNF to 3NF)

Source: GitHub Advisory Database reviewed advisories in OSV JSON, `data/raw/` (938 files, Jan to Mar 2024).
Every row below is a real record. Four advisories are used so each form shows real rows:

| GHSA id | Why it was chosen |
|---|---|
| GHSA-g777-crp9-m27g | Two packages in two ecosystems (npm and PyPI); two CVSS vectors |
| GHSA-437m-7hj5-9mpw | The same package listed three times, once per version range; two CWE ids |
| GHSA-475g-vj6c-xf96 | Four ranges; one entry with an explicit `versions` list |
| GHSA-23rx-79r7-6cpx | Withdrawn; no alias and no CWE id |

---

## 0. Shape of one raw record

One record is one advisory. Inside it, these parts repeat:
`aliases[]`, `severity[]`, `references[]`, `database_specific.cwe_ids[]` and `affected[]`.
Each `affected[]` entry holds one package, usually one `ranges[]` item, and that range holds an `events[]` list
(`introduced`, `fixed` or `last_affected`). An entry may also hold an explicit `versions[]` list.

Fact from the data that shapes the design: the same package can appear **several times inside one advisory**,
once for each version range (GHSA-437m has Kruise three times). So `(advisory, package)` is not a unique key.
Each `affected[]` entry needs its own number. The raw JSON has none, so we create `Affected_ID`.

---

## 1. Unnormalised form (UNF)

**Problem:** one row holds repeating groups: several aliases, several affected entries, several events per entry.

| GHSA_ID | Summary | Aliases | Affected packages and events |
|---|---|---|---|
| GHSA-g777-crp9-m27g | Apprite CLI makes Use of Hard-coded Credentials | CVE-2023-50974 | npm/appwrite-cli: introduced 0, fixed 3.0.0 ; PyPI/appwrite: introduced 0, fixed 3.0.0 |
| GHSA-437m-7hj5-9mpw | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | CVE-2023-30617 | Go/github.com/openkruise/kruise: introduced 0.8.0, fixed 1.3.1 ; Go/github.com/openkruise/kruise: introduced 1.4.0, fixed 1.4.1 ; Go/github.com/openkruise/kruise: introduced 1.5.0, fixed 1.5.2 |
| GHSA-475g-vj6c-xf96 | CrateDB database has an arbitrary file read vulnerability | CVE-2024-24565 | Maven/io.crate:crate: introduced 0, fixed 5.3.9 ; Maven/io.crate:crate: introduced 5.4.0, fixed 5.4.8 ; Maven/io.crate:crate: introduced 5.5.0, fixed 5.5.4 ; Maven/io.crate:crate: introduced 5.6.0, fixed 5.6.1 |
| GHSA-23rx-79r7-6cpx | Duplicate Advisory: Sandbox escape in Artemis Java Test Sandbox | (none) | Maven/de.tum.in.ase:artemis-java-test-sandbox: introduced 0, fixed 1.7.6 |

(Severity vectors, CWE ids and references repeat too; they are handled in 1NF.)

---

## 2. First normal form (1NF)

**Rule:** every column holds one value, and repeating groups become their own rows.

### 2.1 Affected entries and events: one row per event

**Dependency removed:** the repeating group `affected[]` with its nested `events[]` (repeating group).
Key: `(Affected_ID, Event_No)`. `Affected_ID` numbers each `affected[]` entry; `Event_No` is the position of the event inside its range (order matters: introduced comes before fixed).

| Affected_ID | Event_No | GHSA_ID | Summary | Severity_Label | Ecosystem | Package_Name | Range_Type | Event_Type | Event_Value |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 1 | GHSA-g777-crp9-m27g | Apprite CLI makes Use of Hard-coded Credentials | MODERATE | npm | appwrite-cli | ECOSYSTEM | introduced | 0 |
| 1 | 2 | GHSA-g777-crp9-m27g | Apprite CLI makes Use of Hard-coded Credentials | MODERATE | npm | appwrite-cli | ECOSYSTEM | fixed | 3.0.0 |
| 3 | 1 | GHSA-437m-7hj5-9mpw | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | MODERATE | Go | github.com/openkruise/kruise | ECOSYSTEM | introduced | 0.8.0 |
| 3 | 2 | GHSA-437m-7hj5-9mpw | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | MODERATE | Go | github.com/openkruise/kruise | ECOSYSTEM | fixed | 1.3.1 |
| 4 | 1 | GHSA-437m-7hj5-9mpw | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | MODERATE | Go | github.com/openkruise/kruise | ECOSYSTEM | introduced | 1.4.0 |

(Rows 1 to 5 shown. The four advisories produce 10 entries and 20 events. The advisory columns are cut to Summary and Severity_Label to fit.)

### 2.2 Independent lists: their own relations

**Dependency removed:** the repeating groups `aliases[]`, `severity[]`, `database_specific.cwe_ids[]`, `references[]` and `affected[].versions[]`.
They are separate relations, not extra columns in the table above. If they were joined into it, one advisory with 2 packages, 2 events, 2 vectors and 5 references would explode into 40 rows of repeated values.

The rows of these relations are shown in section 5.

---

## 3. Second normal form (2NF)

**Rule:** already 1NF, and every non-key column depends on the **whole** key, not on part of it.

The 1NF key is `(Affected_ID, Event_No)`. Only `Event_Type` and `Event_Value` need both parts.

**Partial dependency removed:** `Affected_ID` alone determines `GHSA_ID`, `Summary`, `Severity_Label`, `Ecosystem`, `Package_Name`, `Range_Type` (and the other advisory columns).
A package entry's summary does not change with the event number. These columns move to `AFFECTED_2NF`.

**AFFECTED_2NF** key `Affected_ID`

| Affected_ID | GHSA_ID | Summary | Severity_Label | Ecosystem | Package_Name | Range_Type |
|---|---|---|---|---|---|---|
| 1 | GHSA-g777-crp9-m27g | Apprite CLI makes Use of Hard-coded Credentials | MODERATE | npm | appwrite-cli | ECOSYSTEM |
| 2 | GHSA-g777-crp9-m27g | Apprite CLI makes Use of Hard-coded Credentials | MODERATE | PyPI | appwrite | ECOSYSTEM |
| 3 | GHSA-437m-7hj5-9mpw | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | MODERATE | Go | github.com/openkruise/kruise | ECOSYSTEM |
| 4 | GHSA-437m-7hj5-9mpw | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | MODERATE | Go | github.com/openkruise/kruise | ECOSYSTEM |
| 5 | GHSA-437m-7hj5-9mpw | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | MODERATE | Go | github.com/openkruise/kruise | ECOSYSTEM |

**AFFECTED_EVENT** key `(Affected_ID, Event_No)`; `Event_Type` and `Event_Value` depend on the whole key.

| Affected_ID | Event_No | Event_Type | Event_Value |
|---|---|---|---|
| 1 | 1 | introduced | 0 |
| 1 | 2 | fixed | 3.0.0 |
| 3 | 1 | introduced | 0.8.0 |
| 3 | 2 | fixed | 1.3.1 |
| 4 | 1 | introduced | 1.4.0 |

Look at `AFFECTED_2NF`: the Kruise summary is stored three times. That is the problem the next step removes.

---

## 4. Third normal form (3NF)

**Rule:** already 2NF, and no non-key column depends on another non-key column.

### 4.1 Advisory facts move to ADVISORY (transitive dependency)

**Transitive dependency removed:** `Affected_ID → GHSA_ID → Summary, Details, Published_At, Modified_At, Withdrawn_At, Severity_Label, ...`.
The summary depends on the advisory (`GHSA_ID`), which is a non-key column of `AFFECTED_2NF`. It moves to `ADVISORY`, and `AFFECTED` keeps `GHSA_ID` as a foreign key.

**ADVISORY** key `GHSA_ID`

| GHSA_ID | Schema_Version | Summary | Published_At | Modified_At | Withdrawn_At | Severity_Label |
|---|---|---|---|---|---|---|
| GHSA-g777-crp9-m27g | 1.4.0 | Apprite CLI makes Use of Hard-coded Credentials | 2024-01-09T09:30:29Z | 2024-09-13T14:15:59Z |  | MODERATE |
| GHSA-437m-7hj5-9mpw | 1.4.0 | Kruise allows leveraging the kruise-daemon pod to list all secrets in the entire cluster | 2024-01-05T16:01:24Z | 2024-01-05T16:01:24Z |  | MODERATE |
| GHSA-475g-vj6c-xf96 | 1.4.0 | CrateDB database has an arbitrary file read vulnerability | 2024-01-30T20:57:16Z | 2024-01-30T20:57:16Z |  | MODERATE |
| GHSA-23rx-79r7-6cpx | 1.4.0 | Duplicate Advisory: Sandbox escape in Artemis Java Test Sandbox | 2024-01-19T21:30:36Z | 2026-01-22T20:31:21Z | 2026-01-22T20:31:21Z | HIGH |

**ADVISORY (continued)**: `Details` is stored as long text (omitted here). Same key `GHSA_ID`.

| GHSA_ID | GitHub_Reviewed | GitHub_Reviewed_At | NVD_Published_At |
|---|---|---|---|
| GHSA-g777-crp9-m27g | true | 2024-01-12T23:19:29Z | 2024-01-09T09:15:42Z |
| GHSA-437m-7hj5-9mpw | true | 2024-01-05T16:01:24Z | 2024-01-03T16:15:08Z |
| GHSA-475g-vj6c-xf96 | true | 2024-01-30T20:57:16Z | 2024-01-30T17:15:12Z |
| GHSA-23rx-79r7-6cpx | true | 2024-01-23T14:34:38Z | 2024-01-19T21:15:10Z |

### 4.2 Package identity moves to PACKAGE (many-to-many resolved)

An advisory affects many packages and a package is hit by many advisories (333 of the 938 advisories list more than one package). That is many-to-many, so it needs a junction table.
`AFFECTED` is that junction table: one row per `affected[]` entry, so the same package can appear more than once for the same advisory.

This step is **not** a transitive dependency; nothing else in the data depends on the package name yet. We split it because:
1. The brief requires every many-to-many relationship to be resolved with a junction table.
2. Without it the same name is repeated on every row (Kruise three times; in the January sample `PaddlePaddle` appears in 16 advisories). A rename would have to be fixed in many rows (update anomaly).
3. Phase IV links the firewall tables (maintainers, manifests) to the package, so the package must be one row.

**PACKAGE** key `Package_ID`; `(Ecosystem, Package_Name)` is unique.

| Package_ID | Ecosystem | Package_Name |
|---|---|---|
| 1 | npm | appwrite-cli |
| 2 | PyPI | appwrite |
| 3 | Go | github.com/openkruise/kruise |
| 4 | Maven | io.crate:crate |
| 5 | Maven | de.tum.in.ase:artemis-java-test-sandbox |

**AFFECTED** key `Affected_ID`; foreign keys `GHSA_ID` and `Package_ID`.

| Affected_ID | GHSA_ID | Package_ID | Range_Type | Last_Known_Range |
|---|---|---|---|---|
| 1 | GHSA-g777-crp9-m27g | 1 | ECOSYSTEM |  |
| 2 | GHSA-g777-crp9-m27g | 2 | ECOSYSTEM |  |
| 3 | GHSA-437m-7hj5-9mpw | 3 | ECOSYSTEM |  |
| 4 | GHSA-437m-7hj5-9mpw | 3 | ECOSYSTEM |  |
| 5 | GHSA-437m-7hj5-9mpw | 3 | ECOSYSTEM |  |

(Rows 1 to 5 of 10. `AFFECTED_EVENT` is unchanged from 2NF; it now points at `AFFECTED`.)

### 4.3 Check: no other transitive dependency

In the other relations every non-key column depends only on the key. `ADVISORY_SEVERITY` uses key `(GHSA_ID, Severity_Type)` because the type (CVSS_V3, CVSS_V4) is already written in the start of the vector (`CVSS:3.1/...`); putting `Vector` in the key would hide that `Vector` depends on the pair.

---

## 5. The remaining relations (real rows)

**AFFECTED_VERSION** key `(Affected_ID, Version)`. Only entries with an explicit `versions[]` list have rows (GHSA-475g has one):

| Affected_ID | Version |
|---|---|
| 9 | 5.6.0 |

**ADVISORY_ALIAS** key `(GHSA_ID, Alias)`. GHSA-23rx-79r7-6cpx has no alias, so no row.

| GHSA_ID | Alias |
|---|---|
| GHSA-g777-crp9-m27g | CVE-2023-50974 |
| GHSA-437m-7hj5-9mpw | CVE-2023-30617 |
| GHSA-475g-vj6c-xf96 | CVE-2024-24565 |

**ADVISORY_SEVERITY** key `(GHSA_ID, Severity_Type)`

| GHSA_ID | Severity_Type | Vector |
|---|---|---|
| GHSA-g777-crp9-m27g | CVSS_V3 | CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| GHSA-g777-crp9-m27g | CVSS_V4 | CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N |
| GHSA-437m-7hj5-9mpw | CVSS_V3 | CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N |
| GHSA-475g-vj6c-xf96 | CVSS_V3 | CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N |
| GHSA-23rx-79r7-6cpx | CVSS_V3 | CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H |

**ADVISORY_CWE** key `(GHSA_ID, CWE)`. GHSA-23rx-79r7-6cpx has no CWE, so no row.

| GHSA_ID | CWE |
|---|---|
| GHSA-g777-crp9-m27g | CWE-798 |
| GHSA-437m-7hj5-9mpw | CWE-250 |
| GHSA-437m-7hj5-9mpw | CWE-269 |
| GHSA-475g-vj6c-xf96 | CWE-22 |

**ADVISORY_REFERENCE** key `(GHSA_ID, URL)`. The five references of GHSA-g777-crp9-m27g:

| GHSA_ID | URL | Ref_Type |
|---|---|---|
| GHSA-g777-crp9-m27g | https://nvd.nist.gov/vuln/detail/CVE-2023-50974 | ADVISORY |
| GHSA-g777-crp9-m27g | https://appwrite.io/docs/tooling/command-line/installation | WEB |
| GHSA-g777-crp9-m27g | https://gist.github.com/SkypLabs/72ee00ecfa7d1a3494e2d69a24279c1d | WEB |
| GHSA-g777-crp9-m27g | https://github.com/appwrite/sdk-for-cli | PACKAGE |
| GHSA-g777-crp9-m27g | https://github.com/pypa/advisory-database/tree/main/vulns/appwrite/PYSEC-2024-2.yaml | WEB |

### Final tables (9)

`ADVISORY`, `ADVISORY_ALIAS`, `ADVISORY_SEVERITY`, `ADVISORY_CWE`, `ADVISORY_REFERENCE`, `PACKAGE`, `AFFECTED`, `AFFECTED_EVENT`, `AFFECTED_VERSION`.

---

## 6. Field mapping: every raw field to a table and column

Key paths come from `python scripts/profile_json.py data/raw`. Paste any path the script finds that is not in this table.

| Raw JSON path | Target | Treatment (cleaning checklist for Phase IV) |
|---|---|---|
| `schema_version` | ADVISORY.Schema_Version | Copy as text |
| `id` | ADVISORY.GHSA_ID | Primary key; also written into every child table |
| `summary` | ADVISORY.Summary | Copy as text. Typos in the source stay (for example "Apprite") |
| `details` | ADVISORY.Details | Long text |
| `published` | ADVISORY.Published_At | Text `2024-01-09T09:30:29Z` to TIMESTAMP |
| `modified` | ADVISORY.Modified_At | Text to TIMESTAMP |
| `withdrawn` | ADVISORY.Withdrawn_At | Text to TIMESTAMP; present in 51 of 938. Optional. Phase IV excludes withdrawn rows from scoring; the raw file is never edited |
| `aliases[]` | ADVISORY_ALIAS.Alias | One row per alias; 126 advisories have none (no row) |
| `severity[].type` | ADVISORY_SEVERITY.Severity_Type | CVSS_V3 or CVSS_V4; 87 advisories have none |
| `severity[].score` | ADVISORY_SEVERITY.Vector | A vector string, not a number. Keep whole; never parse it as a score |
| `affected[]` (the entry itself) | AFFECTED row | One row per entry; `Affected_ID` is generated by us |
| `affected[].package.ecosystem` | PACKAGE.Ecosystem | Find or create the PACKAGE row; 12 ecosystems exist. Phase IV decides whether to filter to npm and PyPI |
| `affected[].package.name` | PACKAGE.Package_Name | As above |
| `affected[].ranges[].type` | AFFECTED.Range_Type | Optional: 17 entries have no range |
| `affected[].ranges[].events[]` | AFFECTED_EVENT | One row per event: key name (`introduced`, `fixed`, `last_affected`) to `Event_Type`, its value to `Event_Value`, list position to `Event_No` |
| `affected[].versions[]` | AFFECTED_VERSION.Version | One row per version; only some entries have the list |
| `affected[].database_specific.last_known_affected_version_range` | AFFECTED.Last_Known_Range | Optional text such as `<= 3.4.9` |
| `references[].type` | ADVISORY_REFERENCE.Ref_Type | Copy |
| `references[].url` | ADVISORY_REFERENCE.URL | Copy exactly |
| `database_specific.cwe_ids[]` | ADVISORY_CWE.CWE | One row per id; 83 advisories have none |
| `database_specific.severity` | ADVISORY.Severity_Label | LOW, MODERATE, HIGH or CRITICAL. Used by the risk score (the vector has no number) |
| `database_specific.github_reviewed` | ADVISORY.GitHub_Reviewed | JSON true/false to a Y/N flag. Always true here (the folder is `github-reviewed`) |
| `database_specific.github_reviewed_at` | ADVISORY.GitHub_Reviewed_At | Text to TIMESTAMP |
| `database_specific.nvd_published_at` | ADVISORY.NVD_Published_At | Text to TIMESTAMP; null in some records (33 of 293 in the January sample) |

Dropped: nothing. Every path found must map to a column above, or be listed here with a reason.

---

## 7. In-class demo (5 minutes): follow GHSA-g777-crp9-m27g

1. Open `data/raw/.../GHSA-g777-crp9-m27g.json`.
2. `id`, `summary`, `details`, dates, `database_specific.severity` and the review fields go to one row of **ADVISORY**.
3. `aliases` gives one row in **ADVISORY_ALIAS** (CVE-2023-50974).
4. `severity[]` gives two rows in **ADVISORY_SEVERITY** (V3 and V4).
5. `database_specific.cwe_ids` gives one row in **ADVISORY_CWE** (CWE-798).
6. `references[]` gives five rows in **ADVISORY_REFERENCE**.
7. `affected[]` has two entries: npm `appwrite-cli` and PyPI `appwrite`. Each becomes a row in **PACKAGE** (found or created) and a row in **AFFECTED**.
8. Each entry's events (`introduced 0`, `fixed 3.0.0`) give two rows in **AFFECTED_EVENT**.
9. Total from this one record: 1 + 1 + 2 + 1 + 5 + 2 + 2 + 4 = **18 rows** in 8 tables (`AFFECTED_VERSION` has none).

## 8. Questions the lecturer may ask

- **Why is `Affected_ID` not in the JSON?** The JSON gives no id for an `affected[]` entry, and the same package can appear several times in one advisory. We create the number.
- **Which dependency did the PACKAGE split remove?** None. It resolves the many-to-many relationship and removes a repeated name. Say so; do not invent a transitive dependency.
- **Why is `Vector` not in the key of ADVISORY_SEVERITY?** The type is already inside the vector text, and one type per advisory is enough. A key should be as small as possible.
- **Why `Event_No`?** The order of events matters (introduced, then fixed). Without a position number the order is lost.
- **Why store the severity label and not a score?** The data holds vector strings only. Vectors are not numbers, and 87 advisories have none, while all 938 have a label.
