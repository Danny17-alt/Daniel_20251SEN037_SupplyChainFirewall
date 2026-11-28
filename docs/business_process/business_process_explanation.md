# Phase I — Business Process Modeling

**Project:** pkgShield — Open-Source Supply Chain Package Firewall in Oracle PL/SQL
**Student:** Ishimwe Semuhungu Daniel | **ID:** 20251SEN037
**Course:** INSY 8311 — Database Development with PL/SQL | **Instructor:** Eric Maniraguha

---

## Task 1: Define the Business Process

### Process Name

**Dependency Request Evaluation and Security Gate**

### What Is This Process?

Imagine you are building a tower out of LEGO bricks. Before you use a brick, you check it: Is it cracked? Is it the wrong size? Is it actually a brick from a different toy that could break your tower? That is what this process does, but for software packages.

When a developer (a person who writes code) needs a tool or library that someone else made — called a "package" — they ask the system to add it to their project. Before the package is allowed in, **pkgShield** checks it. It looks at security reports, checks the package name for tricks, and gives the package a score from 0 (very safe) to 100 (very dangerous). If the score is too high, the package is blocked and nobody can use it until a security officer reviews it.

### Purpose

The purpose of this process is to **stop dangerous software packages from entering a team's project** before any damage can happen. It makes sure every package is inspected and scored, and that every decision (allow or block) is written down permanently.

### Objectives

1. **Check every package** a developer asks for — no package skips the inspection.
2. **Score the risk** of each package using real security data (known vulnerabilities, maintainer trust, name tricks).
3. **Block risky packages** automatically so they never reach the build.
4. **Record every decision** in an audit log that cannot be erased, even if the main action is cancelled.
5. **Re-check packages on a schedule** so that a package that was safe yesterday gets flagged if a new vulnerability appears today.

### What Problem Does It Solve?

Developers often run commands like `npm install` or `pip install` and trust that the package they download is safe. But attackers use tricks such as:

- **Typosquatting:** naming a bad package almost the same as a popular one (for example, `reacct` instead of `react`).
- **Hijacking:** taking over a trusted maintainer's account and pushing a poisoned update.
- **Malicious versions:** hiding harmful code inside a new version of a real package.

Sonatype reported a **156 % increase** in malicious open-source packages in just one year (Sonatype, 2024). Without a gate, any of these bad packages could slip into a company's software and steal data, install backdoors, or crash systems.

### Why Is It Important?

- **Security:** It catches threats at the door, before the package is used.
- **Accountability:** Every block is logged. If someone asks "why was this package stopped?", the audit log has the answer.
- **Automation:** The scheduler re-checks packages without anyone having to remember to do it.
- **Compliance:** Many organizations need proof that they checked their dependencies. The audit log provides that proof.

### Expected Outcome

At the end of this process, one of two things happens:

1. **The package is approved** — the developer can use it in their build, and the system records that it passed inspection.
2. **The package is blocked** — the system writes a permanent record explaining why, creates a security alert for the security officer, and the developer is told the package was rejected.

---

## Task 2: Identify Actors and Responsibilities

An "actor" is anyone or anything that plays a role in the process. Here are the five actors in pkgShield:

### Actor 1: Developer

| Item | Detail |
|------|--------|
| **Who?** | A person on the software team who writes code and needs external packages. |
| **What do they do?** | They create a build project, then add a package to the deployment manifest (a list of packages the project needs). They also receive notifications when a package is blocked. |
| **Tables they touch** | BUILD_PROJECTS (create), DEPLOYMENT_MANIFESTS (create) |

### Actor 2: pkgShield System (Oracle PL/SQL Database)

| Item | Detail |
|------|--------|
| **Who?** | The Oracle database that runs all the checking logic. It is not a person — it is software. |
| **What do they do?** | When a new row is inserted into DEPLOYMENT_MANIFESTS, a **row-level trigger** fires. The trigger checks if the package is blacklisted, looks up security advisories, computes a risk score, and either approves or blocks the request. If blocked, it uses an **autonomous transaction** to write an audit log entry that survives even if the main transaction rolls back. |
| **Tables they touch** | PACKAGES (read), PACKAGE_VERSIONS (read/update), ADVISORIES (read), PACKAGE_ADVISORIES (read), MAINTAINERS (read), DEPLOYMENT_MANIFESTS (update status), SECURITY_AUDIT_LOG (create), SECURITY_ALERTS (create) |

### Actor 3: Security Officer

| Item | Detail |
|------|--------|
| **Who?** | A person responsible for the team's security. They have the authority to override decisions. |
| **What do they do?** | They review security alerts and the audit log. If they think a blocked package is actually safe, they can whitelist it (override the block). If they agree with the block, they confirm it. |
| **Tables they touch** | SECURITY_ALERTS (read/update), SECURITY_AUDIT_LOG (read), PACKAGES (update — whitelist flag) |

### Actor 4: External Advisory Sources (OSV.dev / GitHub Advisory Database)

| Item | Detail |
|------|--------|
| **Who?** | Outside databases that collect information about security vulnerabilities in open-source packages. |
| **What do they do?** | They provide data about which packages have known bugs or security holes, including CVE identifiers and CVSS severity scores. pkgShield loads this data into its own ADVISORIES and PACKAGE_ADVISORIES tables. |
| **Tables they touch** | ADVISORIES (source of data), PACKAGE_ADVISORIES (source of data) |

### Actor 5: DBMS_SCHEDULER (Automated Re-scorer)

| Item | Detail |
|------|--------|
| **Who?** | An Oracle built-in feature that runs tasks on a timer, like an alarm clock for the database. |
| **What do they do?** | On a set schedule (for example, every night at midnight), it re-scores all pending packages. If new advisory data has arrived since the last check and a package now scores above the threshold, it creates a new security alert for the security officer. |
| **Tables they touch** | PACKAGE_VERSIONS (read/update), ADVISORIES (read), PACKAGE_ADVISORIES (read), SECURITY_ALERTS (create) |

---

## Task 3: Business Process Diagram

> **Note:** The UML Activity Diagram with swimlanes is drawn by hand in **draw.io** (diagrams.net) and published separately.
> See the published link in `README.md` under "Phase I — Business Process Modeling."

The diagram uses a **UML Activity Diagram with four horizontal swimlanes**, one for each actor (with External Advisory Sources feeding into the system and sharing the lower lane with the Scheduler). It includes:

- ✅ Initial/Start nodes (filled black circles ●) and Activity Final/End nodes (bullseye circles ⊙)
- ✅ Action/Activity states (rounded rectangles)
- ✅ Decision nodes (diamonds ◇) with guard conditions `[Yes]` and `[No]`
- ✅ Control flows (solid directed arrows showing the path of execution)
- ✅ CRUD labels on every data-touching activity (`[C]`, `[R]`, `[U]`)
- ✅ Swimlanes partitioning responsibilities clearly across all actors

A detailed step-by-step recreation guide with exact coordinates, shapes, and connections is provided in the conversation artifacts so the diagram can be reproduced shape-by-shape in draw.io.

---

## Task 4: Data-Generating Activities (CRUD)

Every activity that creates, reads, updates, or deletes data in the database is listed below. The letter in brackets tells you what kind of data operation it is.

| # | Activity | CRUD | Table(s) Affected | What Data Is Created or Used |
|---|----------|------|--------------------|------------------------------|
| 1 | Create Build Project | **C** (Create) | BUILD_PROJECTS | A new row with the project name, the developer who owns it, and the creation date. |
| 2 | Add Package to Manifest | **C** (Create) | DEPLOYMENT_MANIFESTS | A new row listing which package version is requested, for which build project, with an initial status of "PENDING." |
| 3 | Check Blacklist | **R** (Read) | PACKAGES | The system reads the package's blacklist flag to see if it has been permanently banned. |
| 4 | Look Up Advisories | **R** (Read) | ADVISORIES, PACKAGE_ADVISORIES | The system reads all known security advisories linked to the requested package and version. |
| 5 | Check for Typosquatting | **R** (Read) | PACKAGES | The system reads popular package names and uses `UTL_MATCH.EDIT_DISTANCE` to compare the requested name against them. |
| 6 | Compute Risk Score | **R / U** (Read and Update) | PACKAGE_VERSIONS, MAINTAINERS, ADVISORIES | The system reads CVSS scores, maintainer account age, and reputation, then calculates a 0–100 risk score and writes it back to PACKAGE_VERSIONS. |
| 7 | Block Request | **U** (Update) | DEPLOYMENT_MANIFESTS | The system changes the manifest row's status from "PENDING" to "BLOCKED." |
| 8 | Log to Audit Trail | **C** (Create) | SECURITY_AUDIT_LOG | A new audit row is created using an **autonomous transaction** so it survives even if the main transaction is rolled back. It records the package name, version, risk score, reason for blocking, and a timestamp. |
| 9 | Create Security Alert | **C** (Create) | SECURITY_ALERTS | A new alert row is created for the security officer, containing the package name, risk score, and alert type (e.g., "HIGH_RISK" or "BLACKLISTED"). |
| 10 | Approve Request | **U** (Update) | DEPLOYMENT_MANIFESTS | The system changes the manifest row's status from "PENDING" to "APPROVED." |
| 11 | Review Alerts & Audit Log | **R** (Read) | SECURITY_ALERTS, SECURITY_AUDIT_LOG | The security officer reads the alerts and audit entries to understand why a package was blocked. |
| 12 | Whitelist / Override | **U** (Update) | PACKAGES, DEPLOYMENT_MANIFESTS | The security officer marks the package as whitelisted and changes the manifest status to "APPROVED." |
| 13 | Re-score Pending Packages | **R / U** (Read and Update) | PACKAGE_VERSIONS, ADVISORIES, PACKAGE_ADVISORIES, SECURITY_ALERTS | The scheduler reads current advisory data, recalculates risk scores, updates them, and creates alerts if new risks are found. |

> **Note:** No activity in this process performs a **D (Delete)** operation. Audit records and alerts are never deleted — this is by design, so the organization always has proof of what happened.

---

## Task 5: One-Page Process Explanation

### How the Dependency Request Evaluation Process Works

**How it starts.** The process begins when a **developer** needs an external software package for their project. For example, they might need a library called `lodash` version `4.17.21` for a web application. The developer first creates a **build project** (if one does not already exist), then adds the package and version they need to the **deployment manifest** — a table that lists every package requested for that project. At this moment the request has a status of "PENDING."

**What happens next — the trigger.** The instant the new row is inserted into the DEPLOYMENT_MANIFESTS table, an Oracle **row-level trigger** fires automatically. The developer does not press a button; the database itself starts the security check. This is the heart of pkgShield.

**Blacklist check.** The trigger's first step is to check whether the requested package has been permanently banned (blacklisted). If it is, the process takes the fast path: the system immediately blocks the request, writes an audit log entry using an **autonomous transaction** (so the log entry is saved even if the developer's INSERT is rolled back), and raises an `APPLICATION_ERROR` that tells the developer the package is not allowed.

**Advisory lookup and risk scoring.** If the package is not blacklisted, the system moves to the next step. It looks up all known security advisories for that package and version from the ADVISORIES and PACKAGE_ADVISORIES tables (which were loaded from real data sources like GitHub Advisory Database via OSV.dev). It also checks whether the package name is suspiciously similar to a popular package using Oracle's `UTL_MATCH.EDIT_DISTANCE` function (the typosquatting check). Using all this information — CVSS severity scores, the maintainer's account age and reputation, and the typosquatting distance — the system calculates a **risk score** between 0 and 100.

**The decision.** If the risk score is **above the threshold** (for example, above 70), the package is blocked. The system updates the manifest status to "BLOCKED," writes an audit log entry, and creates a **security alert** for the security officer. If the score is **at or below the threshold**, the package is approved. The manifest status changes to "APPROVED," and the developer can now use the package in their build.

**How decisions are made.** Decisions in this process are rule-based, not subjective. The trigger follows a clear formula: check blacklist → look up advisories → compute score → compare to threshold. There is no human judgment in the initial decision. This makes the process fast and consistent.

**The security officer's role.** When a package is blocked, the **security officer** receives a security alert. They review the alert and the audit log to understand why the package was flagged. They have two choices: (a) **confirm the block**, meaning the package stays banned, or (b) **override the block** by whitelisting the package, which changes its status to approved. This human review step ensures that false positives (safe packages that scored too high) can be corrected.

**How information moves.** Information flows between actors through the database tables and directed activity control flows. The developer writes to DEPLOYMENT_MANIFESTS; the trigger reads from PACKAGES, ADVISORIES, and MAINTAINERS; it writes to SECURITY_AUDIT_LOG and SECURITY_ALERTS; the security officer reads from those alert and log tables and writes updates back to PACKAGES. Directed flows across swimlanes show where control transfers between actors (for example, the system routing to the developer's "Receive Block Notice", or prompting the security officer's "Review Alerts & Audit Log").

**The scheduler — keeping things fresh.** Even after the initial decision, the process does not stop. Oracle's **DBMS_SCHEDULER** runs a job on a regular schedule (for example, every night). This job re-scores all packages that are still in a "PENDING" or "APPROVED" state. If new advisory data has arrived and a previously safe package now scores above the threshold, the scheduler creates a new security alert. This means pkgShield is never "asleep" — it keeps watching, even when no developer is making requests.

**How the process supports operations and decision-making.** For day-to-day operations, the process ensures that no dangerous package silently enters a build. For management, the SECURITY_AUDIT_LOG and SECURITY_ALERTS tables provide a complete history of every decision. Managers can run reports to see how many packages were blocked, which advisories were most common, and whether the security officer overrode any blocks. This data helps the organization improve its security posture and demonstrate compliance to auditors.

**How it ends.** The process ends in one of three ways: (1) the package is approved and the developer uses it, (2) the package is blocked and the security officer confirms the block, or (3) the package is blocked but the security officer overrides the decision and whitelists it. In every case, the audit log has a permanent record of what happened and why.

---

## References

- Sonatype. (2024, October 10). *Sonatype's 10th annual State of the Software Supply Chain report reveals 156% surge in open source malware* [Press release]. https://www.sonatype.com/en/press-releases/sonatypes-10th-annual-state-of-the-software-supply-chain-report
- Oracle. (n.d.). *Autonomous transactions*. In *Oracle Database PL/SQL language reference, 19c*. https://docs.oracle.com/en/database/oracle/oracle-database/19/lnpls/autonomous-transactions.html
- Google. (n.d.). *Data sources*. OSV.dev documentation. https://google.github.io/osv.dev/data
