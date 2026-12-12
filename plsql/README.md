# Phase V - PL/SQL design answers
Ishimwe Semuhungu Daniel | 20251SEN037 | Group tue

Run order: `functions/01-03`, `packages/04`, `procedures/01`, `triggers/01-02`. Queries are in `analytics/`.

## 1. Which problem does each object solve, and why in the database?
| Object | Problem it solves |
|---|---|
| `fn_get_package_id` | Looks up a package by ecosystem and name; NULL means unknown |
| `fn_is_typosquat` | Flags an unknown name within 2 edits of a known one |
| `fn_risk_score` | Scores a request: 100, 60, 50 or 0 |
| `pkg_shield.submit_request` | Records a request for an active project (IN, OUT) |
| `pkg_shield.evaluate_request` | Scores one request and stores the decision (IN, OUT) |
| `pkg_shield.evaluate_pending` | Evaluates all undecided requests (IN OUT counter) |
| `search_requests` | Lists a project's requests safely |
| `pkg_shield.fn_verdict` | Private: turns a score into a verdict |

The logic lives in the database so every client (SQL Developer, the web page, a future build tool) gets the same rules.

## 2. What if a column's type or size changes?
Parameters and variables mostly use `%TYPE` and `%ROWTYPE`, so they follow the column after recompilation.

## 3. Which values might change?
Verdict thresholds are constants in the package body (`c_block_score`, `c_review_score`). Scores, the edit distance (2), the batch size (50) and the two sort columns are still literals; a configuration table would be the next step.

## 4. Which errors can occur, and what does the user see?
| Code | Message |
|---|---|
| -20001 | Project is inactive. |
| -20002 | Project does not exist. |
| -20003 | Request does not exist. |
| -20004 | Invalid ecosystem or name. |
| -20030 | Invalid sort column. |
| -20100 | Changes are not allowed on weekdays or public holidays. |

`NO_DATA_FOUND` in the lookup returns NULL. A failed request inside the batch is rolled back to its savepoint and reported; the others continue. Unexpected errors are re-raised, never turned into an approval.

## 5. Where does COMMIT happen?
In the caller. `pkg_shield` does not commit, so submit and evaluate succeed or fail together. Two exceptions: the audit logger (autonomous transaction) and `raise_alerts` (run by the scheduler, so it has no caller to commit).

## 6. What do the window functions tell us?
| Query | Result | Decision |
|---|---|---|
| `RANK` blocked requests per project | PRJ-003 has the most (20) | Review that team's dependencies first |
| `LAG` advisories per month | 264, 348, 275 (+84, -73) | Too short a period to call a trend |
| Running `COUNT` per project | Requests accumulate over time | See how fast a project adds dependencies |

Project and request data are synthetic.

## 7. How do we prove everything compiles?
`SHOW ERRORS` after each object, and:
```sql
SELECT object_name, object_type, status FROM user_objects WHERE status <> 'VALID';
```

## 8. Naming convention
`fn_` functions, `pkg_` packages, `trg_` triggers, `p_` parameters, `v_` variables, `c_` constants and cursors, `e_` exceptions, `t_` types. The prefix shows what a name is and avoids clashes with column names.
