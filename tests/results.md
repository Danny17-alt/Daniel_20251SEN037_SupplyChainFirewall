# Recorded test results (12 Dec 2026, PDB TUE_20251SEN037_DANIEL_PKG_DB)

Run `01_phase5_tests.sql` on a weekend: the Phase VI triggers block it on weekdays.

| Test | Expected | Actual |
|---|---|---|
| T1 project does not exist | -20002 | ORA-20002 Project does not exist. |
| T2 inactive project | -20001 | ORA-20001 Project is inactive. |
| T3 bad ecosystem | -20004 | ORA-20004 Invalid ecosystem or name. |
| T4 request does not exist | -20003 | ORA-20003 Request does not exist. |
| T5 valid request, then rollback | unchanged | before 360, after 360 |
| T6 typo `djnago` | Y | Y |
| T7 real `django` | N | N |
| Monday INSERT, UPDATE, DELETE | denied | ORA-20100 (all three) |
| Weekend INSERT | allowed | allowed |
| Holiday Saturday INSERT | denied | ORA-20100 |
| Injected sort column | rejected | ORA-20030 |
| `dev_user` direct INSERT | blocked | ORA-00942 |
| Scheduler job | alerts written | 140 alerts, SUCCEEDED |
