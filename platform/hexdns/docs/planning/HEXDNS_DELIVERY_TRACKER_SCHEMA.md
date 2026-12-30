---
title: HexDNS V1 Delivery Tracker Schema
status: draft-current-sha-review
scope: HexDNS Version 1 delivery planning and evidence tracking
owner_role: Scrum Master and QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: []
related_requirements: []
related_adrs: []
---

# HexDNS V1 Delivery Tracker Schema

`docs/planning/HEXDNS_DELIVERY_TRACKER.csv` is the Git-diffable canonical delivery tracker. An XLSX rendering may be generated for convenience, but it must never become a second source of truth or diverge from the CSV.

## Identifier rules

| Entity | Pattern | Example |
|---|---|---|
| Epic | `HDNS-E###` | `HDNS-E001` |
| Slice | `HDNS-S###` | `HDNS-S001` |
| Codex macro-slice | `HDNS-CODEX-M[1-4]` | `HDNS-CODEX-M1` |
| Task/story/test/document row | `HDNS-T####` | `HDNS-T0001` |
| Defect | `HDNS-B####` | `HDNS-B0001` |

Identifiers are immutable and unique. IDs are not renumbered when rows are reordered or retired. `Parent_ID` must reference an existing Epic or Slice: Slices have Epic parents, while task and defect rows have Slice parents. Epic rows have an empty parent.

`HDNS-CODEX-M1` through `HDNS-CODEX-M4` are the only approved Codex macro-slice identifiers. They are active execution aggregates for remaining Codex-owned implementation, tests, docs, evidence, and release artifacts. Historical micro-slice/task rows remain inventory and traceability rows, but external infrastructure, human UAT, legal/customer signoff, production hardware, and manual QA gates must be recorded as explicit external gates rather than active Codex blockers.

Legacy source identifiers used by the initial migration are:

- `LEG-IT-001` through `LEG-IT-205`, assigned in checkbox order from `docs/IMPLEMENTATION_TASKS.md`.
- `LEG-BL-001` through `LEG-BL-033`, assigned in story-heading order from `docs/product/07_Backlog_User_Stories_and_Acceptance_Criteria.md`.
- Existing `RTM-###` and formal requirement IDs remain unchanged when attached to tracker rows.

When one legacy item must be decomposed, its `Legacy_ID` may appear on multiple bounded rows and the specific fragment must be stated in `Description` or `Evidence`. When multiple legacy entries are true duplicates, a bounded canonical row may list all source IDs separated by semicolons. Historical source text is preserved; it is never silently rewritten to match the target architecture.

## Required columns

The canonical CSV contains the following columns in this exact order:

| Column | Meaning |
|---|---|
| `ID` | Stable canonical tracker identifier. |
| `Parent_ID` | Existing Epic or Slice parent; empty only for Epics. |
| `Legacy_ID` | Semicolon-separated source identifiers from superseded trackers/backlogs. |
| `Phase` | Planning or implementation phase; free text. |
| `Sprint` | Program sprint identifier such as `HDNS-SPRINT-D0` or `HDNS-SPRINT-01`. |
| `Slice` | Canonical `HDNS-S###` slice identifier. Empty on Epic rows. |
| `Workstream` | Primary delivery workstream. |
| `Type` | Row type from the enum below. |
| `Title` | Concise outcome-oriented title; legacy mapping rows preserve the source title verbatim. |
| `Description` | Bounded scope, context, and legacy disposition. |
| `Requirement_IDs` | Semicolon-separated, existing formal requirement IDs. |
| `ADR_IDs` | Semicolon-separated ADR IDs. |
| `Dependencies` | Semicolon-separated canonical tracker IDs. |
| `Priority` | Priority enum. |
| `Risk` | Risk enum. |
| `Story_Points` | Positive integer after estimation; may be empty before readiness. |
| `Owner_Role` | Single accountable role; collaborators belong in Description. |
| `Status` | Status enum. |
| `Dev_AC` | Development acceptance criteria or `N/A: <reason>`. |
| `QA_AC` | Independent QA criteria or `N/A: <reason>`. |
| `Regression_AC` | Impacted regression criteria or `N/A: <reason>`. |
| `UAT_AC` | User/operator acceptance criteria or `N/A: <reason>`. |
| `Security_AC` | Security/failure criteria or `N/A: <reason>`. |
| `Rollback_or_Forward_Recovery` | Reversal, migration, or forward-recovery requirement. |
| `Code_Paths` | Semicolon-separated expected/changed code or schema paths. |
| `Test_Paths` | Semicolon-separated test paths. |
| `Doc_Paths` | Semicolon-separated documentation paths. |
| `Evidence` | Exact current-SHA commands, results, paths, reviews, or legacy source anchors. |
| `Blocker` | Concrete unmet condition; empty only when unblocked. |
| `Target_Release` | Intended HexDNS release line. |
| `Updated_At` | ISO `YYYY-MM-DD` date. |

Required means the column must exist. A value may be empty only where this schema explicitly permits it or while a `Backlog`/`Review` row records the missing readiness data in `Blocker`.

## Enums

| Field | Allowed values |
|---|---|
| `Status` | `Backlog`, `Ready`, `In Progress`, `Review`, `Blocked`, `Done`, `Deferred` |
| `Priority` | `P0`, `P1`, `P2`, `P3` |
| `Risk` | `Critical`, `High`, `Medium`, `Low` |
| `Type` | `Epic`, `Slice`, `Story`, `Dev`, `QA`, `Regression`, `UAT`, `Security`, `Docs`, `Ops`, `Migration`, `Spike`, `Defect` |

Multi-value columns use semicolons. Commas remain ordinary text and are handled by CSV quoting.

## Status and evidence policy

- `Backlog`: identified work that has not passed Definition of Ready.
- `Ready`: a non-aggregate row with stable parent, priority, owner, all dependencies `Done`, requirement/ADR links, bounded acceptance criteria, existing expected paths, and no unresolved P0 architecture contradiction.
- `In Progress`: a non-aggregate row that passed the full Definition of Ready and is currently being executed; all dependencies remain `Done`.
- `Review`: implementation or historical completion claim awaiting current-SHA developer, QA, regression, UAT, security, recovery, or documentation evidence.
- `Blocked`: a non-aggregate row that passed the full Definition of Ready but is stopped by a concrete external condition; all dependencies remain `Done`. Work waiting on an unfinished dependency remains `Backlog`, not `Blocked`.
- `Done`: all applicable Definition of Done evidence exists at the reviewed SHA, every dependency is `Done`, and non-aggregate evidence names a task-relevant reviewed artifact plus per-layer results.
- `Deferred`: intentionally excluded from the active release with an explicit reason.

`Epic` and `Slice` rows are planning aggregates, so their `In Progress` status is exempt from task-level Definition of Ready fields and dependency-completion checks. Their parent/child hierarchy is still mandatory, except that approved Codex macro-slices may be leaf aggregate rows while they replace the active micro-slice queue. A `Done` aggregate requires every child to be `Done`.

A legacy checked box is migration evidence only. It maps to `Review`, never automatically to `Done`. A legacy unchecked box maps to `Backlog` unless an explicit duplicate, supersession, or scope decision justifies `Deferred`. Documentation, code presence, a test definition, compose validation, and an old report are not runtime pass evidence.

## Readiness and completion invariants

Before a non-aggregate row becomes `Ready`, `In Progress`, or `Blocked`, it must have a stable ID and parent, priority, owner role, only `Done` dependencies, bounded scope, requirement and ADR links where applicable, explicit development/QA/regression/UAT/security/recovery criteria, existing expected paths, and an acyclic dependency graph. `Ready` and `In Progress` cannot carry a blocker; `Blocked` requires a concrete external blocker.

Before a task becomes `Done`, every dependency must already be `Done` and evidence must demonstrate all applicable criteria at the exact `current_sha` source baseline in `docs/planning/CODEX_EXECUTION_STATE.yaml`: development/unit and Docker integration checks, independent QA, impacted regression, UAT for user-visible/operational behavior, security/failure checks, migration and recovery proof, and synchronized OpenAPI/schema/frontend/docs/RTM/tracker state. Non-aggregate evidence uses explicit `review=accepted`, `dev=pass`, `qa=pass`, `regression=pass`, `security=pass`, and `uat=`/`recovery=` pass or reasoned `n/a:<reason>` markers, and it must name at least one task-relevant path whose content hash is in `reviewed_worktree_files`. Execution-state-only text, a stale SHA, source-file presence, an uncited pass marker, or generic `result=pass` is insufficient. A Done Epic/Slice requires `result=pass`, `review=accepted`, `children=pass`, the execution-state path, and all children Done. No row may be `Done` while it has a blocker or lacks required evidence.

Inventory coverage and bounded acceptance coverage are distinct. A legacy mapping, Epic/Slice, Deferred row, or row explicitly marked `MUST DECOMPOSE`, `umbrella`, `pending decomposition`, or `not executable work` preserves inventory but cannot satisfy a formal requirement's bounded acceptance mapping. PLAN-1 requires every formal requirement to map to at least one cohesive non-umbrella row with substantive criteria and concrete actual or explicitly `FUTURE:` code, test, and document paths. To keep a single row reviewable, the automated bounded-coverage projection accepts at most 12 formal requirement IDs on one row; broader cross-cutting gates require focused companion tasks. Merely deleting an umbrella marker or distributing a mega-list without narrowing scope is a planning defect.

## Initial migration policy

The initial tracker intentionally preserves 205 legacy checklist entries and 33 backlog stories as review/backlog mapping rows. These are inventory rows, not an assertion that each source item is already correctly decomposed. During PLAN-1 review:

1. Attach exact formal requirement and ADR IDs.
2. Split composite rows into separate Dev, QA, Regression, UAT, Security, Docs, Ops, or Migration tasks where evidence differs.
3. Merge only genuine duplicates while retaining every source Legacy ID.
4. Replace legacy rollback wording with target forward-recovery semantics where required.
5. Record exact code, test, and documentation paths.
6. Estimate story points only after bounded scope and dependencies are known.
7. Keep all production implementation blocked until DOC-1, DOC-2, PLAN-1, and PLAN-2 pass.

## Validation expectations

The tracker validator must fail non-zero for duplicate IDs, invalid enums, missing parents, nonexistent or unfinished dependencies on active/Done work, dependency cycles, malformed requirement/ADR IDs, illegal hierarchy, duplicate canonical ownership of an unsplit Legacy ID, or `Done` rows without exact per-layer/reviewed-artifact evidence. The traceability validator separately reports inventory, RTM, bounded acceptance and active/reviewed bounded coverage. Validators must also verify exactly 205 `LEG-IT-*` mappings and 33 `LEG-BL-*` mappings until a later approved migration changes those source counts.
