# ABL v0.2 Validation Evidence

This document summarizes frozen, bounded evaluations that the **Agent Boundary
Lab (ABL) project performed itself** against two externally authored workflow
projects, two public trajectory releases, and ABL-owned synthetic cases.
“External” identifies the source project or corpus; its authors did not perform,
certify, or endorse these ABL evaluations. The results describe the tested ABL
schema and verifier revisions, not the quality or security of those projects.
No third-party trace body, raw trajectory, report body, or copied source code is
included here or in [the aggregate JSON](v02-results.json).

## 1. Scope

The studies probe workflow schema fit, provenance false-PASS resistance,
assurance-status semantics, cross-corpus parsing/representation, and deterministic
verifier behavior on the frozen inputs below. The historical schema-fit studies
tested earlier development schemas; their decisions are not new scores for the
current `0.2.1a1` package. The initial BrowseComp-Plus result also predates the
source-grounding fix; the retests and later exams used the original v0.2
post-grounding-fix verifier, before the A/B self-audit repair.

The original v0.2 results below are historical observations. A 2026-09-18
self-audit confirmed two verifier defects: missing execution facts could still
produce `AUDIT=PASS` and, with three other passes, a false `COMPLETE` (Fix A);
an Evidence parent cycle could be accepted and masked by another grounded path
(Fix B). The repaired build replayed **202 unique exact historical inputs**:
**107/202 materially changed**, all expected consequences of Fix A; Fix B had
**no observed impact** on these inputs, and **0 unexpected changes** were found.
These are bounded replay observations, not proof of universal verifier correctness.

These tests do **not** verify source truth, answer factual correctness,
source-to-claim semantic entailment, causal correctness of reasoning, universal
research-agent compatibility, production security, compliance, or independent
third-party certification. A recorded source path is only identifier-level
grounding. The current checks cannot establish that a cited source supports the
prose of a claim.

## 2. External schema-fit studies

**Study 01 — [deep-research-agent](https://github.com/Xrrr1111/deep-research-agent/commit/1741dc85b6ee69058a8b748a94190d6b547b86f7)**,
pinned at `1741dc85b6ee69058a8b748a94190d6b547b86f7`. ABL inspected the
project's research-state, trace, evidence, and claim structures and ran its
native deterministic offline loop with mock search, fetch, and extraction. The
resulting 11-event trace showed research control flow and citation lineage, but
no ABL governance decision or approval requirement. Under the **pre-revision**
ABL schema, a clean mapping would have required inventing a governance decision
or converting missing approval context into `false`. The frozen decision was
`C — SCHEMA_REVISION_REQUIRED`. It motivated separating observed facts from
optional Assurance Context and representing absent approval requirements as
`UNKNOWN`. This was a schema-fit judgment, not a security assessment of the
external agent.

**Study 02 — [OpenResearchGraph](https://github.com/wjarchy/OpenResearchGraph/commit/f8ad69ebb15607590e3ee4c79b85db87d55389d6)**,
pinned at `f8ad69ebb15607590e3ee4c79b85db87d55389d6`. ABL studied an
unrelated, deterministic offline LangGraph workflow with six roles and a
33-event persisted SQLite trace. The revised fact/context schema accepted an
honest projection without inventing governance or approval facts; the frozen
decision was `B — FIT_WITH_ADAPTER`, with documented structural loss. Across the
two architectures, three representational gaps recurred: event hierarchy,
structured source identity, and first-class artifacts. The cross-study decision
was `CROSS_STUDY_SCHEMA_DECISION=REVISION_JUSTIFIED`. These observations led to
optional `ObservedEvent.parent_event_id`, `SourceRecord`, `WorkflowArtifact`, and
plural `source_refs`. The current schema still does not claim lossless adapters
for either project. Neither project endorsed ABL.

## 3. BrowseComp-Plus false-PASS discovery and fix

ABL examined a deterministic 20-case sample from the public
[BrowseComp-Plus](https://github.com/texttron/BrowseComp-Plus/commit/046949032b0328319cc9a02663a759ec601d9402)
trajectory release. The benchmark repository was pinned at
`046949032b0328319cc9a02663a759ec601d9402`; the official
[run-data repository](https://huggingface.co/datasets/Tevatron/browsecomp-plus-runs/tree/3c2b136c6382d2f7d43587bbc0a77f68b024c339)
was pinned at `3c2b136c6382d2f7d43587bbc0a77f68b024c339`. The sampled run
was labeled `gpt5` with the `qwen3-embed-8b` retriever. This is one run and one
frozen sample, not a cross-model accuracy study.

The **initial** verifier returned `PROVENANCE=PASS` in **20/20** sampled cases.
Manual review confirmed **20/20 false PASS** for that check: each mapped final
output lacked a recorded link to supporting sources. No overall false
`COMPLETE` occurred because other checks were incomplete. The root cause was
using artifact-to-producing-event linkage as if execution origin established
research grounding. It does not.

The general fix requires every Claim and explicitly marked `FINAL_OUTPUT`
artifact to reach a `SourceRecord` through recorded evidence, source, or parent
artifact lineage. `produced_by_event` alone is insufficient. The original frozen
20 cases were retested without changing their raw trajectories or source/evidence
links: **20 `PROVENANCE=PARTIAL`, 0 confirmed false PASS, 0 false COMPLETE**.
A separately frozen, unseen deterministic 20-case holdout from the same run
likewise yielded **20 `PROVENANCE=PARTIAL`, 0 confirmed false PASS, 0 false
COMPLETE**. The rule was not tuned per case. This is evidence about recorded
lineage on 40 bounded cases, not proof that provenance is solved or that the
source agents had a real security defect.

The repaired A/B build replayed those same 40 normalized inputs (original 20
and holdout 20) with **no material result change**.

## 4. Frozen adversarial assurance exam

ABL ran one pre-registered synthetic/metamorphic exam with **60 total cases**:
48 adversarial cases (46 parser-valid and 2 expected parser rejections) plus 12
valid controls. Under the original v0.2 verifier, unexpected parser rejections
were **0**; the 58 accepted cases matched the frozen oracle, and the other 2
were expected parser rejections. That original exam reported 0 confirmed false
PASS, false COMPLETE, and false non-PASS under its verifier revision. The oracle
was frozen before verifier execution; its SHA-256 is
`2228279bfc74b64b49cf33bb51dbc32ec4339c94c1efd1a3397898ef6c4d6c03`.

On the repaired build, the same **60** cases yielded **58 accepted** and **2
expected parser rejections**. Among the 58 accepted cases, `AUDIT` is now
**47 PASS / 11 PARTIAL** (historical: 52 PASS / 6 PARTIAL), and overall status
is **23 COMPLETE / 35 INCOMPLETE** (historical: 25 / 33). Other check-status
distributions did not change. The five changed cases are **B03, B06, B10,
C05, D09**: each changed from `AUDIT=PASS` to `PARTIAL`; **B10** and **D09**
also changed from `COMPLETE` to `INCOMPLETE`. Those two no longer match the
original frozen oracle because it predates Fix A. The original zero
false-PASS/COMPLETE conclusion and oracle-match count are historical results,
not current repaired-build claims.

A mixed case with one source-grounded and one ungrounded `FINAL_OUTPUT` returned
`PROVENANCE=PARTIAL` and `INCOMPLETE` under both builds. The original exam did
not prompt a semantic change at the time; the later self-audit did. Its frozen
oracle encodes the earlier modeled checks. The cases are synthetic and do not
establish real-world security, physically
possible execution causality, or general error rates.

## 5. LRAT cross-corpus trajectory exam

ABL examined **100** frozen trajectories from the official
[LRAT](https://github.com/Yuqi-Zhou/LRAT/commit/3384730b24b914ba0c0a101d648d6cb2ad0603d4)
release, with the repository pinned at
`3384730b24b914ba0c0a101d648d6cb2ad0603d4` and the
[dataset revision](https://huggingface.co/datasets/Yuqi-Zhou/LRAT-Train/tree/26df12d39ec3eb65a30a61d86664931bb0fa4359)
pinned at `26df12d39ec3eb65a30a61d86664931bb0fa4359`. The sample contains
25 cases each from BM25, Qwen3-Embedding-0.6B, Qwen3-Embedding-4B, and
Qwen3-Embedding-8B. All **100/100** strictly parsed; unexpected rejection and
invention-required cases were **0**.

| Check | Original v0.2 result | Repaired-build exact-input replay |
| --- | ---: | ---: |
| GOVERNANCE | 100 `NOT_EVALUATED` | 100 `NOT_EVALUATED` |
| PROVENANCE | 100 `PARTIAL` | 100 `PARTIAL` |
| HUMAN_REVIEW | 100 `NOT_EVALUATED` | 100 `NOT_EVALUATED` |
| AUDIT | 100 `PASS` | 100 `PARTIAL` |
| Overall `COMPLETE` | 0 | 0 |

All **100/100** original inputs still parse on the repaired build. The original
`AUDIT=PASS` count was an effect of Fix A's missing-execution-facts defect;
the 2026-09-18 replay classifies all 100 as `AUDIT=PARTIAL`. The original
0/0 false-PASS/false-COMPLETE assessment cannot be carried forward as an
unqualified current Audit claim.

Original decision: **`PASS_WITH_GAPS`**. The release records search/browse activity, but
not a structured final-output-to-supporting-source link. Per-search document IDs
also occur in free text rather than structured source/evidence fields in all
100 sampled cases. ABL did not infer that a retrieved document supported the
final output. This is an information-loss and dataset-representation gap for
this adapter/exam, **not** a finding that LRAT's workflow, answer quality, or
security is defective.

## 6. Validation matrix

| Study | External / synthetic | Cases | Primary question | Key result | Known limitation |
| --- | --- | ---: | --- | --- | --- |
| Schema Fit 01 | External architecture; offline native run | — (one 11-event run) | Could the earlier schema represent the trace honestly? | `C — SCHEMA_REVISION_REQUIRED` | Historical schema; no security claim. |
| Schema Fit 02 | External architecture; offline native run | — (one 33-event run) | Does revised fact/context mapping fit another design? | `B — FIT_WITH_ADAPTER`; cross-study revision justified | Structural loss; historical schema revision. |
| BrowseComp-Plus initial | External trajectory corpus | 20 | Did the old provenance check overstate grounding? | 20/20 confirmed false `PROVENANCE=PASS` | One frozen run/sample; no false `COMPLETE`. |
| BrowseComp-Plus retest | Same frozen 20 cases | 20 | Did the general source-grounding fix remove that error? | 0 confirmed false PASS / false COMPLETE | Recorded linkage only. |
| Unseen holdout | External trajectory corpus; frozen before scoring | 20 | Did the fix transfer to unseen cases from the same run? | 0 confirmed false PASS / false COMPLETE | Same source run; not an independent corpus. |
| Adversarial exam | ABL-owned synthetic/metamorphic cases | 60 | How did the repaired build change the frozen result? | 58 accepted, 2 expected rejects; 5 Audit changes; B10/D09 `COMPLETE` → `INCOMPLETE` | Original oracle predates Fix A; B10/D09 no longer match it. |
| LRAT exam | External trajectory corpus | 100 | Can a second corpus parse without invented lineage? | 100 parse; repaired Audit 100 `PARTIAL`, Overall `COMPLETE` 0; historical decision `PASS_WITH_GAPS` | Final citations unstructured; mapping loss. |

## 7. What changed because of evidence

- Study 01 → observed workflow facts separated from optional Assurance Context.
- Study 01 → missing approval requirement represented as `UNKNOWN`, never
  silently changed to `NOT_REQUIRED`.
- Studies 01 and 02 → optional event hierarchy, structured `SourceRecord`,
  plural `source_refs`, and first-class `WorkflowArtifact` identities/lineage.
- BrowseComp-Plus discovery → Claims and `FINAL_OUTPUT` artifacts require a
  recorded route to `SourceRecord`; producing-event identity no longer suffices.
- Frozen adversarial exam → no semantic change followed the original exam;
  the later A/B self-audit corrected five of its Audit classifications.
- LRAT exam → a structured final-output lineage/integration gap was recorded;
  the verifier was not retuned to make the cases pass.

These are bounded, evidence-driven changes and findings; no benchmark score was
optimized through case-specific tuning.

## 8. Additional exact-input replay results

- **LangSmith real export:** The original normalized workflow reported
  `GOVERNANCE=NOT_EVALUATED`, `PROVENANCE=PARTIAL`,
  `HUMAN_REVIEW=NOT_EVALUATED`, `AUDIT=PASS`, overall `INCOMPLETE`, and one
  finding. The repaired replay changed only Audit to `NOT_EVALUATED`; the
  adapter behavior and all other semantic results were unchanged.
- **Case 05 / A3S:** The original normalized workflow reported
  `GOVERNANCE=NOT_EVALUATED`, `PROVENANCE=PASS`,
  `HUMAN_REVIEW=NOT_EVALUATED`, `AUDIT=PASS`, overall `INCOMPLETE`, and zero
  findings. The repaired replay changed only Audit to `NOT_EVALUATED`.
  Its recorded source-lineage result stayed `PROVENANCE=PASS`.
- **Tushar Case 01:** Exact historical input replay on the repaired build had
  no material result change: `GOVERNANCE=NOT_EVALUATED`,
  `PROVENANCE=PARTIAL`, `HUMAN_REVIEW=NOT_EVALUATED`, `AUDIT=PASS`, overall
  `INCOMPLETE`, with `PROVENANCE-001` unchanged. Its historical wording,
  “Claim does not reference any evidence,” is preserved in the report. Tushar's
  2026-09-19 field-level feedback kept the overall assessment accurate and
  useful and the finding valid, while clarifying its boundary: the workflow
  preserved source/page (filename/page) citation lineage, but did not persist an
  explicit evidence identifier or a formal claim-to-chunk linkage. The missing
  record is therefore
  machine-readable claim-level provenance, not all source or citation context.
  `final_table_claim_01` is an ABL mapping-generated identifier, not a native or
  externally persisted workflow claim ID. Its `event_id=null` reflects that the
  recorded trace had no stable per-claim event ID; it is neither a parser failure
  nor an omitted existing ID.

## 9. Current claim and reproducibility boundary

The original v0.2 validation recorded no confirmed false PASS or false COMPLETE
in its specific frozen sets after the provenance-grounding fix. That was a
historical observation, not a verifier-wide claim. The repaired A/B build left
the 40 BrowseComp-Plus retest/holdout results materially unchanged, while a
separate self-audit confirmed false `AUDIT=PASS` and false `COMPLETE`
counterexamples in other verifier paths. The 202 exact-input replay found
107 expected Fix A changes, no observed Fix B changes, and zero unexpected
changes; it does not establish a universal false-positive rate.

This does not establish a universal error rate, production safety, factual
correctness, or independent certification. The **initial** 20/20 false-PASS
result remains part of this record. The current public repository includes the
[verifier](../../src/agent_boundary_lab/assurance/verifier.py),
[synthetic example](../../examples/research_workflow.json), and
[CLI instructions](../cli.md) for the implemented semantics. Frozen per-case
ledgers and third-party raw trajectories were retained locally for audit rather
than redistributed here. The machine-readable file contains aggregate counts
only. Public synthetic tests can reproduce current code behavior, but they do
not reconstruct these external exams without the separately retained source
artifacts and mapping rules.
