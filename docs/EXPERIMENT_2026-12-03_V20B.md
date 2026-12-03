# v20b: Index-Aware Answers and Stable Tactic Handoffs

## Status

The completed three-scene Docker run scored **89.716596**, a regression of
**3.508132 points versus v20a** and **2.511607 points versus v19c**.
This frozen candidate is **not recommended for submission**. Keep its image,
answers, and diagnostics as an unsuccessful experiment, not as a promoted
replacement for either reference version.

| Scene | v19c final | v20a final | v20b final | Difference vs v20a |
| --- | ---: | ---: | ---: | ---: |
| 2024-05-30-apt28 | 100.000000 | 100.000000 | 89.172414 | -10.827586 |
| apt29-adfs | 95.172414 | 94.674185 | 94.977376 | +0.303190 |
| uat4356 | 81.512195 | 85.000000 | 85.000000 | 0.000000 |
| **Macro mean** | **92.228203** | **93.224728** | **89.716596** | **-3.508132** |

These are measured training-run scores, not estimates of the 21-scene B
leaderboard. One run does not isolate each change's causal effect. The useful
answer-construction safeguards and offline counterfactuals below do not
override this end-to-end regression.

## Changes from v20a

Only five production paths changed: `session.py`, `workspace/TASK.md`,
`workspace/JUDGE.md`, `workspace/check.py`, and the new `workspace/answer.py`.
The parser, `hunt.py` (including fixed `novel` rules), completion algorithm,
model settings, dependencies, and runner are unchanged.

### Index-Aware Answer Construction

PI still chooses attack evidence by writing rules. The new helper handles
record addressing, set operations, validation, and atomic publication:

```sh
python3 answer.py SCENE work/answer.manifest.json
python3 check.py SCENE
```

The manifest can start from a `base` answer and add/remove explicit IDs, ID
files, or hits filtered by a PI-written `match(fp, raw, f)` rule. Hit sources
require a rule; completion candidates are not automatically accepted.
The helper reloads canonical records through `logkit`, not the hit preview.
XML addresses are logical Event numbers and bash addresses are timestamp
groups. The helper supplies normalized fields, and prompts instruct PI to
compare decoded values instead of escaped JSON text. Rules still receive
`raw`; they are not prevented from using it.

It rejects unknown or missing records, rule failures, conflicting additions
and removals, more than 400 physical IDs, and more than three distinct
candidates per tactic. Tactical evidence must be in the final physical set;
the helper never inserts it automatically. `expect_total` is an optional
count assertion. Duplicate IDs are removed in their first-occurrence order.
These are helper safeguards, not changes to the official schema or scorer:
400 is the existing controller limit; the official schema accepts longer
tactic lists and does not require tactical IDs to be in the physical set.

`work/answer.report.json` records added/removed IDs, tactic ordering, source
selection counts, and the intended output hash. It is written before atomic
answer replacement; its existence alone is not proof of publication. Its
output hash must match the exact workspace JSON file named by `report.output`.
The controller reserializes the final `predict.json`, so different file bytes
can be legitimate; check parsed document equality to verify propagation
instead of comparing that final file's byte hash. Invalid previous output
can be rebuilt from an explicit manifest, but an invalid requested `base`
still fails. Output is confined to JSON files under workspace `answers/` or
`work/`, with input-overwrite protection.

Rules load the current source directly, avoiding stale bytecode when PI
rewrites an equal-length rule within one filesystem timestamp interval.
The checker now reports malformed nested IDs and the 400-ID limit rather
than crashing or declaring an oversized answer valid.

### Separate Physical Union from Tactical Ranking

Physical evidence still uses A/B union, with the existing fallback to A when
the union exceeds 400 IDs. For each tactic, fallback retains A's
original scoring window (first three entries, then deduplicated) and fills
unused positions from B's original scoring window. Agreement in the unscored
tail cannot promote a candidate into the fallback's first three.

This preserves every originally scored A candidate for that tactic; it does
not prove A is more accurate, preserve every B candidate, or guarantee that
overall TA F1 increases. A new, incorrect B-only tactic can still lower F1.

`compare.md` shows both original windows, the actual fallback window, and
deferred candidates. J is instructed to read disputed records and may replace
the fallback ranking with record-level reasons. Full original lists remain in the drafts.
The comparison no longer treats disjoint physical IDs as proof of different
attack chains: different sources can record the same action with different IDs.

Prompts direct PI to use the answer helper and reconcile explicit removals
with its verdict. External tracing also retains `work/answer.manifest.json`
and `work/answer.report.json` under the existing size, symlink, and known-key
redaction safeguards.

## Verification

Host Python 3.12 and image Python 3.11 each ran 226 tests: 222 ordinary passes
and four expected failures. Image tests ran with networking disabled and the
official scoring code mounted read-only; no training labels were mounted.
Source hashes matched the image before inference.

The four remaining expected failures are pre-existing runner/session issues:
last-valid A/B drafts across an interrupted write, nonzero Pi exit status
being reported as finished, and retracting an earlier answer with an empty
answer. Atomic helper writes reduce one cause of partial output, but these
framework behaviors are not claimed fixed; PI can still bypass the helper.

### Offline Answer Replay

Across 24 saved A/B/fallback/J answers from v19c and v20a, the helper recovered
all 595 per-stage distinct requested records in order. Across stages these
represent 85 distinct `(scene, ID)` pairs. Original snapshots were unchanged.

For the saved v20a apt29 B answer, the four omitted IDs were selected solely
by subtracting its physical set from its historical completion report.
A temporary base retained the original scored tactic windows. The helper
added exactly four records, kept the existing order and tactics, and changed
20 records to 24. Only after construction were labels loaded for scoring:

| Saved B answer | TP | FP | FN | Score |
| --- | ---: | ---: | ---: | ---: |
| Original | 20 | 0 | 7 | 97.021277 |
| Offline addition | 24 | 0 | 3 | 98.823529 |

This +1.802253 is a fixed-candidate B-stage counterfactual, not an end-to-end
agent improvement. Windows path handling also has a synthetic regression
that first confirms the decoded path does not match escaped raw text.

### Offline Tactic Replay

`scripts/replay_arbitration.py` compares seven label-free policies on the
same physical union. Policies construct predictions before labels are loaded;
labels are not used to choose candidates or a runtime winner.

On saved v19c outputs all seven policy means were 92.228203. On saved v20a
outputs, A-window preservation changed fallback mean from 86.354167 to
91.354167, entirely by keeping apt28's correctly ranked A evidence:
apt28 fallback 85 to 100; apt29 and uat4356 unchanged. Recorded J was not rerun
and had already repaired apt28 to 100. Do not describe this as a final +5 gain.

The shared-tail promotion defect is also demonstrated by synthetic tests.
It was not observed as the cause of a lost hit in these six saved scenes.

```sh
python3 scripts/replay_arbitration.py \
  --run-root .local-output/baseline-20261203-182157 \
  --run-root .local-output/v20a-evidence-20261203-184426 \
  --data-root ../train \
  --scorer ../参赛者初始Docker/scoring/score_predictions_v2.py
```

The production merge was checked against the replay on all six saved A/B
pairs and matched. Saved inputs remained unchanged.

## Measured Run

The run completed on December 3, 2026, from 21:12:21 to 21:20:46
Asia/Shanghai, approximately 505 seconds. It used `deepseek-flash`, three
workers, high thinking for all roles, and the unchanged estimated-cost stop
of CNY 2.4. The container exited 0, all three final predictions were valid,
and `done.txt` existed. The final scoring report recorded no diagnostic
errors. Host and image production-source hashes matched before inference.

All nine roles reported `finished` with answers and usage counters. As in
the earlier runs, the controller does not retain individual Pi exit codes;
`finished` alone is not proof of subprocess success. No training labels were
mounted into inference.

| Scene | A | B | Fallback | J |
| --- | ---: | ---: | ---: | ---: |
| 2024-05-30-apt28 | 100.000000 | 89.172414 | 89.172414 | 89.172414 |
| apt29-adfs | 94.977376 | 95.172414 | 95.172414 | 94.977376 |
| uat4356 | 84.000000 | 83.461538 | 84.512195 | 85.000000 |
| **Macro mean** | **92.992459** | **89.268789** | **89.619008** | **89.716596** |

The A-stage mean exceeded the final mean by 3.275862 points. Preserving A's
scored tactical windows did not prevent later physical false positives or
additional wrong tactic categories:

- apt28 A was perfect. B/fallback added four false-positive records and the
  wrong TA0008 category; J retained both problems. Final physical recall and
  all ten steps remained complete, but precision and tactical F1 fell.
- apt29 J had no false positives but omitted three records and an entire
  gold step, covering six of seven steps. Its final score was slightly above
  v20a but below its own B/fallback score.
- uat4356 finished with all 21 physical records and all six steps. Only two
  of six gold tactical categories were hit, leaving its score at 85.

The A/B audits verified six successful helper publications. A retained all
ten completion candidates, all true positives. B retained all eleven
completion candidates, including two false positives. Thus retaining
requested evidence and matching record identities worked in those audited
cases, but cannot establish that the selected anchor or candidate belongs
to the attack. The fallback preserved all six scored A tactical windows and
lost no correct A tactic; apt28's additional incorrect category still lowered
the total score.

The completed J audit extends the helper check to all nine roles: all nine
workspace hashes matched the reported candidate, all nine schemas passed,
and 247 archived artifact hashes matched. Seven completion reports contained
22 candidate occurrences (20 TP, two FP); all 22 were retained in their
generating role and in final J. These represent 16 distinct `(scene, ID)`
pairs, of which 14 were TP and two FP. This verifies retention of selected
candidates, not semantic correctness of the anchors.

apt29's final manifest explicitly removed seven records from its base; the
report correctly recorded 31 to 24. Three removed records were true positives
near process startup and four were much later false positives in the same
process instance. The failure was blanket semantic exclusion of ordinary
DLL loads, not a missing removal or publication bug. apt28's verdict likewise
explicitly recognized unrelated operational logins but retained them on a
low-penalty rationale. These findings motivated the separately frozen
[v20b2 judge correction](EXPERIMENT_2026-12-03_V20B2.md).

## Cost

| Measurement | Value |
| --- | ---: |
| Original controller estimate | CNY 2.0871052 |
| Observed provider-account balance decrease | CNY 0.72 |
| Input tokens, including cached input | 4,290,987 |
| Cached input tokens | 4,019,456 |
| Output tokens | 92,519 |
| Assistant messages with recorded usage | 171 |
| No-cache sensitivity at supplied contest rates | CNY 9.322126 |

The observed balance decrease is an account-level difference, not an exact
per-request invoice, and cannot exclude other account activity. No absolute
balance or credential is retained here. The controller still applies its
0.1 cached-input price ratio. The no-cache row prices all input at CNY
2/million and output at CNY 8/million; it is not the actual gateway bill.
Contest gateway cache billing remains unverified, so this run does not prove
compliance with the A-track CNY 3 or B-track CNY 20 allowance.

## Frozen Artifacts

- [Run metadata](../.local-output/v20b-answer-20261203-211221/metadata.json)
- [Final scores](../.local-output/v20b-answer-20261203-211221/reports/baseline.json)
- [Stage scores](../.local-output/v20b-answer-20261203-211221/reports/stages.json)
- [A-stage audit](../.local-output/v20b-answer-20261203-211221/reports/audit_A.json)
- [B/fallback audit](../.local-output/v20b-answer-20261203-211221/reports/audit_B_fallback.json)
- [J and publication audit](../.local-output/v20b-answer-20261203-211221/reports/audit_J.json)
- [Artifact verification](../.local-output/v20b-answer-20261203-211221/artifact_verification.json)

Image tag: `pyrapi:v20b-answer`. The image ID in the run metadata and in
`docker image inspect`, both before and after reloading, was:

```text
sha256:b8e2d78f6aa25df52964e9a253754dcf5b19e5a4016a3897d7cae57aab902c49
```

Export: `.local-output/images/pyrapi_v20b-answer.tar`, 126,523,392 bytes
(approximately 121 MiB). SHA-256:

```text
c1978dfb02d7d639430612df3e9d956b169f5527557baee5bf622fc929e1c086
```

`docker load --input .local-output/images/pyrapi_v20b-answer.tar` succeeded.
The archive names only `pyrapi:v20b-answer`; no other image was retagged.
The production source and existing run results were not changed during
artifact verification. This is a reproducible failed candidate, not a
recommended B-track submission.

## Reproduce

Restore the verified export for this exact candidate. Rebuilding a later
checkout is not equivalent. The diagnostic runner also requires the local
production-source hashes to match the selected image, so restore the matching
source snapshot before rerunning it.

```sh
docker load --input .local-output/images/pyrapi_v20b-answer.tar
python3 scripts/run_baseline.py \
  --image sha256:b8e2d78f6aa25df52964e9a253754dcf5b19e5a4016a3897d7cae57aab902c49 \
  --label v20b-answer-rerun
```

Provide the credential only through `OPENAI_API_KEY` in the process
environment. The measured run uses `deepseek-flash`, three workers, high
thinking, and the same CNY 2.4 estimated-cost stop as v20a. Only log data and
`Label_Index.json` are mounted into inference; scoring and labels stay on the
host. Keep both earlier images and experiment directories as references.
