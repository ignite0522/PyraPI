# v20a: Tool Fixes and Evidence Completion

## Result and Status

One three-scene Docker run scored **93.224728**, compared with the v19c
baseline's **92.228203**, a difference of **+0.996526**.

This is an experimental candidate, not a demonstrated improvement on the
21-scene B leaderboard. A single run does not establish a robust improvement.
Most of the final score delta came from different tactical predictions, even
though tactical instructions were unchanged. Do not attribute the entire
gain to the new completion tool.

| Scene | v19c final | v20a final | Difference |
| --- | ---: | ---: | ---: |
| 2024-05-30-apt28 | 100.000000 | 100.000000 | 0.000000 |
| apt29-adfs | 95.172414 | 94.674185 | -0.498228 |
| uat4356 | 81.512195 | 85.000000 | +3.487805 |
| **Macro mean** | **92.228203** | **93.224728** | **+0.996526** |

uat4356 gained 3.0 points from its TA predictions and 0.487805 from physical
recall. apt29 lost 0.375076 from physical F1 and 0.123153 from the step score's
precision component. All scenes covered all gold steps in their final answers.

## Changes

The PI-written rules, inverted pyramid, A/B exploration, and J architecture
remain intact. There are no training-scene names, gold IDs, or scene-specific
IOCs in the new production logic.

- `logkit.py`: corrected ISO timestamps, deterministic UTC for naive inputs,
  finite numeric timestamps, eCAR login type fallback, and Sysmon 8/10 source
  PID. Added process/object identities and Zeek connection/file identities.
  XML normalized fields decode entities; the original `_` values are retained.
- `hunt.py`: hit files retain full raw records, while displayed results remain
  bounded. Added source/event schema filters, label selection, physical IDs in
  `peek`, and pagination whose cursor follows actually displayed rows.
- `complete.py`: starts only from PI-selected process endpoints and successful
  logins. It finds lifecycle endpoints and conservative cross-source matches,
  including late exits. It rejects ambiguous PID reuse and conflicting
  cross-source lifecycle components. It never edits an answer.
- TASK/JUDGE describe reviewing these candidates and writing follow-up rules.
  Matching entities are not treated as proof of attack relevance. Ordinary
  module, file, and network activity is not expanded from a PID.
- `session.py` only adds the tool to the copied workspace assets. The fixed
  `cmd_novel` function and both prompts' tactical sections are unchanged.
- External diagnostics retain bounded `work/*.py` helpers and
  `work/completion.report.json` before workspace cleanup. Raw hit files,
  model transcripts, and `.agent` are excluded. Known API-key values are
  redacted from copied files; this is not a general content sanitizer.

## Verification

Host Python 3.12 and the image's Python 3.11 each ran **144 tests: 138 passed,
6 expected failures**. The six existing session/arbitration defects remain
explicitly unfixed. The image test container had no network and used only
synthetic fixtures plus the external scoring code, not training labels.

The parser was compared with HEAD over 930,903 training records. No original
`_` values changed and no existing normalized fields disappeared. It recovered
144 timestamps, 41,403 eCAR login types, and 13,995 Sysmon source PIDs. Six
existing command values changed only through XML entity decoding.

An offline replay applied completion to all 12 saved baseline stage answers.
Across stages it returned 19 candidate occurrences, all gold records. These
are not 19 distinct records. In particular, it recovered the known missing
apt28 login, apt29 three-source late exit, and uat4356 late exit.
Saved answers were not modified, and this replay was not a model evaluation.

Replay command:

```sh
python3 scripts/replay_completion.py \
  --run-root .local-output/baseline-20261203-182157 \
  --data-root ../train \
  --scorer ../参赛者初始Docker/scoring/score_predictions_v2.py
```

## Measured Run

The run took approximately **520 seconds**, from December 3, 2026,
18:44:26 to 18:53:06 Asia/Shanghai. It used `deepseek-flash`, three workers,
high thinking for all roles, the same pinned base/dependencies as the baseline,
and the same estimated-cost stop of CNY 2.4.

The image and host production hashes matched before inference. All nine
sessions reported `finished`, the container exited 0, all predictions were
valid, and `done.txt` existed. As in v19c, individual Pi exit codes are not
retained; `finished` alone is not proof of subprocess success. Here all nine
roles also had answers and recorded usage. Trace capture reported no errors.

Only each scene's `data/` and `Label_Index.json` were mounted into the model
container. Labels and the unchanged official scorer stayed on the host.

| Scene | A | B | Fallback | J |
| --- | ---: | ---: | ---: | ---: |
| 2024-05-30-apt28 | 100.000 | 76.944 | 85.000 | 100.000 |
| apt29-adfs | 89.062 | 97.021 | 89.062 | 94.674 |
| uat4356 | 79.455 | 84.512 | 85.000 | 85.000 |
| **Macro mean** | **89.506** | **86.159** | **86.354** | **93.225** |

A, B, and fallback each scored below their corresponding v19c baseline stage.
The final gain depended on this run's judge correcting earlier problems.

## What the Trace Shows

Completion reports survived in six of nine roles: apt28 A/J, apt29 B, and
uat4356 A/B/J. Three reports contained candidates, totaling **15 occurrences,
all true positives**. The relevant roles retained 11 and omitted four.
There is no report-based evidence of use in the other three roles.

- **apt28 A:** first publication had 21 TP, no FP, and eight of ten steps.
  Completion supplied six exits across three sources. The second publication
  added exactly those records, reaching 27 TP, ten steps, and 100 points.
  Its TA predictions did not change. This within-run gain was 8.055556 points;
  it is not an 8-point improvement over the old final, which was already 100.
- **uat4356 A:** adopted the one correct late-exit candidate. It still missed
  the configuration-viewing step. B supplied that step, so the final physical
  set was complete at 21 TP, zero FP/FN. Four gold tactical categories remained
  unhit.
- **apt29 A:** no completion report. PI wrote a broad login/exit rule and added
  six correct exits plus five background login records. This cannot be blamed
  on completion. Its original draft already included five false positives.
- **apt29 B:** completion returned eight correct candidates, but four were
  omitted by the answer builder. Its saved `work/mk.py` treated XML logical
  event numbers as physical line numbers. It also attempted a Windows-path
  match against escaped JSON text and missed a file creation. A proper
  normalized-record answer-building helper is the next engineering target.

The apt28 fallback exposed a separate arbitration failure: A's third TA0005
candidate was correct; shared-candidate prioritization and A/B interleaving
pushed it to fourth in the union. Only the first three are scored, so fallback
lost 15 points despite perfect physical evidence. J repaired the TA evidence.

apt29 J removed seven records from fallback: six false positives and one true
positive. The mistakenly removed record was the startup-adjacent
`kernelbase.dll` load, `pr-2014d9107fc80aea1ee35dff`. Its note's blanket exclusion
of generic same-PID DLL loads is consistent with this deletion, but a per-ID
decision trace was not retained. Do not blacklist system DLLs.

The four remaining apt29 false positives were two background RDP login records
and two older-session logout records. J's notes called the RDP activity
background but its answer still contained these records. This is an
answer/notes consistency problem, not a record-identity parsing problem.

As a separate, offline counterfactual, completion on apt29 A's first draft
would produce six TP and one FP. That FP is a correct cross-source match to an
already misselected login. Identity consistency cannot establish attack
relevance; candidate review must also revisit its anchor.

## Cost

| Measurement | Value |
| --- | ---: |
| Original controller estimate | CNY 2.3213092 |
| Observed provider-account balance decrease | CNY 0.56 |
| Input tokens, including cached input | 4,712,081 |
| Cached input tokens | 4,445,056 |
| Output tokens | 112,281 |
| Assistant messages with usage | 188 |
| No-cache sensitivity at supplied contest rates | CNY 10.322410 |

The observed balance change is not a request-level invoice and cannot exclude
other account activity. The controller applies its unchanged 0.1 cache-price
ratio. The contest gateway's cache billing was not verified, so this does not
establish compliance with the A-track CNY 3 or B-track CNY 20 allowance.
Only CNY 0.078691 of the configured estimated-cost stop remained.

## Reproduce and Inspect

```sh
docker build --platform linux/amd64 \
  --build-arg NODE_BASE=node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f \
  -t pyrapi:v20a-evidence .
python3 scripts/run_baseline.py --image pyrapi:v20a-evidence --label v20a-evidence
python3 scripts/compare_stages.py \
  --run-root .local-output/v20a-evidence-20261203-184426 \
  --data-root ../train \
  --scorer ../参赛者初始Docker/scoring/score_predictions_v2.py
```

Provide the credential only through `OPENAI_API_KEY` in the process
environment. A rerun gets a different timestamp; use its directory for scoring.

- [Run metadata](../.local-output/v20a-evidence-20261203-184426/metadata.json)
- [Final score and source diagnostics](../.local-output/v20a-evidence-20261203-184426/reports/baseline.json)
- [Stage scores](../.local-output/v20a-evidence-20261203-184426/reports/stages.json)
- [Baseline completion replay](../.local-output/baseline-20261203-182157/reports/completion_replay.json)

Image: `pyrapi:v20a-evidence`

```text
sha256:4d2b513c6185d9cdee2887dc181b158aa15e0189f9d58566f624b4f005b17115
```

Export: `.local-output/images/pyrapi_v20a-evidence.tar`, approximately 121 MiB.
`docker load` succeeded. SHA-256:

```text
3bc76f1f3480c9cdc8cad87ea31618c54fa6c6de72f744b95f280a4807378d68
```

## Next Isolated Changes

1. Provide an index-aware, normalized-field answer builder and set-difference
   assertions so PI does not reimplement XML record numbering or JSON escaping.
2. Review top-three TA handling separately from physical-ID union. The current
   interleaving can lose a correct explorer candidate, and J has to rediscover
   it. Simply prioritizing all shared records is not a complete solution.
3. Check anchor attack relevance and reconcile explicit background exclusions
   with submitted IDs. Preserve lifecycle completion without blanket DLL bans.
4. Repeat paired runs and validate gateway cost behavior before promoting a
   B-track submission. Keep the v19c baseline image and tar as the reference.
