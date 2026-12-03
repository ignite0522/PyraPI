# v20b2: Evidence-Consistent Judging

## Result and Status

The completed three-scene Docker run scored **93.390805**, compared with
v20a's **93.224728**: a small **+0.166076** difference. It is **+3.674208**
above the failed v20b attempt and **+1.162602** above the v19c baseline.
This is an experimental candidate, not a demonstrated stable improvement
or a verified improvement on the 21-scene B leaderboard.

| Scene | v19c | v20a | v20b | v20b2 |
| --- | ---: | ---: | ---: | ---: |
| 2024-05-30-apt28 | 100.000000 | 100.000000 | 89.172414 | 100.000000 |
| apt29-adfs | 95.172414 | 94.674185 | 94.977376 | 95.172414 |
| uat4356 | 81.512195 | 85.000000 | 85.000000 | 85.000000 |
| **Macro mean** | **92.228203** | **93.224728** | **89.716596** | **93.390805** |

Keep the frozen reference images and both attempts. One run per candidate,
different explorer outputs, and the A timeout below prevent a causal or
robustness claim about the prompt change.

## Isolated Correction

Only `submission_agent/workspace/JUDGE.md` changed from the frozen
`pyrapi:v20b-answer` image. The answer helper, source parsers, completion
algorithm, fallback policy, model settings, and dependencies are unchanged.

The preceding v20b run exposed two judgment failures, not publication errors:

- J described later login records as unrelated operations, but retained them
  and a tactic because the prompt described false positives as inexpensive.
- J removed seven module-load records as ordinary system DLLs. Offline
  inspection found three true positives among them: startup-adjacent loads
  in the same process instance. The four false positives were much later
  isolated activity in that same instance.

The correction removes the per-record cost argument. Confirmed background
must be removed from both physical evidence and unsupported tactics.
Conversely, a common filename or system directory alone cannot establish
background. J must examine stable instance identity, startup-relative
timing, adjacent actions, and cross-source correspondence. Neither shared
PID nor temporal distance alone determines inclusion.

No scene names, record IDs, DLL names, timing thresholds, or gold tactic
mappings were added to the prompt. PI still writes the selection rules.
No labels are mounted into inference.

## Verification Before Inference

Host Python 3.12 and the image's Python 3.11 each ran 226 tests: 222 ordinary
passes and four expected failures. Container tests had networking disabled
and used synthetic fixtures plus the external scoring code, not training
labels. The remaining failures concern pre-existing session lifecycle
behavior and are not claimed fixed.

An additional synthetic check exercised 21 distinct scenes, seven parallel
workers, and 42 helper subprocesses for A/B. All helper builds, 21 fallbacks,
and 21 J workspace preparations succeeded without cross-scene writes. This
does not measure real 21-scene memory, latency, or prediction quality.

The review also reproduced an older workspace-name risk: names such as
`scene one` and `scene-one` normalize to the same slug in `session.py`.
Preparing the second workspace can delete the first. This is not introduced
or repaired by this candidate; the three training names do not trigger it.
The four expected-failure tests do not include this additional finding.

Image: `pyrapi:v20b2-judge`

```text
sha256:e018f254074e482c6b270ee01d4425f829b6bcdf4640128d2391d209d55d9b32
```

Build and run:

```sh
docker build --platform linux/amd64 \
  --build-arg NODE_BASE=node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f \
  -t pyrapi:v20b2-judge .
python3 scripts/run_baseline.py --image pyrapi:v20b2-judge --label v20b2-judge
```

Credentials are supplied only through the process environment. The full run
uses `deepseek-flash`, three workers, high thinking, and the same CNY 2.4
estimated-cost stop. This reruns A and B as well as J, so it is not a
fixed-draft causal experiment of the prompt change.

## Measured Run

Run directory: `.local-output/v20b2-judge-20261203-213005`.
Inference ran on December 3, 2026, from 21:30:05 to 21:41:21 Asia/Shanghai,
approximately 676 seconds.
The launcher's source comparison confirmed that only `workspace/JUDGE.md`
changed from the preceding v20b run and that host/image sources matched.
The container exited 0, all final predictions were valid, `done.txt`
existed, and trace capture reported no errors. Eight roles reported
`finished`; apt28 A reported `time`. Individual Pi exit codes are not
retained, so `finished` is not itself proof of subprocess success.

During A, apt28 reached its 5.5-minute limit with no usable first answer.
Its archive contains nine rules, but no answer manifest, helper report, or
A publication. Only the initial empty prediction was published. This is
evidence of failing to reach the first checkpoint, not an observed instance
of losing a previously published valid answer. Tool transcripts are not
retained, so transient files between polling intervals cannot be ruled out.
The run continued unchanged through B and J; the timeout is not excluded
from the final comparison. A's TASK and controller were unchanged from v20b,
so this timeout is not evidence of a direct effect of the JUDGE edit.

| Scene | A | B | Fallback | J |
| --- | ---: | ---: | ---: | ---: |
| 2024-05-30-apt28 | missing | 76.944444 | 76.944444 | 100.000000 |
| apt29-adfs | 93.037037 | 91.806020 | 93.037037 | 95.172414 |
| uat4356 | 76.454545 | 83.372093 | 83.372093 | 85.000000 |
| **Macro mean** | **56.497194** | **84.040853** | **84.451192** | **93.390805** |

The A macro mean zero-fills the missing stage; it is not a measured zero
score for an observed A answer. A coverage was 2/3 and its valid-only mean
was 84.745791. `compare_stages.py` exited 2 to flag that missing stage, but
produced the complete stage report; final evaluation exited 0.

All three J outputs improved over their own fallback, by a mean 8.939613.
This is a within-run stage difference, not an 8.94-point improvement over
v20a or evidence that the changed prompt alone caused the gain.

- apt28 B supplied 21 TP and no FP after A failed to publish. J added six
  correct three-source process exits and replaced an ineffective TA0005
  candidate. Final: 27 TP, zero FP/FN, all ten steps, both tactics.
- apt29 A/fallback had 23 TP, four FP, and four FN. J added four correct
  Security/Sysmon exits; it did not introduce the four false positives.
  Final: 27 TP, four FP, zero FN, all seven steps, both tactics. All four
  false positives were already shared by A and B and remained uncorrected.
- uat B/fallback had 21 TP plus one background failed-login record. J
  explicitly removed that record, reaching 21 TP and zero FP/FN. All six
  steps were covered; four gold tactical categories remained unhit.

No final scene lost a gold physical record. The remaining mean score gap
is not solely a recall issue: shared false positives and tactical evidence
selection need separate work.

### Publication Audit

All eight roles that produced answers used the helper. Their output hashes
matched the captured workspace JSON, all eight schemas passed, and parsed
documents matched the controller drafts. All three final predictions matched
J. Verification covered 230 archived artifacts, including 123 from J, with no
hash mismatches.

There were four retained completion reports. Only apt28 J contained
candidates: six true positives, all retained. The three uat reports (A/B/J)
had zero candidates. apt29 J's four added true positives came from a
PI-written rule and an `ids_file`, not a retained completion report.
All three J changes agreed with both helper delta representations and the
verdicts. apt28 also recovered 15 tactic points by changing the third
TA0005 candidate; its improvement was not solely due to added records.

## Cost

| Measurement | Value |
| --- | ---: |
| Original controller estimate | CNY 2.0304116 |
| Observed provider-account balance decrease | CNY 0.44 |
| Input tokens, including cached input | 4,059,133 |
| Cached input tokens | 3,798,528 |
| Output tokens | 93,687 |
| Assistant messages with recorded usage | 178 |
| No-cache sensitivity at supplied contest rates | CNY 8.867762 |

The balance change is account-level, not a request-level invoice, and
cannot exclude other account activity. No absolute balance or credential
is stored here. The unchanged estimator uses a 0.1 cached-input price
ratio. Pricing all input at CNY 2/million and output at CNY 8/million gives
the no-cache sensitivity, not an actual gateway bill. Competition gateway
billing remains unverified; the local estimate does not prove compliance
with the A-track CNY 3 or B-track CNY 20 allowance.

## Frozen Artifact

Export: `.local-output/images/pyrapi_v20b2-judge.tar`,
126,523,904 bytes (approximately 121 MiB). SHA-256:

```text
cc75a31d0546c6a46cf90d9bc58b3142c810657cc64829dbe92436697ac5e25a
```

`docker load` succeeded. The archive names only `pyrapi:v20b2-judge`; the
before/after image IDs match the run metadata. Verification is recorded in
[artifact_verification.json](../.local-output/v20b2-judge-20261203-213005/artifact_verification.json).

- [Run metadata](../.local-output/v20b2-judge-20261203-213005/metadata.json)
- [Final scores and source errors](../.local-output/v20b2-judge-20261203-213005/reports/baseline.json)
- [Stage comparison](../.local-output/v20b2-judge-20261203-213005/reports/stages.json)
- [A checkpoint audit](../.local-output/v20b2-judge-20261203-213005/reports/audit_A.json)
- [B and fallback audit](../.local-output/v20b2-judge-20261203-213005/reports/audit_B_fallback.json)
- [J and publication audit](../.local-output/v20b2-judge-20261203-213005/reports/audit_J.json)
- [Failed first attempt](EXPERIMENT_2026-12-03_V20B.md)

## Next Isolated Work

1. Make first-answer checkpoints observable and test an early-publication
   milestone or remaining-time reminder. Do not silently increase the time
   limit when comparing with prior runs.
2. Audit A/B agreement as well as disagreements. Shared selection is not
   proof of relevance; the four apt29 false positives were shared.
3. Version the tactic vocabulary and test evidence observability separately
   from physical recall. Do not map training filenames directly to tactics.
4. Repair the known session lifecycle and workspace-name risks, then run
   fixed-draft J comparisons and repeated full runs before promoting a
   B-track candidate.
