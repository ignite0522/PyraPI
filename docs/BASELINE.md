# Docker Baseline

These helpers evaluate and inspect a prebuilt agent image. They are excluded
from the submission image and do not change its production code or prompts.

The first measured run is documented in
[v19c baseline: 2026-12-03](BASELINE_2026-12-03.md).

## Run

Run commands from the repository root. Docker and host Python 3.10+ are required.
Make `OPENAI_API_KEY` available in the environment before the paid run. Do not
put its value in shell arguments, repository files, or diagnostic reports.

```sh
python3 -m unittest discover -s tests
docker build --platform linux/amd64 -t pyrapi:v19c-baseline-9cad75d .
python3 scripts/run_baseline.py
```

The original v19c regression suite marked 17 known defects as expected failures.
As each defect is repaired, its test becomes an ordinary passing test. Six
session/arbitration regressions were deferred in the evidence-completion
patch. The second engineering round fixes two of those; four session lifecycle
regressions remain. The tests do not call a model or require Docker.

Default run settings:

| Setting | Value |
| --- | --- |
| Image | `pyrapi:v19c-baseline-9cad75d` |
| Endpoint | `https://api.deepseek.com/v1` |
| Model | `deepseek-flash` |
| Training root | `../train` |
| Workers | 3 |
| Overall deadline | 52 minutes |
| Training platform allowance | CNY 3 |
| Existing estimated-cost stop | CNY 2.4 |

Run `python3 scripts/run_baseline.py --help` for overrides. The launcher resolves
the image tag to an immutable image ID and compares the image's production
source hashes with the checkout before starting model calls. Python bytecode
and macOS metadata excluded by the Docker build are not source inputs.
The checkout and image must match: to evaluate an edited checkout, build a new
tag and pass `--image <tag> --label <experiment-name>`. Historical results remain
in their original directories.

The cost stop uses v19c's original estimator and cache ratio. It is not a provider
invoice or a strict reservation for in-flight requests. The competition's B
track allowance is CNY 20 for 21 hidden scenes, not the training allowance.
Results on the three training scenes do not reproduce a B-track leaderboard
score. Model aliases, provider latency, and sampling can also change results.

Only each scene's `Label_Index.json` and `data/` are mounted into the container,
read-only. `Label.json`, scoring code, and reports remain on the host. The local
Docker network is not a simulation of the competition's gateway-only firewall.
On an ARM Mac, this command runs the amd64 image under emulation, so timing is
not directly equivalent to the competition host.

## Inspect

Each run gets a new directory under `.local-output/baseline-YYYYMMDD-HHMMSS`.
With `--label`, `baseline` is replaced by the experiment name. The timestamp
uses Asia/Shanghai.

```text
metadata.json          Source hashes, image ID, settings, exit status
controller.log         Original controller output, with the known key redacted
answers/               Only scene predictions and done.txt
diagnostics/run-*/     Allowlisted A/B/J snapshots and publication history
reports/baseline.json  Final answers scored with the official scorer
```

The external trace bootstrap wraps publication and lifecycle boundaries. It
does not replace model responses, rewrite prompts, intercept the model stream,
or select answers using labels. It snapshots notes, rules, predictions, and
controller counters before the original cleanup runs. It also retains shallow
`work/*.py` answer-building helpers, `work/completion.report.json`,
`work/answer.manifest.json`, and `work/answer.report.json`,
with file-size, symlink, and known-credential redaction safeguards. It excludes `.agent`, environment
variables, raw hit JSONL files, and model transcripts.

The answer report is written before publication. Its `output_sha256` must
match the workspace file named by `output` to confirm that candidate was
published there. The controller reserializes final `predict.json`, so compare
parsed JSON content, not byte hashes, across that boundary.
Failed attempts leave the previous answer and report intact; also check the
latest command's exit status rather than treating an old matching report as
proof that the latest attempt succeeded.

After a run, compare the stage outputs:

```sh
python3 scripts/compare_stages.py \
  --run-root .local-output/baseline-YYYYMMDD-HHMMSS \
  --data-root ../train \
  --scorer ../参赛者初始Docker/scoring/score_predictions_v2.py
```

This writes `reports/stages.json`. A/J/fallback use the latest valid published
snapshot when available, not the highest-scoring snapshot. B uses its captured
workspace answer because v19c does not publish B directly. Missing stages have
a null score; zero-filled macro means report coverage separately. Pairwise
deltas require valid outputs on both sides.

The final and stage reports include physical-record precision/recall, missed
steps, tactical evidence, and per-source TP/FP/FN. Diagnostics are for offline
development only and must not be placed in the submission's answer directory.

## Offline Completion Replay

```sh
python3 scripts/replay_completion.py \
  --run-root .local-output/baseline-YYYYMMDD-HHMMSS \
  --data-root ../train \
  --scorer ../参赛者初始Docker/scoring/score_predictions_v2.py
```

This applies the current completion diagnostic to saved A/B/fallback/J answers.
It does not run a model or modify the saved answers. The production tool's
temporary workspace contains only log data and the physical-ID index; labels
are used by the host scorer after the tool exits. The report distinguishes
candidate precision from the hypothetical score if all candidates were
accepted. Neither metric is a measured score for the changed agent.

## Offline Tactic Replay

```sh
python3 scripts/replay_arbitration.py \
  --run-root .local-output/baseline-YYYYMMDD-HHMMSS \
  --data-root ../train \
  --scorer ../参赛者初始Docker/scoring/score_predictions_v2.py
```

This prints a JSON comparison of seven fixed, label-free tactic ordering
policies on saved A/B drafts. It does not run J, change saved answers, or
select a runtime winner using labels. Every policy keeps the same physical
union, including the existing fallback to A when the union exceeds 400 IDs.
The production A-window policy protects A's originally scored candidates
within each tactic; it does not guarantee better overall tactic F1.
