#!/usr/bin/env python3
"""Exercise the real PyraPI logkit against a generated corpus, without an LLM."""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
from collections import Counter
from pathlib import Path


def check(root, logkit_path, samples_per_file=300):
    spec = importlib.util.spec_from_file_location("_dataset_logkit_check", logkit_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    root = Path(root).resolve()
    module.SCENES_DIR = root / "scenes"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    rows, errors = [], []
    for entry in manifest["scenes"]:
        scene = entry["scene"]
        metadata = json.loads((root / "metadata" / f"{scene}.json").read_text(encoding="utf-8"))
        wanted = {rid for item in metadata["events"] for rid in item["physical_ids"]}
        index = module.index(scene)
        counts = Counter(item["filepath"] for item in index.values())
        seen, parsed, injected = 0, 0, 0
        sources = Counter()
        for fp in module.files(scene):
            interval = max(1, counts[fp] // max(1, samples_per_file))
            count = 0
            for rid, ordinal, raw in module.iter_records(scene, fp):
                count += 1
                seen += 1
                if index[rid] != {"filepath": fp, "linenumber": ordinal}:
                    errors.append(f"{scene}: raw lookup mismatch {rid}")
                if rid in wanted or ordinal == 1 or ordinal % interval == 0:
                    fields = module.fields(fp, raw)
                    parsed += 1
                    injected += int(rid in wanted)
                    sources[fields.get("src", "missing")] += 1
                    if fields.get("src") in (None, "other") or not isinstance(fields.get("ts"), (float, int)) or not math.isfinite(fields["ts"]):
                        errors.append(f"{scene}: record is not normalized by real logkit: {rid} {fp}")
            if count != counts[fp]:
                errors.append(f"{scene}: enumeration count differs for {fp}")
        if seen != len(index) or injected != len(wanted):
            errors.append(f"{scene}: did not enumerate/parse all indexed/challenge records")
        # This exercises the Agent's actual batched ID -> original text path.
        picked = module.records_by_id(scene, sorted(wanted))
        if set(picked) != wanted:
            errors.append(f"{scene}: records_by_id misses challenge evidence")
        rows.append({"scene": scene, "ok": not any(error.startswith(scene + ":") for error in errors),
                     "enumerated_records": seen, "parsed_records": parsed,
                     "all_challenge_records_parsed": injected, "sources": dict(sources)})
        module.drop_cache(scene)
    return {"ok": not errors, "errors": errors, "scenes": rows,
            "scope": "All positions enumerated; every authored attack/control parsed; background sampled across each file; no LLM or Agent score."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--logkit", type=Path, default=Path(__file__).resolve().parents[1] / "submission_agent/workspace/logkit.py")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = check(args.root, args.logkit)
    destination = args.output or args.root / "logkit_compatibility.json"
    destination.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{'PASS' if report['ok'] else 'FAIL'}: "
          f"{sum(row['enumerated_records'] for row in report['scenes']):,} enumerated; "
          f"{sum(row['parsed_records'] for row in report['scenes']):,} normalized")
    for error in report["errors"][:25]:
        print(error)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
