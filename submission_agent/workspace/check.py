#!/usr/bin/env python3
"""Validate answers before finishing.

Usage:
    python3 check.py <scene>      # validate answers/<scene>.json
    python3 check.py --all        # summary for every scene

Checks the exact submission schema and that every ID exists in that scene's
Label_Index.json, and prints size/consistency warnings. Exit 0 = valid.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import logkit  # noqa: E402

TA_RE = re.compile(r"^TA\d{4}$")
ANSWERS = logkit.WS / "answers"


def check_scene(scene, verbose=True):
    path = ANSWERS / f"{scene}.json"
    if not path.exists():
        if verbose:
            print(f"[{scene}] MISSING answers/{scene}.json")
        return False
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[{scene}] INVALID: cannot parse: {exc}")
        return False
    errors, warnings = [], []
    if not isinstance(doc, dict) or set(doc) != {"ta_physical_ids", "physical_id_set"}:
        errors.append("top level must be exactly {ta_physical_ids, physical_id_set}")
        doc = doc if isinstance(doc, dict) else {}
    idx = logkit.index(scene)
    ids = doc.get("physical_id_set")
    ta = doc.get("ta_physical_ids")
    if not isinstance(ids, list):
        errors.append("physical_id_set must be a list")
        ids = []
    if not isinstance(ta, dict):
        errors.append("ta_physical_ids must be an object")
        ta = {}
    unknown = [i for i in ids if not isinstance(i, str) or i not in idx]
    if unknown:
        errors.append(f"{len(unknown)} IDs not in this scene's index, e.g. {unknown[:3]}")
    idset = {i for i in ids if isinstance(i, str)}
    for tactic, vals in ta.items():
        if not isinstance(tactic, str) or not TA_RE.fullmatch(tactic):
            errors.append(f"bad tactic key {tactic!r}")
            continue
        seq = vals if isinstance(vals, list) else [vals]
        if not seq or any(not isinstance(v, str) or not v.strip() for v in seq):
            errors.append(f"{tactic}: values must be non-empty ID strings")
            continue
        bad = [v for v in seq if v not in idx]
        if bad:
            errors.append(f"{tactic}: {len(bad)} unknown IDs")
        if len(seq) > 3:
            warnings.append(f"{tactic}: only the first 3 candidates are scored")
        if any(v not in idset for v in seq[:3]):
            warnings.append(f"{tactic}: evidence IDs missing from physical_id_set")
    n = len(idset)
    if n > 400:
        errors.append(f"{n} records exceeds the controller's 400-record limit")
    if n == 0:
        warnings.append("empty answer (scores 0 if the scene has an attack)")
    if n > 150:
        warnings.append(f"{n} records: every false positive lowers the 20-pt record F1 "
                        "AND the 50-pt step score")
    status = "INVALID" if errors else "VALID"
    if verbose or errors:
        print(f"[{scene}] {status} records={n} tactics={sorted(ta)}")
        for w in warnings:
            print(f"  WARNING: {w}")
        for e in errors:
            print(f"  ERROR: {e}")
    logkit.drop_cache(scene)
    return not errors


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    if argv[0] == "--all":
        ok = missing = bad = 0
        for scene in logkit.scenes():
            if not (ANSWERS / f"{scene}.json").exists():
                print(f"[{scene}] MISSING")
                missing += 1
            elif check_scene(scene, verbose=False):
                ok += 1
                print(f"[{scene}] VALID")
            else:
                bad += 1
        print(f"valid={ok} invalid={bad} missing={missing}")
        return 0 if bad == 0 and missing == 0 else 1
    return 0 if check_scene(argv[0]) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
