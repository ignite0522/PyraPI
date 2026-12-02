#!/usr/bin/env python3
"""Show the ORIGINAL source of one or more flagged records (by physical id).

Usage: show.py pr-xxxx [pr-yyyy ...]
Prints filepath, linenumber and the raw line / <Event> block / bash record.
Only touches the few records requested, so it is safe during review.
"""
import json
import os
import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: show.py <physical_id> [<physical_id> ...]")
        return 2
    index_path = Path(os.environ["SCENE_INDEX"])
    data_dir = Path(os.environ["SCENE_DATA"])
    index = json.loads(index_path.read_text(encoding="utf-8"))
    cache = {}
    for pid in sys.argv[1:]:
        entry = index.get(pid)
        if not entry:
            print(f"UNKNOWN_ID: {pid}")
            continue
        fp = entry["filepath"]
        ln = int(entry["linenumber"])
        p = data_dir / fp[len("data/"):] if fp.startswith("data/") else data_dir / fp
        suffix = p.suffix.lower()
        try:
            if suffix == ".xml":
                blocks = cache.get(p)
                if blocks is None:
                    blocks = re.findall(r"<Event\b.*?</Event>", p.read_text(encoding="utf-8", errors="replace"), re.S)
                    cache[p] = blocks
                raw = blocks[ln - 1]
            elif suffix == ".bash_history":
                recs = cache.get(p)
                if recs is None:
                    recs, cur = [], None
                    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                        if re.fullmatch(r"#\d+", line):
                            if cur is not None:
                                recs.append(cur)
                            cur = [line]
                        elif cur is not None:
                            cur.append(line)
                    if cur is not None:
                        recs.append(cur)
                    cache[p] = recs
                raw = "\n".join(recs[ln - 1])
            else:
                lines = cache.get(p)
                if lines is None:
                    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
                    cache[p] = lines
                raw = lines[ln - 1]
        except Exception as exc:
            print(f"{pid} | {fp}:{ln} | READ_ERROR {exc}")
            continue
        if suffix == ".xml":
            raw = re.sub(r"\n\s*\n", "\n", raw)
        print(f"=== {pid} | {fp}:{ln} ===")
        print(raw[:2500])
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(0)
