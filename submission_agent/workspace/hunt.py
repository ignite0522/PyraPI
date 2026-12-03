#!/usr/bin/env python3
"""hunt: run a rule over every record of a scene; hits go to disk, only a summary is printed.

A rule is a Python file defining

    def match(fp, raw, f):   # fp = "data/...", raw = record text, f = logkit.fields(fp, raw)
        return None          # not interesting
        return "label"       # hit; the label is an AGGREGATION KEY, e.g. f"{f['host']}|{f.get('image')}"
    (a 2-argument match(fp, raw) also works)

Good labels are aggregation keys (host|image, host|parent>image, dst_ip:port, user|src_ip ...):
the summary then shows which keys are common (background) and which are rare (long tail).

Commands:
    python3 hunt.py run  <scene> <rule.py> [--files SUBSTR] [--show 3] [--rare 8]
        -> writes work/hits/<rule>.jsonl, prints the most common labels, the LONG-TAIL labels
           (<=3 hits), warnings for too-coarse labels / parse failures, and samples
           (long-tail labels first; near-duplicates folded, with counts)
    python3 hunt.py peek <scene> <rule> [--label L] [--grep REGEX] [--offset 0] [--n 10]
        -> read part of a previous hit set, including record IDs
    python3 hunt.py labels <scene> <rule> [--label TEXT] [--grep REGEX] [--offset 0] [--limit 30]
        -> count labels in a previous hit set; filter label names by substring or regex
    python3 hunt.py novel <scene>
        -> leads: files created then executed/loaded, binaries run only 1-2 times,
           external endpoints contacted by a single host, self-signed CN=<IP> certificates
    python3 hunt.py schema <scene> [--bare] [--source SRC] [--event EVENT] [--offset 0] [--limit 8]
        -> compact source/event counts, then a page of normalized and unmapped fields;
           source/event filters are exact; --bare selects event types where f carries
           nothing beyond src/host/event/ts
    python3 hunt.py seed <scene> <answer.json> [--name mine]
        -> turn an answer file (e.g. answers/<scene>.json) into a hit set (label = tactic or "-"),
           prints the same summary as run; then peek/ids work on it
    python3 hunt.py ids  <scene> <rule> [--label L] [--grep REGEX] [--out work/x.ids]
        -> write matching record IDs to a file (prints only the count)

Printed output is hard-capped (~4000 chars), so a too-broad rule costs nothing extra:
look at the counts, then tighten the rule or peek at a part.
"""
import argparse
import collections
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import logkit

CAP = 4000
HITS = logkit.WS / "work" / "hits"
_SIG_SUB = [
    (re.compile(r"\d{4}-\d\d-\d\d[T ][\d:.]+Z?"), "<T>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\b"), "<GUID>"),
    (re.compile(r"\b[0-9a-fA-F]{16,}\b"), "<HEX>"),
    (re.compile(r"\d+"), "<N>"),
]


def _sig(raw):
    s = logkit.brief(raw, 600)
    for rx, rep in _SIG_SUB:
        s = rx.sub(rep, s)
    return s


def _short(fp):
    return "/".join(fp.split("/")[-2:])


class Out:
    def __init__(self, cap=CAP):
        self.cap, self.used, self.cut = cap, 0, False

    def __call__(self, text=""):
        if self.cut:
            return
        if self.used + len(text) + 1 > self.cap:
            print(text[: max(0, self.cap - self.used)])
            print(f"... [输出已截断到 {self.cap} 字符；请收紧规则或用 peek --label/--grep 只看一部分]")
            self.cut = True
            return
        print(text)
        self.used += len(text) + 1


def _print_page(out, lines, offset, total, limit, unit, option="--limit"):
    """Reserve the continuation line so the next offset cannot skip unseen rows."""
    footer = f"(本页 {len(lines)} {unit}；下一页 --offset {offset + len(lines)} {option} {limit})"
    available = out.cap - out.used - len(footer) - 1
    shown = 0
    for line in lines:
        if len(line) + 1 > available:
            if shown or available < 30:
                break
            suffix = " ...（单行已缩短）"
            line = line[:available - len(suffix) - 1] + suffix
        out(line)
        available -= len(line) + 1
        shown += 1
    next_page = f"；下一页 --offset {offset + shown} {option} {limit}" if offset + shown < total else ""
    out(f"(本页 {shown} {unit}{next_page})")


def _load_rule(path):
    spec = importlib.util.spec_from_file_location("rule", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not hasattr(mod, "match"):
        raise SystemExit(f"{path}: 需要定义 match(fp, raw, f)")
    fn = mod.match
    try:
        nargs = fn.__code__.co_argcount
    except AttributeError:
        nargs = 3
    if nargs >= 3:
        return lambda fp, raw: fn(fp, raw, logkit.fields(fp, raw))
    return fn


def cmd_run(a):
    match = _load_rule(a.rule)
    name = Path(a.rule).stem
    HITS.mkdir(parents=True, exist_ok=True)
    dst = HITS / f"{name}.jsonl"
    by_label, by_file = collections.Counter(), collections.Counter()
    groups = collections.defaultdict(lambda: collections.OrderedDict())
    tspan = {}                       # label -> [min_ts, max_ts, {hour buckets}]
    total, errors, t0 = 0, 0, time.time()
    with dst.open("w", encoding="utf-8") as fh:
        for fp in logkit.files(a.scene):
            if a.files and a.files not in fp:
                continue
            for rid, n, raw in logkit.iter_records(a.scene, fp):
                try:
                    label = match(fp, raw)
                except Exception:
                    errors += 1
                    continue
                if not label:
                    continue
                label = str(label)
                total += 1
                by_label[label] += 1
                by_file[fp] += 1
                fh.write(json.dumps({"id": rid, "fp": fp, "n": n, "label": label, "raw": raw},
                                    ensure_ascii=False) + "\n")
                g = groups[label]
                sig = _sig(raw)
                if sig in g:
                    g[sig][0] += 1
                elif len(g) < 200:
                    g[sig] = [1, fp, raw]
                ts = logkit.fields(fp, raw).get("ts")
                if isinstance(ts, (int, float)):
                    sp = tspan.setdefault(label, [ts, ts, set()])
                    sp[0], sp[1] = min(sp[0], ts), max(sp[1], ts)
                    if len(sp[2]) < 1000:
                        sp[2].add(int(ts // 3600))
    out = Out()

    def span(k):
        sp = tspan.get(k)
        if not sp:
            return ""
        d = sp[1] - sp[0]
        t = f"{d / 60:.0f}分" if d < 3600 else (f"{d / 3600:.1f}时" if d < 86400 else f"{d / 86400:.1f}天")
        return f"[{t}" + (f"/{len(sp[2])}段" if len(sp[2]) > 1 else "") + "]"

    def desc(k):
        return f"{k}={by_label[k]}{span(k)}"

    out(f"规则 {name}: 命中 {total} 条，{len(by_label)} 个 label（{time.time() - t0:.0f}s，match 异常 {errors} 次）→ {dst}")
    warn = []
    if errors and errors > 0.01 * max(1, total + errors):
        warn.append(f"match 抛异常 {errors} 次，规则有 bug，先修（可在 match 里 try/except 后返回 None）")
    if by_label:
        if len(by_label) > 50:
            warn.append(f"label 过多（{len(by_label)} 个），摘要不能列全；用 "
                        f"labels {a.scene} {name} --label 子串 / --grep REGEX 筛选，"
                        "再用 --offset / --limit 翻页")
        top, top_n = by_label.most_common(1)[0]
        if top_n > 2000 and top_n > 0.4 * total:
            warn.append(f"label [{top}] 独占 {top_n} 条：label 太粗/规则太宽，改成聚合键（如 主机|进程、目的IP:端口）或收紧条件")
        bad = [k for k in by_label if re.search(r"(?i)fail|error|unknown|none|parse", k)]
        if bad and sum(by_label[k] for k in bad) > 0.2 * total:
            warn.append(f"{sum(by_label[k] for k in bad)} 条落在 {bad[:3]} 这类 label：多半是解析失败，用 f=logkit.fields(...) 的字段")
    for w in warn:
        out("⚠ " + w)
    out("（[跨度/小时段]：攻击通常是一次性的短时突发；跨很多小时段反复出现的多半是周期性背景/运维）")
    out("最多的 label: " + ", ".join(desc(k) for k, _ in by_label.most_common(12)))
    burst = sorted((k for k, v in by_label.items() if 2 <= v <= 60 and k in tspan
                    and tspan[k][1] - tspan[k][0] <= 7200 and len(tspan[k][2]) <= 3),
                   key=lambda k: (by_label[k], k))
    rare = sorted((k for k, v in by_label.items() if v <= 3 and k not in set(burst)),
                  key=lambda k: (by_label[k], k))
    if len(by_label) > 12:
        if burst:
            out(f"短时突发 label（2~60 条且集中在 2 小时内，共 {len(burst)} 个）: " + ", ".join(desc(k) for k in burst[:20]))
        out(f"长尾 label（≤3 条，共 {len(rare)} 个）: " + ", ".join(desc(k) for k in rare[:25]))
    out("按文件: " + ", ".join(f"{_short(k)}={v}" for k, v in by_file.most_common(10)))
    order = [k for k, _ in by_label.most_common()]
    if len(by_label) > 12:
        first = burst[: a.rare] + rare[: a.rare]
        order = first + [k for k in order if k not in set(first)]
    for label in order:
        g = groups[label]
        out(f"--- [{label}] {by_label[label]} 条{span(label)}，{len(g)}{'+' if len(g) >= 200 else ''} 种不同模式；前 {a.show} 种：")
        for cnt, fp, raw in sorted(g.values(), key=lambda x: -x[0])[: a.show]:
            out(f"  x{cnt} {_short(fp)}: {logkit.brief(raw, a.width)}")
    return 0


_PRIV = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.|169\.254\.|22[4-9]\.|23\d\.|255\.|::1|fe80|ff0)")
_NOISE_FILE = re.compile(r"(?i)(\\var\\log\\|\.log$|\.tmp$|\\temp\\[^\\]*\.tmp)")


def _norm_path(p):
    return (p or "").strip().strip('"').replace("/", "\\").lower()


def cmd_novel(a):
    """Leads: what did the attacker bring into the environment? (new files used, rare binaries, rare endpoints)"""
    norm = _norm_path
    created, uses = {}, []
    img_count, img_hosts, img_first = collections.Counter(), collections.defaultdict(set), {}
    ext = collections.defaultdict(lambda: [0, set(), set(), None])   # dst -> [n, hosts/srcs, ports, first_ts]
    certs = collections.Counter()
    resolved, named = set(), set()
    path_re = re.compile(r'[a-z]:\\[^"\s|]+|/(?:usr|tmp|opt|home|var|etc|dev/shm|root)/[\w./-]+')
    for fp in logkit.files(a.scene):
        for rid, n, raw in logkit.iter_records(a.scene, fp):
            f = logkit.fields(fp, raw)
            h, ev, ts, src = f.get("host", ""), str(f.get("event")), f.get("ts") or 0, f.get("src", "")
            if src in ("ecar", "sysmon"):
                if ev in ("FILE/CREATE", "FILE/WRITE", "FILE/RENAME", "11"):
                    p = norm(f.get("file"))
                    if p and (h, p) not in created:
                        created[(h, p)] = ts
                elif ev in ("PROCESS/CREATE", "1"):
                    img = norm(f.get("image"))
                    if img:
                        img_count[img] += 1
                        img_hosts[img].add(h)
                        img_first.setdefault(img, (h, f.get("user", ""), (f.get("cmd") or "")[:90], (f.get("parent") or "").split("\\")[-1].split("/")[-1]))
                        uses.append((h, img, ts, "exec"))
                    for m in path_re.findall((f.get("cmd") or "").lower()):
                        uses.append((h, norm(m), ts, "arg"))
                elif ev in ("MODULE/LOAD", "7"):
                    uses.append((h, norm(f.get("file")), ts, "load"))
            dst = f.get("dst_ip")
            if dst and not _PRIV.match(str(dst)) and src in ("ecar", "sysmon", "zeek:conn"):
                e = ext[dst]
                e[0] += 1
                e[1].add((src if src == "zeek:conn" else "host", h if src != "zeek:conn" else f.get("src_ip", "?")))
                if f.get("dst_port") is not None:
                    e[2].add(f.get("dst_port"))
                e[3] = e[3] or ts
            if src == "zeek:dns":
                for ans in (f.get("_", {}).get("answers") or []):
                    resolved.add(str(ans))
            if src == "zeek:ssl" and f.get("dst_ip") and f.get("sni") and not re.match(r"^[\d.]+$", str(f.get("sni"))):
                named.add(f.get("dst_ip"))
            if src == "zeek:http" and f.get("dst_ip") and f.get("query") and not re.match(r"^[\d.:]+$", str(f.get("query"))):
                named.add(f.get("dst_ip"))
            if src == "zeek:x509":
                sub = f.get("sni") or ""
                if re.search(r"CN=\d+\.\d+\.\d+\.\d+", sub):
                    certs[sub] += 1
    out = Out()
    out(f"novel {a.scene}: 线索 = 攻击者带进环境的新东西（运维诱饵通常只用系统自带工具、跨多天反复出现）")
    used = collections.defaultdict(set)
    for h, p, ts, kind in uses:
        c = created.get((h, p))
        if c is not None and ts >= c and not _NOISE_FILE.search(p):
            used[(h, p)].add(kind)
    out(f"1) 新建后被执行/加载/在命令行中引用的文件（{len(created)} 个新建文件中的 {len(used)} 个）:")
    for (h, p), kinds in sorted(used.items())[:25]:
        out(f"   {h} {p} ← {','.join(sorted(kinds))}")
    sysdir = re.compile(r"(?i)^(c:\\windows\\(system32|syswow64|winsxs|servicing|softwaredistribution)|c:\\program files|\\usr\\(bin|sbin|lib)|\\bin\\|\\sbin\\)")
    rare = [i for i, c in img_count.items() if c <= 2]
    base = lambda i: i.split("\\")[-1]
    spread = collections.defaultdict(set)          # same file name on several hosts = software rollout
    for i in img_count:
        spread[base(i)].update(img_hosts[i])
    rare.sort(key=lambda i: (bool(sysdir.match(i)), len(spread[base(i)]) > 1, img_count[i], i))
    out(f"2) 全场景只执行过 1~2 次的程序（{len(rare)} 个；非系统目录、且只在一台主机出现的排前；多主机同名多半是软件分发）:")
    for i in rare[:22]:
        h, u, cmd, par = img_first[i]
        out(f"   x{img_count[i]}{'' if len(spread[base(i)]) <= 1 else f' (同名见于{len(spread[base(i)])}台)'} {h} {u} {par}> {i} | {cmd}")
    def single(who):
        kinds = collections.defaultdict(set)
        for k, v in who:
            kinds[k].add(v)
        return all(len(v) == 1 for v in kinds.values())

    lone = sorted(((d, e) for d, e in ext.items() if single(e[1]) and e[0] <= 30
                   and d not in resolved and d not in named), key=lambda x: (x[1][0], x[0]))
    out(f"3) 直连 IP 的外部地址：只被一台主机访问、连接很少、没有 DNS 解析也没有 SNI/Host 域名（{len(lone)} 个）:")
    for d, e in lone[:20]:
        out(f"   {d} ports={sorted(e[2])[:4]} n={e[0]} from={','.join(sorted(v for _, v in e[1]))}")
    if certs:
        out("   自签名 CN=<IP> 证书: " + ", ".join(f"{k} x{v}" for k, v in certs.most_common(8)))
    out("下一步：对每条线索用 主机+时间窗 写规则追溯它前后的进程树、登录、网络，再把各日志源的重复记录一起收进来。")
    return 0


_SCHEMA_NOISE = re.compile(
    r"(?i)^(id|objectid|actorid|tid|uid|fuid|trans_id|.*guid|.*rtid|timestamp_ms|utctime|"
    r"hostname|object|action|principal|pid|ppid|processid|newprocessid|parentprocessid|"
    r"layername|layernam(e)?)$")


def cmd_schema(a):
    """What does f actually carry per event type, and which raw fields are NOT mapped?"""
    stats = collections.defaultdict(lambda: {"n": 0, "norm": set(), "raw": {}})
    total = 0
    for fp in logkit.files(a.scene):
        for rid, i, raw in logkit.iter_records(a.scene, fp):
            f = logkit.fields(fp, raw)
            key = (f.get("src", "?"), str(f.get("event", "?")))
            st = stats[key]
            st["n"] += 1
            total += 1
            for k in f:
                if k != "_":
                    st["norm"].add(k)
            for k, v in (f.get("_") or {}).items():
                if k not in st["raw"] and v not in (None, "", "-", [], {}) \
                        and k not in logkit.CONSUMED and not _SCHEMA_NOISE.match(k):
                    st["raw"][k] = str(v)[:40]
    out = Out()
    bare = {k for k, st in stats.items()
            if not (st["norm"] - {"src", "host", "event", "ts"})}
    out(f"schema {a.scene}: {total} 条记录，{len(stats)} 类事件；"
        f"其中 {len(bare)} 类没有任何规范字段（Pi 只能读原文或 f['_']）")
    selected = [
        (key, st) for key, st in stats.items()
        if (not a.bare or key in bare)
        and (not a.source or key[0] == a.source)
        and (not a.event or key[1] == a.event)
    ]
    selected.sort(key=lambda item: (-item[1]["n"], item[0]))
    sources = collections.defaultdict(list)
    for (src, ev), st in selected:
        sources[src].append((ev, st["n"]))
    source_order = sorted(sources, key=lambda src: (sum(n for _, n in sources[src]), src))
    out("来源概览（条数/事件类数）: " + (", ".join(
        f"{src}={sum(n for _, n in sources[src])}/{len(sources[src])}"
        for src in source_order) or "-"))
    out("事件目录（可用 --source / --event 精确筛选）:")
    inventory_width = max(60, min(280, 1200 // max(1, len(sources))))
    for src in source_order:
        entries = [f"{src}|{ev}={n}" for ev, n in sorted(sources[src], key=lambda item: (item[1], item[0]))]
        visible = []
        for entry in entries:
            if visible and len(", ".join(visible + [entry])) > inventory_width:
                break
            visible.append(entry)
        suffix = f" ...（另 {len(entries) - len(visible)} 类）" if len(visible) < len(entries) else ""
        out("  " + ", ".join(visible) + suffix)
    page = selected[a.offset:a.offset + a.limit]
    out(f"字段详情：匹配 {len(selected)} 类，offset={a.offset}，每页最多 {a.limit} 类；"
        "长行可减小 --limit")
    lines = []
    for (src, ev), st in page:
        norm = sorted(st["norm"] - {"src", "host", "event", "ts"})
        miss = dict(st["raw"])
        line = f"{st['n']:>7} | {src}|{ev} | f: {','.join(norm) or '-'}"
        if miss:
            line += " | 未映射: " + ", ".join(f"{k}={v!r}" for k, v in list(miss.items())[:a.width])
        lines.append(line)
    _print_page(out, lines, a.offset, len(selected), a.limit, "类")
    return 0


def cmd_seed(a):
    doc = json.loads(Path(a.answer).read_text(encoding="utf-8"))
    label = {}
    for tactic, vals in (doc.get("ta_physical_ids") or {}).items():
        for v in vals if isinstance(vals, list) else [vals]:
            label.setdefault(v, tactic)
    ids = list(dict.fromkeys(list(doc.get("physical_id_set") or []) + list(label)))
    recs = logkit.records_by_id(a.scene, ids)
    idx = logkit.index(a.scene)
    HITS.mkdir(parents=True, exist_ok=True)
    dst = HITS / f"{a.name}.jsonl"
    by_label = collections.Counter()
    by_file = collections.Counter()
    groups = collections.defaultdict(collections.OrderedDict)
    with dst.open("w", encoding="utf-8") as fh:
        for rid in ids:
            if rid not in recs:
                continue
            fp, raw, lab = idx[rid]["filepath"], recs[rid], label.get(rid, "-")
            by_label[lab] += 1
            by_file[fp] += 1
            fh.write(json.dumps({"id": rid, "fp": fp, "n": int(idx[rid]["linenumber"]), "label": lab,
                                 "raw": raw}, ensure_ascii=False) + "\n")
            g = groups[lab]
            sig = _sig(raw)
            if sig in g:
                g[sig][0] += 1
            else:
                g[sig] = [1, fp, raw]
    out = Out()
    out(f"{a.answer}: {sum(by_label.values())} 条记录 → {dst}（label=该记录在答案里的战术，'-'=只在 physical_id_set）")
    out("按 label: " + ", ".join(f"{k}={v}" for k, v in by_label.most_common()))
    out("按文件: " + ", ".join(f"{_short(k)}={v}" for k, v in by_file.most_common(12)))
    for lab, _ in by_label.most_common():
        out(f"--- [{lab}]")
        for cnt, fp, raw in sorted(groups[lab].values(), key=lambda x: -x[0])[: a.show]:
            out(f"  x{cnt} {_short(fp)}: {logkit.brief(raw, a.width)}")
    return 0


def _hits(a):
    src = HITS / f"{Path(a.rule).stem}.jsonl"
    if not src.exists():
        raise SystemExit(f"没有 {src}；先 run")
    with src.open(encoding="utf-8") as fh:
        for line in fh:
            yield json.loads(line)


def _select(a):
    rx = re.compile(a.grep, re.I) if a.grep else None
    for h in _hits(a):
        if a.label and h["label"] != a.label:
            continue
        if rx and not rx.search(h["raw"]):
            continue
        yield h


def cmd_labels(a):
    by_label = collections.Counter(h["label"] for h in _hits(a))
    rx = re.compile(a.grep, re.I) if a.grep else None
    needle = (a.label or "").casefold()
    selected = sorted(
        ((label, count) for label, count in by_label.items()
         if needle in label.casefold() and (not rx or rx.search(label))),
        key=lambda item: (-item[1], item[0]),
    )
    page = selected[a.offset:a.offset + a.limit]
    out = Out()
    out(f"labels {Path(a.rule).stem}: 共 {len(by_label)} 个 label / {sum(by_label.values())} 条；"
        f"匹配 {len(selected)} 个 label / {sum(n for _, n in selected)} 条，"
        f"offset={a.offset}，每页最多 {a.limit} 个")
    lines = [f"{i:>4}. {count:>7} | {label}" for i, (label, count) in enumerate(page, a.offset + 1)]
    _print_page(out, lines, a.offset, len(selected), a.limit, "个")
    return 0


def cmd_peek(a):
    out = Out()
    page, total = [], 0
    for h in _select(a):
        if total >= a.offset and len(page) < a.n:
            page.append(h)
        total += 1
    out(f"(共 {total} 条匹配，offset={a.offset}，每页最多 {a.n} 条)")
    lines = [
        f"{h['id']} [{h['label']}] {_short(h['fp'])}#{h['n']}: {logkit.brief(h['raw'], a.width)}"
        for h in page
    ]
    _print_page(out, lines, a.offset, total, a.n, "条", "--n")
    return 0


def cmd_ids(a):
    ids = list(dict.fromkeys(h["id"] for h in _select(a)))
    out = Path(a.out) if a.out else logkit.WS / "work" / f"{Path(a.rule).stem}.ids"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(ids) + ("\n" if ids else ""), encoding="utf-8")
    print(f"{len(ids)} 个 ID → {out}")
    return 0


def _nonnegative(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("必须是非负整数")
    return number


def _positive(value):
    number = _nonnegative(value)
    if not number:
        raise argparse.ArgumentTypeError("必须是正整数")
    return number


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("scene"); r.add_argument("rule")
    r.add_argument("--files", default=""); r.add_argument("--show", type=int, default=3)
    r.add_argument("--width", type=int, default=300)
    r.add_argument("--rare", type=int, default=8, help="长尾 label 先展示多少个")
    nv = sub.add_parser("novel")
    nv.add_argument("scene")
    sc = sub.add_parser("schema")
    sc.add_argument("scene")
    sc.add_argument("--bare", action="store_true", help="只看完全没有规范字段的事件类")
    sc.add_argument("--width", type=int, default=6, help="每个事件类展示几个未映射字段")
    sc.add_argument("--source", help="精确来源名，如 ecar 或 zeek:x509")
    sc.add_argument("--event", help="精确事件名，如 PROCESS/CREATE 或 4688")
    sc.add_argument("--offset", type=_nonnegative, default=0)
    sc.add_argument("--limit", type=_positive, default=8)
    sd = sub.add_parser("seed")
    sd.add_argument("scene"); sd.add_argument("answer"); sd.add_argument("--name", default="mine")
    sd.add_argument("--show", type=int, default=6); sd.add_argument("--width", type=int, default=220)
    for name in ("peek", "ids"):
        q = sub.add_parser(name)
        q.add_argument("scene"); q.add_argument("rule")
        q.add_argument("--label"); q.add_argument("--grep")
        q.add_argument("--n", type=int, default=10); q.add_argument("--width", type=int, default=400)
        q.add_argument("--out")
        if name == "peek":
            q.add_argument("--offset", type=_nonnegative, default=0)
    lb = sub.add_parser("labels")
    lb.add_argument("scene"); lb.add_argument("rule")
    lb.add_argument("--label", help="label 名称包含的子串（不区分大小写）")
    lb.add_argument("--grep", help="匹配 label 名称的正则（不区分大小写）")
    lb.add_argument("--offset", type=_nonnegative, default=0)
    lb.add_argument("--limit", type=_positive, default=30)
    a = p.parse_args(argv)
    return {"run": cmd_run, "novel": cmd_novel, "schema": cmd_schema, "seed": cmd_seed,
            "peek": cmd_peek, "ids": cmd_ids, "labels": cmd_labels}[a.cmd](a)


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except BrokenPipeError:
        raise SystemExit(0)
