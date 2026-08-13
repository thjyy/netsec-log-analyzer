#!/usr/bin/env python3
"""内网网安日志解析：本地基线统计 + 带行号采样（供 Agent/内网大模型分析）。

本脚本只做本地预处理，**不调用任何模型**。分析由运行在"内网大模型"上的
Agent 完成：Agent 读取脚本输出的基线画像与采样明细，按 SKILL.md 中的
判定口径精准识别"有效攻击"。全程数据不出内网。

功能：
- 自动探测文件编码（UTF-8 BOM → UTF-16 BOM → UTF-8 → GBK），兼容 Windows 导出日志/CSV；
- 基线画像：源/目标 IP 频次（标注内/外网）、端口分布、字段取值分布、
  数值列（bytes/packets/duration 等）sum/avg/max、时间范围、总行数；
- 基线聚合覆盖前 STATS_LIMIT 行（默认 50000），行数/时间范围覆盖全量；
- 采样明细每行带真实 [行号]，分析结论可回原文核对；
- --offset/--limit 分块分析时各块共享同一基线，结果可合并；
- --out 把基线画像+采样明细导出为文件，便于长文查阅。

零第三方依赖（仅标准库）。

用法：
  python netsec_analyze.py --file flow.csv --limit 500
  python netsec_analyze.py --file access.log --limit 2000 --out baseline.md
  python netsec_analyze.py --file events.csv --offset 500 --limit 500
"""

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter

# 统一 stdout/stderr 为 UTF-8，避免 Windows 管道下中文乱码
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

STATS_LIMIT = 50000  # 基线聚合统计覆盖的最大行数（全量行数/时间范围不受此限制）

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
PORT_RE = re.compile(r"\b:(\d{1,5})\b")
NUM_RE = re.compile(r"^\d+(\.\d+)?$")


def detect_format(path):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".csv":
        return "csv"
    if ext == ".json":
        return "json"
    if ext in (".jsonl", ".ndjson"):
        return "jsonl"
    return "text"


def detect_encoding(path):
    """探测文本编码：UTF-8 BOM → UTF-16 BOM → UTF-8 → GBK 回退。"""
    with open(path, "rb") as f:
        raw = f.read(8192)
    if raw.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return "utf-16"
    for enc in ("utf-8", "gbk"):
        try:
            raw.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    return "utf-8"


def is_internal(ip):
    """内网/保留地址启发式判断。"""
    if ip.startswith(("10.", "192.168.", "127.", "100.64.", "169.254.")):
        return True
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return True
    return False


def classify_col(name):
    n = (name or "").lower()
    if "port" in n or "dpt" in n or "spt" in n:
        return "port"
    if any(k in n for k in ("src", "source", "sip", "源")):
        return "src"
    if any(k in n for k in ("dst", "dest", "dip", "目标")):
        return "dst"
    if any(k in n for k in ("time", "date", "时间")):
        return "time"
    if any(k in n for k in ("byte", "octet", "size", "len", "packet", "duration", "流量", "字节", "包")):
        return "numeric"
    return "enum"


def iter_lines(path, enc):
    with open(path, "r", encoding=enc, errors="replace") as f:
        for line in f:
            yield line.rstrip("\n")


_BYTE_COLS = ("byte", "octet", "size", "流量", "字节")


def _fmt_num(name, v):
    """数值展示：字节类列用可读字节，其他列（packets/duration）显示原始数值。"""
    if any(k in name.lower() for k in _BYTE_COLS):
        return fmt_bytes(v)
    if float(v).is_integer() and v < 1e12:
        return str(int(v))
    return "{:.2f}".format(v)


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return "{:.1f}{}".format(n, unit)
        n /= 1024
    return "{:.1f}PB".format(n)


def build_baseline(path, fmt, sample_limit):
    """单遍扫描：全量行数/时间范围 + 前 STATS_LIMIT 行聚合 + 前 sample_limit 行采样（带行号）。"""
    enc = detect_encoding(path)
    stats = {
        "format": fmt,
        "encoding": enc,
        "total": 0,
        "sampled": 0,
        "header": [],
        "src_top": Counter(),
        "dst_top": Counter(),
        "ip_top": Counter(),
        "port_top": Counter(),
        "time_min": None,
        "time_max": None,
        "columns": {},
        "numeric": {},
    }
    sample = []  # [(真实行号, 文本)]

    def note_time(s):
        m = TS_RE.search(s)
        if m:
            ts = m.group(0)
            if stats["time_min"] is None or ts < stats["time_min"]:
                stats["time_min"] = ts
            if stats["time_max"] is None or ts > stats["time_max"]:
                stats["time_max"] = ts

    def add_ip(kind, ip):
        stats["ip_top"][ip] += 1
        if kind == "src":
            stats["src_top"][ip] += 1
        elif kind == "dst":
            stats["dst_top"][ip] += 1

    if fmt == "csv":
        with open(path, "r", encoding=enc, errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            header = reader.fieldnames or []
            stats["header"] = header
            col_kind = {c: classify_col(c) for c in header}
            col_counters = {c: Counter() for c in header if col_kind[c] != "numeric"}
            col_num = {c: {"sum": 0.0, "cnt": 0, "max": 0.0}
                       for c in header if col_kind[c] == "numeric"}
            for row in reader:
                stats["total"] += 1
                line_no = stats["total"] + 1  # 表头占第 1 行
                if stats["total"] <= sample_limit:
                    sample.append((line_no, json.dumps(row, ensure_ascii=False, separators=(",", ":"))))
                if stats["total"] <= STATS_LIMIT:
                    for c in header:
                        v = (row.get(c) or "").strip()
                        k = col_kind[c]
                        if k == "numeric":
                            if NUM_RE.match(v):
                                val = float(v)
                                col_num[c]["sum"] += val
                                col_num[c]["cnt"] += 1
                                col_num[c]["max"] = max(col_num[c]["max"], val)
                            continue
                        col_counters[c][v] += 1
                        if not v:
                            continue
                        if k == "src":
                            for ip in IP_RE.findall(v):
                                add_ip("src", ip)
                        elif k == "dst":
                            for ip in IP_RE.findall(v):
                                add_ip("dst", ip)
                        elif k == "port":
                            m = re.search(r"\d{1,5}", v)
                            if m:
                                stats["port_top"][m.group(0)] += 1
                        note_time(v)
            for c in header:
                if col_kind[c] == "numeric":
                    continue
                cc = col_counters[c]
                distinct = len(cc)
                top = cc.most_common(5) if distinct <= 30 else []
                stats["columns"][c] = {"distinct": distinct, "top": top}
            stats["numeric"] = col_num
    else:
        for line in iter_lines(path, enc):
            stats["total"] += 1
            if stats["total"] <= sample_limit:
                sample.append((stats["total"], line))
            if stats["total"] <= STATS_LIMIT:
                for ip in IP_RE.findall(line):
                    add_ip("other", ip)
                for m in PORT_RE.finditer(line):
                    p = int(m.group(1))
                    if p <= 65535:
                        stats["port_top"][p] += 1
            note_time(line)

    stats["sampled"] = len(sample)
    return stats, sample


def _tag(ip):
    return "{}（{}）".format(ip, "内" if is_internal(ip) else "外")


def format_baseline(stats):
    lines = [
        "格式: {} | 编码: {} | 总行数: {} | 本批采样: {}".format(
            stats["format"], stats["encoding"], stats["total"], stats["sampled"])
    ]
    if stats["time_min"]:
        lines.append("时间范围: {} ~ {}".format(stats["time_min"], stats["time_max"]))
    if stats["src_top"]:
        lines.append("源IP TOP15: " + ", ".join(
            "{}×{}".format(_tag(ip), c) for ip, c in stats["src_top"].most_common(15)))
    if stats["dst_top"]:
        lines.append("目标IP TOP15: " + ", ".join(
            "{}×{}".format(_tag(ip), c) for ip, c in stats["dst_top"].most_common(15)))
    if stats["port_top"]:
        lines.append("端口 TOP15: " + ", ".join(
            "{}×{}".format(p, c) for p, c in stats["port_top"].most_common(15)))
    for c, num in stats["numeric"].items():
        if num["cnt"] > 0:
            lines.append("数值[{}] sum={} avg={} max={}".format(
                c, _fmt_num(c, num["sum"]), _fmt_num(c, num["sum"] / num["cnt"]), _fmt_num(c, num["max"])))
    for c, info in stats["columns"].items():
        if info["top"]:
            lines.append("字段[{}] 分布: {}".format(
                c, ", ".join("{}×{}".format(v, n) for v, n in info["top"])))
        elif info["distinct"] > 30:
            lines.append("字段[{}] 取值 {} 种（高基数，未列 TOP）".format(c, info["distinct"]))
    return "\n".join(lines)


def format_sample(sample):
    return "\n".join("[{}] {}".format(no, text) for no, text in sample)


def main():
    ap = argparse.ArgumentParser(description="内网网安日志解析：基线画像 + 带行号采样（供 Agent 分析）")
    ap.add_argument("--file", required=True, help="日志/CSV 文件路径")
    ap.add_argument("--limit", type=int, default=500, help="采样行数（默认 500）")
    ap.add_argument("--max-chars", type=int, default=0, help="采样明细最大字符数（0=不限）")
    ap.add_argument("--offset", type=int, default=0, help="采样明细跳过前 N 行（大文件分块用，基线不受影响）")
    ap.add_argument("--out", default="", help="把基线画像+采样明细导出到文件（可选）")
    args = ap.parse_args()

    if not os.path.isfile(args.file):
        print("错误：文件不存在 {}".format(args.file), file=sys.stderr)
        sys.exit(1)

    fmt = detect_format(args.file)
    stats, sample = build_baseline(args.file, fmt, args.offset + args.limit)
    if args.offset > 0:
        sample = sample[args.offset:]

    baseline_text = format_baseline(stats)
    sample_text = format_sample(sample)
    if args.max_chars and len(sample_text) > args.max_chars:
        sample_text = sample_text[:args.max_chars] + "\n...[明细截断]"

    print("=" * 60)
    print("[基线画像]")
    print(baseline_text)
    print("=" * 60)
    print("[采样明细（带行号，证据可溯源）]")
    print(sample_text)
    print("=" * 60)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write("# 基线画像\n" + baseline_text + "\n\n# 采样明细（带行号）\n" + sample_text + "\n")
        print("已导出: {}".format(args.out))


if __name__ == "__main__":
    main()
