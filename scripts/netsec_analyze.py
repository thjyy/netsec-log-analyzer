#!/usr/bin/env python3
"""内网网安日志解析与分析（v3）：全量基线统计 + 内网大模型精准识别"有效攻击"。

设计要点（相对 v2 的改进）：
- 自动探测文件编码（UTF-8 BOM → UTF-16 BOM → UTF-8 → GBK），兼容 Windows 导出的日志/CSV；
- 基线画像聚合覆盖前 STATS_LIMIT 行（默认 50000），行数/时间范围覆盖全量；
  因此 --offset 分块分析时每块共享同一基线，结果可合并；
- 采样明细每行带真实 [行号]，模型给出的证据可回原文核对；
- 源/目标 IP 标注内网(内)/外网(外)；
- 数值列（bytes/packets/duration 等）统计 sum/avg/max，作为数据外传等判定硬信号；
- --out 把模型结论落盘，便于多块分析后合并；
- 模型返回 JSON 做结构校验，缺失字段给默认值。

零第三方依赖（仅标准库）。连接信息走环境变量：
  INTRANET_LLM_BASE_URL / INTRANET_LLM_API_KEY / INTRANET_LLM_MODEL

用法：
  python netsec_analyze.py --file flow.csv --limit 500
  python netsec_analyze.py --file access.log --limit 2000 --max-chars 30000 --out result.json
  python netsec_analyze.py --file events.csv --show-only        # 只看基线画像，不调模型
"""

import argparse
import csv
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter

# 统一 stdout/stderr 为 UTF-8，避免 Windows 管道下中文乱码
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

DEFAULT_BASE_URL = os.environ.get("INTRANET_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
DEFAULT_API_KEY = os.environ.get("INTRANET_LLM_API_KEY", "")
DEFAULT_MODEL = os.environ.get("INTRANET_LLM_MODEL", "Qwen/Qwen3-5B-A3B")
STATS_LIMIT = 50000  # 基线聚合统计覆盖的最大行数（全量行数/时间范围不受此限制）

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
PORT_RE = re.compile(r"\b:(\d{1,5})\b")
NUM_RE = re.compile(r"^\d+(\.\d+)?$")

SYSTEM_PROMPT = """你是资深网络安全分析师，负责从全量原始日志中精准识别"有效攻击"。

日志是探针采集的原始流量日志（无 IPS/防火墙处置结果字段），同时混着：正常业务流量、扫描/探活等低价值噪音、以及真正有效的攻击流量。
你的任务不是罗列所有告警，而是：
1. 结合[基线画像]建立正常行为基线（哪些源/端口/协议/流量量是常态）；
2. 从噪音中精准挑出"有效攻击"——真正有价值、需要人工处置的事件；
3. 对每个有效攻击给出证据链与精确定位。

价值分级标准（结合基线画像判断）：
- 无效/低价值（噪音，应排除、不要输出）：符合基线的正常业务流量、端口扫描/探活（一源对多目标多端口、短连接低字节）、批量扫描器、广播/组播/健康检查/监控探针、已知 CDN/云回源。
- 有效/高价值（应输出）：数据外传（内网向外部异常大量出站字节/非业务端口外联）、C2 通信（周期性小流量信标、异常外联）、横向移动（内网 IP 间异常连接、SMB/RDP/SSH 异常认证）、暴力破解（高频失败短连接）、异常协议/端口隧道（非标端口、DNS 隧道）、扫描后命中的后续传输、明显偏离基线的流量。

采样明细每行以 [行号] 开头，evidence 中请尽量引用行号以便溯源。
只输出一个 JSON 对象，不要输出任何其它文字或 Markdown 代码块。字段固定如下：
{
  "baseline": "正常行为基线概述（1-3 句）",
  "effective_attacks": [
    {
      "severity": "critical|high|medium|low",
      "type": "攻击类型",
      "src": "源",
      "dst": "目标",
      "time": "时间或时间范围",
      "detail": "攻击描述",
      "evidence": ["支撑结论的日志特征/行号/字段"],
      "value": "为什么有价值（与噪音的区别、实际影响）",
      "recommendation": "处置建议"
    }
  ],
  "noise_summary": "被排除的噪音统计与理由",
  "iocs": {"ip": [], "domain": [], "url": [], "hash": []},
  "conclusion": "总体结论与优先处置顺序"
}
如果没有有效攻击，effective_attacks 返回空数组，并在 conclusion 说明"未发现有效攻击"。
"""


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


def call_llm(base_url, model, api_key, text, timeout=300):
    url = base_url.rstrip("/") + "/chat/completions"
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": text},
        ],
        "temperature": 0.2,
        "stream": False,
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return {"error": "HTTP {}: {}".format(e.code, e.read().decode("utf-8", "replace")[:500])}
    except urllib.error.URLError as e:
        return {"error": "连接失败: {}".format(e.reason)}


def extract_json(text):
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        nl = text.find("\n")
        if nl != -1:
            text = text[nl + 1:]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                return None
        return None


def ensure_schema(parsed):
    """保证模型返回结构稳定：缺失字段补默认值。"""
    if not isinstance(parsed, dict):
        return None
    out = {
        "baseline": parsed.get("baseline", ""),
        "effective_attacks": parsed.get("effective_attacks") or [],
        "noise_summary": parsed.get("noise_summary", ""),
        "iocs": parsed.get("iocs") or {"ip": [], "domain": [], "url": [], "hash": []},
        "conclusion": parsed.get("conclusion", ""),
    }
    if not isinstance(out["effective_attacks"], list):
        out["effective_attacks"] = []
    if not isinstance(out["iocs"], dict):
        out["iocs"] = {"ip": [], "domain": [], "url": [], "hash": []}
    return out


def main():
    ap = argparse.ArgumentParser(description="内网网安日志分析：全量基线统计 + 内网大模型精准识别有效攻击")
    ap.add_argument("--file", required=True, help="日志/CSV 文件路径")
    ap.add_argument("--limit", type=int, default=500, help="采样行数（默认 500）")
    ap.add_argument("--max-chars", type=int, default=0, help="送模型明细的最大字符数（0=不限）")
    ap.add_argument("--offset", type=int, default=0, help="采样明细跳过前 N 行（大文件分块用，基线不受影响）")
    ap.add_argument("--out", default="", help="把模型结论写入的 JSON 文件路径（可选）")
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL, help="内网 API base URL")
    ap.add_argument("--model", default=DEFAULT_MODEL, help="模型名")
    ap.add_argument("--api-key", default=DEFAULT_API_KEY, help="API key（优先用环境变量）")
    ap.add_argument("--show-only", action="store_true", help="只显示基线画像，不调用模型")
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
    print("-" * 60)
    print("[采样明细预览（带行号）]")
    print(sample_text[:2000])
    if len(sample_text) > 2000:
        print("...（明细共 {} 字符，此处仅预览前 2000）".format(len(sample_text)))
    print("=" * 60)

    if args.show_only:
        return

    user_text = "[基线画像]\n" + baseline_text + "\n\n[采样明细（原始日志，行号可溯源）]\n" + sample_text
    result = call_llm(args.base_url, args.model, args.api_key, user_text)

    if isinstance(result, dict) and "error" in result:
        print("调用失败: {}".format(result["error"]), file=sys.stderr)
        sys.exit(1)

    try:
        content = result["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        print("返回结构异常: {}".format(json.dumps(result, ensure_ascii=False)[:1000]), file=sys.stderr)
        sys.exit(1)

    parsed = extract_json(content)
    parsed = ensure_schema(parsed)
    if parsed is None:
        print("模型未返回合法 JSON，原文如下：", file=sys.stderr)
        print(content, file=sys.stderr)
        sys.exit(1)

    print("\n===== 有效攻击分析结果（JSON） =====")
    print(json.dumps(parsed, ensure_ascii=False, indent=2))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(parsed, f, ensure_ascii=False, indent=2)
        print("结果已写入: {}".format(args.out))


if __name__ == "__main__":
    main()
