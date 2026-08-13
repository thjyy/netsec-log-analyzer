# netsec-log-analyzer

内网网络安全日志分析 Skill（Reasonix playbook / 通用脚本）。

解析并分析网络安全相关日志/CSV（防火墙、IDS/IPS、Web 访问日志、探针流量日志等）：

1. **脚本本地解析**：聚合出**基线画像**（源/目标 IP 频次、端口分布、字段分布、数值列统计、时间范围）+ 带行号的采样明细；
2. **Agent 分析**：Agent（运行于内网大模型，即 Reasonix 终端本身）基于基线画像与明细，精准识别**有效攻击**，输出带证据链、价值说明和精确定位的结构化结论。

**全程数据不出内网**——脚本纯本地运行，Agent 本身就在内网。

## 功能特性

- 本地基线统计：源/目标 IP 频次（标注内/外网）、端口分布、字段取值分布、数值列 sum/avg/max、时间范围、总行数（压缩海量日志，不耗模型）
- 自动编码探测：UTF-8 BOM / UTF-16 / UTF-8 / GBK，兼容 Windows 导出日志
- 采样明细带真实行号，分析结论可回原文核对
- 大文件分块：`--offset` / `--limit`，各块共享同一基线，结果可合并
- 判定口径内嵌：精准识别有效攻击（数据外传/C2/横向移动/暴力破解/隧道/偏离基线），排除噪音（扫描/探活/健康检查/CDN 回源）
- 零第三方依赖：纯 Python 标准库

## 目录结构

```
netsec-log-analyzer/
├── SKILL.md                  # Reasonix skill 指令（执行步骤、判定口径、输出格式）
└── scripts/
    └── netsec_analyze.py     # 本地解析：基线画像 + 带行号采样（不调用模型）
```

## 快速开始

```bash
python scripts/netsec_analyze.py --file <日志/CSV 路径> --limit 500
# 分块查看：
python scripts/netsec_analyze.py --file <路径> --offset 500 --limit 500
# 导出基线画像+明细到文件：
python scripts/netsec_analyze.py --file <路径> --out baseline.md
```

在 Reasonix 会话中直接说"用 netsec-log-analyzer 分析 xxx.log"，Agent 会执行脚本并基于输出完成分析。

## 输出格式（Agent 分析结论）

```json
{
  "baseline": "正常行为基线概述",
  "effective_attacks": [
    {"severity": "high", "type": "攻击类型", "src": "源", "dst": "目标",
     "time": "时间", "detail": "描述", "evidence": ["证据/行号"], "value": "价值说明", "recommendation": "处置建议"}
  ],
  "noise_summary": "被排除的噪音统计与理由",
  "iocs": {"ip": [], "domain": [], "url": [], "hash": []},
  "conclusion": "总体结论与优先处置顺序"
}
```

## 作为 Reasonix skill 安装

将 `netsec-log-analyzer/` 目录拷贝到 `<Reasonix home>/skills/` 下即可。

## 安全说明

- 日志只在内网流转：脚本本地解析 + Agent（内网模型）分析，禁止任何出网请求
- 关键结论必须能回指到原始日志行号（证据链可溯源）
- 本仓库仅包含分析逻辑，不含任何日志数据
