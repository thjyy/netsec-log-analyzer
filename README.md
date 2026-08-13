# netsec-log-analyzer

内网网络安全日志分析 Skill（Reasonix playbook / 通用脚本）。

解析并分析网络安全相关日志/CSV（防火墙、IDS/IPS、Web 访问日志、探针流量日志等），
先本地聚合出**基线画像**，再调用内网大模型（OpenAI 兼容 API）精准识别**有效攻击**，
输出带证据链、价值说明和精确定位的结构化结论。**全程数据不出内网。**

## 功能特性

- 本地基线统计：源/目标 IP 频次、端口分布、字段取值分布、时间范围（压缩海量日志，不耗模型）
- 精准识别有效攻击：数据外传、C2 通信、横向移动、暴力破解、异常协议/端口隧道、扫描后命中、偏离基线行为
- 自动排除噪音：正常业务流量、端口扫描/探活、批量扫描器、健康检查/监控探针、CDN/云回源
- 零第三方依赖：纯 Python 标准库（urllib/csv/json）
- 密钥不落地：连接信息走环境变量

## 目录结构

```
netsec-log-analyzer/
├── SKILL.md                  # Reasonix skill 指令（何时用、执行步骤、输出格式）
└── scripts/
    └── netsec_analyze.py     # 解析 + 基线统计 + 调内网大模型
```

## 快速开始

### 1. 配置内网模型连接（环境变量）

```bash
export INTRANET_LLM_BASE_URL="http://<内网IP>:8000/v1"
export INTRANET_LLM_MODEL="Qwen/Qwen3-5B-A3B"
export INTRANET_LLM_API_KEY=""   # 无需鉴权可留空
```

### 2. 运行

```bash
python scripts/netsec_analyze.py --file <日志/CSV 路径> --limit 500
# 只查看基线画像，不调用模型：
python scripts/netsec_analyze.py --file <路径> --show-only
```

## 输出格式

```json
{
  "baseline": "正常行为基线概述",
  "effective_attacks": [
    {"severity": "high", "type": "攻击类型", "src": "源", "dst": "目标",
     "time": "时间", "detail": "描述", "evidence": ["证据"], "value": "价值说明", "recommendation": "处置建议"}
  ],
  "noise_summary": "被排除的噪音统计与理由",
  "iocs": {"ip": [], "domain": [], "url": [], "hash": []},
  "conclusion": "总体结论与优先处置顺序"
}
```

## 作为 Reasonix skill 安装

将 `netsec-log-analyzer/` 目录拷贝到 `<Reasonix home>/skills/` 下，在 Reasonix 会话中直接说"用 netsec-log-analyzer 分析 xxx.log"即可触发。

## 安全说明

- 日志只在内网流转，禁止任何出网请求
- API key 只走环境变量，不硬编码、不打印
- 本仓库仅包含分析逻辑，不含任何日志数据
