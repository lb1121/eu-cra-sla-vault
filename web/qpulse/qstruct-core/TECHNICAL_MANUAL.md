---
title: qstruct-core 完整技术手册
subtitle: 零依赖、严格 Point-in-Time (PIT) 量化结构、闭式临界价求解与防穿越审计内核
version: "0.1.0"
date: "2027-01-02"
---

## 1. 设计目标与工程约束

`qstruct-core` 是 QPulse 体系的 Python 3.10+ 计算内核，坚持四项硬性工程约束：

1. **零三方运行时依赖**：核心目录 `src/qstruct_core/` 仅导入 Python 标准库（`math`、`decimal`、`bisect`、`ast`、`dataclasses`、`json`、`importlib.metadata`），无需 C 编译链或 `TA-Lib`。
2. **严格因果（PIT）隔离**：所有信号与状态机仅读取 `bar <= t` 的历史数据；回溯展示层（`fractal_geometry.py`、`center_pivots.py`）显式标记 `pit_safe=False`。
3. **浮点精确性**：采用 `Decimal(str(x)) / Decimal(str(unit))` 截断台阶，根除 `0.23 / 0.01 = 22.999999999999996` 引起的边界翻转。
4. **客观枚举输出**：只返回 `ABOVE_BOTH`、`FORMING`、`CONFIRMED`、`HIGH_SETUP` 等客观状态码，不包含任何仓位指令或投资建议。

## 2. 数学原理与闭式方程

### 2.1 递推 EMA 与 MACD（兼容 pandas NaN 跳过语义）

设快线周期 $N_f=12$、慢线周期 $N_s=26$、信号线周期 $N_d=9$，对应平滑因子：

$$\alpha_f = \frac{2}{N_f + 1}, \quad \alpha_s = \frac{2}{N_s + 1}, \quad \alpha_d = \frac{2}{N_d + 1}$$

在非有限值（`NaN`/`Inf`）处保持上一状态不变；在有限收盘价 $C_t$ 处：

$$\text{EMA}_{f,t} = \alpha_f C_t + (1 - \alpha_f)\text{EMA}_{f,t-1}$$

$$\text{DIF}_t = s \cdot (\text{EMA}_{f,t} - \text{EMA}_{s,t}), \quad \text{HIST}_t = h \cdot (\text{DIF}_t - \text{DEA}_t)$$

### 2.2 自适应数量级台阶量化（`Decimal`）

对于参考极值 `dif_ref`，量化单位为：

$$\text{unit} = 10^{\lfloor \log_{10} |\text{dif\_ref}| \rfloor - 1}$$

使用 `floor` 保证 $|\text{dif\_ref}| < 1$ 时依然保留两位有效数字，再通过 `Decimal` 精确截断为整数台阶 $q$。

### 2.3 $O(1)$ 闭式临界价反解（`solve_critical_prices`）

下一根 K 线收盘价 $x$ 与 $\text{DIF}_{t+1}$ 满足严格线性关系：

$$\text{DIF}_{t+1}(x) = a \cdot x + b$$

其中：

$$a = s(\alpha_f - \alpha_s), \quad b = s\big((1 - \alpha_f)\text{EMA}_{f,t} - (1 - \alpha_s)\text{EMA}_{s,t}\big)$$

因此无需任何数值二分迭代，单次除法即可反解四类关键价格边界：

| 返回字段 | 方程 | 物理含义 |
| --- | --- | --- |
| `x_form` | $(q_{\text{target}} \cdot \text{unit} - b) / a$ | 量化台阶触发反转/形成的临界收盘价 |
| `x_raw` | $(\text{DIF}_t - b) / a$ | 未量化连续 DIF 拐头临界价 |
| `x_cross` | $(\text{DEA}_t - b) / a$ | 下一根金叉/死叉临界收盘价 |
| `x_vanish` | $(\text{dif\_ref} - b) / a$ | 突破参考极值导致钝化/结构消失的临界价 |

当 `cfg.fast == cfg.slow` 时 $a = 0$，函数显式抛出 `ValueError` 防止除零。

## 3. 全 11 模块 API 详解

| 模块 | 主要类型与函数 | 说明 |
| --- | --- | --- |
| `types.py` | `BarRecord`、`BarLike`、`StructureConfig`、`TrendZoneState`、`ChannelDirection`、`normalize_bar_records` | 支持 dict、dataclass 或任意属性对象归一化为不可变 `BarRecord` |
| `math_core.py` | `MacdState`、`SegmentSpan`、`CriticalPrices`、`compute_macd_series`、`compute_macd_records`、`find_cross_indices`、`quant_unit`、`quantize`、`build_cross_segments`、`eligible_segments`、`hist_confirmed`、`linear_coeff`、`solve_critical_prices` | 核心指标、段切分与闭式解算 |
| `exhaustion.py` | `calc_exhaustion_setup(bars, cfg, *, upto=None)` | 连续比较 $C_t$ 与 $C_{t-4}$ 计数至 `setup_target=9`，可选 `perfect_setup` 极值校验 |
| `channel.py` | `calc_dual_ema_channel`、`calc_sma_sigma_channel`、`classify_trend_zone` | 双 EMA（25/90）高低轨道与 SMA±kσ 波动通道，输出五档客观区态 |
| `structure_fsm.py` | `PHASE_MAP`、`STRUCTURE_STATES`、`TERMINAL_STATES`、`run_structure_fsm`、`analyze_quant_structure` | 7 态背离有限状态机；内置 $O(N)$ 前缀静态段预计算 + `bisect_right` |
| `fractal_geometry.py` | `Bar`、`Fractal`、`Bi`、`Segment`、`remove_include`、`find_fractals`、`build_bis`、`build_segments` | 包含处理、分型、笔、线段构建（**展示层，`pit_safe=False`**） |
| `center_pivots.py` | `Zhongshu`、`Bsp`、`FractalCenterResult`、`build_zhongshu`、`find_bsps`、`analyze_fractal_centers`、`analyze_from_bis`、`to_annotations` | 前三笔锁定 `[ZD, ZG]` 中枢与 1/2/3 类买卖点（**展示层，`pit_safe=False`**），支持注入自定义 `divergence_fn` |
| `pit_audit.py` | `PitAuditResult`、`audit_prefix_invariance`、`scan_code_for_lookahead` | 动态前缀不变性验证与 AST 静态扫描（拦截 `shift(-n)`、`shift(periods=-n)`、`bfill`、`backfill`、`center=True`） |
| `plugins.py` | `PLUGIN_ENTRY_POINT_GROUP`、`PluginRegistry`、`CapabilityGate`、`CapabilityLockedError`、`QStructPlugin` | 发现 `qstruct.plugins` 扩展点并默认关闭未授权高阶能力 |
| `mcp_server.py` | `main()`（`qstruct-mcp`） | 零克隆 stdio JSON-RPC 2.0 MCP 服务（严格 RFC-8259，`allow_nan=False`） |
| `cli.py` | `init_ai`、`run_benchmark`、`main()`（`qstruct`） | 5 大 AI 宿主一键写入、MCP 自检与性能基准复现 |

## 4. 7 态背离状态机转移规则

| 内部状态 | 阶段映射 `PHASE_MAP` | 含义 | 是否终态 |
| --- | --- | --- | --- |
| `NONE` | `none` | 无激活钝化或结构 | 否 |
| `BLUNTING` | `dunhua` | 价格创新极值但 DIF 未跟随 | 否 |
| `BLUNTING_VANISHED` | `failed` | 钝化期间触及 `x_vanish` 或动能恢复 | 是 |
| `FORMING` | `forming` | 量化台阶反转初步形成（观察态） | 否 |
| `CONFIRMED` | `formed` | 收盘且连续确认达成（`confirmed_last_bar=True`） | 否 |
| `STRUCTURE_VANISHED` | `failed` | 形成后跌破/突破失效边界 | 是 |
| `EXPIRED_TTL` | `failed` | 超过 `ttl_bars` 有效期未兑现 | 是 |

> 当 `confirmed_last_bar=False`（盘中未收盘 K 线）时，状态机强制将末根相关事件标记为 `preview=True` 且 `triggered=False`，避免盘中闪烁造成伪回测信号。

## 5. MCP 服务（5 个 BYOD 工具）与 CLI

### 5.1 MCP 工具列表（`uvx --from "qstruct-core[mcp]" qstruct-mcp`）

| 工具名 | 核心功能 | 关键约束 |
| --- | --- | --- |
| `qstruct_analyze_bars` | 一次调用输出背离结构事件、临界价与中枢预览 | `fractal_centers` 显式标记 `pit_safe=False` |
| `qstruct_calc_critical_prices` | 基于给定 EMA/DIF/DEA 闭式反解四类临界价 | `fast != slow` |
| `qstruct_calc_exhaustion_setup` | 运行因果九转 Setup-9 计数 | 纯因果无未来函数 |
| `qstruct_calc_trend_channel` | 计算双 EMA 趋势通道与客观区态 | 零投资建议标签 |
| `qstruct_audit_pit` | 对调用方结构函数或源码执行静态/动态 PIT 审计 | 截点数为 0 时拒绝假 PASS |

### 5.2 CLI 命令

```bash
qstruct init-ai --client claude --print-only   # 支持 claude/agy/cursor/codex/zcode
qstruct mcp-check                               # 自检全部 5 个 MCP 工具
qstruct-mcp --check                             # 直接校验 stdio 服务入口
qstruct bench --bars 2000                       # 复现本机性能基准
```

## 6. 性能基准与复现

在 Python 3.11（macOS）下运行 `qstruct bench --bars 2000` 实测结果：

- **结构状态机（`analyze_quant_structure`）**：`42.895 ms`
- **分型中枢几何（`analyze_fractal_centers`）**：`24.206 ms`
- **联合总耗时**：`67.101 ms`
- **运行时依赖与外发请求**：`0` 依赖 / `0` 网络请求

## 7. 安装、双许可与反馈

```bash
pip install qstruct-core
pip install "qstruct-core[dataframe]"   # 可选 numpy / pandas
pip install "qstruct-core[mcp]"         # 可选 fastmcp
```

- 开源许可：`AGPL-3.0-or-later`（个人研究与兼容开源项目永久免费）
- 商业豁免：`LicenseRef-Commercial`（闭源或托管 SaaS 免 AGPL §13 披露）
- 反馈、商业咨询与漏洞报告：统一走 GitHub（<https://github.com/lb1121/qstruct-core/issues> · <https://github.com/lb1121/qstruct-core/security/advisories/new>）。
