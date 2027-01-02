---
title: "@qpulse/lwc-ta-primitives 完整技术手册"
subtitle: 高性能 Lightweight Charts v5 技术分析、中枢几何与交互式画线原语（Apache-2.0）
version: "0.1.0"
date: "2027-01-02"
---

## 1. 架构原则与依赖隔离

`@qpulse/lwc-ta-primitives` 工作区包含 4 个独立可发布的 npm 包，全部采用宽松的 **Apache-2.0** 协议，允许闭源商业嵌入：

| 包名 | 职责 | 体积（gzip） | 运行时依赖 |
| --- | --- | --- | --- |
| `@qpulse/lwc-ta-primitives` | 5 大树摇子路径画布原语 | **`22.15 KB gz`** | 仅 `peerDependencies: lightweight-charts ^5.1.0` |
| `@qpulse/lwc-ta-vue` | Vue 3 组合式 API、存储适配器与悬浮提示组件 | **`2.54 KB gz`** | `vue ^3.5`、`lightweight-charts ^5.1` |
| `@qpulse/lwc-ta-mcp` | 3 个 stdio MCP 工具（零克隆接入与载荷校验） | 零依赖 | Node.js >= 20 |
| `@qpulse/lwc-ta-cli` | 5 大 AI 宿主一键配置与 Skill 安装 CLI | 零依赖 | Node.js >= 20 |

核心包 `@qpulse/lwc-ta-primitives/src/` 严格禁止引入 `vue`、`pinia`、`element-plus`、`axios`、`echarts` 以及 `localStorage` / `sessionStorage` / `indexedDB`，通过 Vitest 边界测试 `packageBoundary.spec.ts` 自动守卫。

## 2. 5 大核心子路径与 API 详解

### 2.1 `@qpulse/lwc-ta-primitives/core`（`1.70 KB gz`）

- **`createCoordinateHelper(chart, series)`**：封装 $O(\log N)$ 二分时间轴查找 `findBarIndexAtOrBefore`、逻辑索引到屏幕坐标映射与防越界保护。
- **`cullByLogicalRange(items, range, getStart, getEnd, pad)`**：只渲染落在当前视口逻辑区间 `[from - pad, to + pad]` 内的几何对象；对跨越整个视口的长趋势线与活跃中枢右延引导线始终保留绘制，不因端点出屏而消失。
- **`resolveStructureTheme` / `readCssThemeTokens`**：支持显式注入纯对象主题令牌（跳过 DOM 读取），兼容 SSR 与离线测试。

### 2.2 `@qpulse/lwc-ta-primitives/channel`（`2.94 KB gz`）

- **`calcDualEmaChannel(bars)`**：在前端直接计算 25/90 双 EMA 高低轨并输出客观趋势区态枚举（`ABOVE_BOTH` 等）。
- **`DualEmaChannelPrimitive`**：以 `useBitmapCoordinateSpace` + `hpr`/`vpr` 缩放绘制双通道填充带与斜纹过渡区，支持自定义 `zoneLabels`。
- **`ExhaustionCountPrimitive` & `ExhaustionCountPaneView`**：绘制九转 Setup-9 数字标记（自动过滤未完成的历史碎片序列，仅保留完整到达 9 的序列与末段活跃序列）。

### 2.3 `@qpulse/lwc-ta-primitives/structure`（`8.22 KB gz`）

- **`QuantStructurePrimitive`**：挂载于 MACD 副图 DIF `LineSeries`，统一编排三类视图层：`QuantStructurePaneView`（背离/钝化/消失药丸）、`QuantDivergencePaneView`（连线）、`TrendChannelPaneView`。
- **`layoutStructureLabels`**：多车道矩形防碰撞排版引擎，避免相邻周期的顶底结构标签相互遮挡。
- **`buildStructureTooltipRows` & `badgeText`**：生成含 `preview` / `forming` / `confirmed` / `vanished` 状态标识的结构悬浮详情行；载荷末根 `confirmed=false` 时自动按未收盘预览提示。

### 2.4 `@qpulse/lwc-ta-primitives/chanlun`（`4.30 KB gz`）

- **`FractalCenterPrimitive`**：一站式编排 `FractalPaneView`（顶底分型）、`BiPaneView`（笔）、`SegmentPaneView`（线段）、`ZhongshuPaneView`（`[ZD, ZG]` 中枢矩形 + 右延价格引导线）、`BuySellPaneView`（1/2/3 类买卖点）。
- 提供独立显隐开关：`setBiVisible`、`setSegmentVisible`、`setZhongshuVisible`、`setBuySellVisible`，以及 `setBarTimes` 与回放游标 `setCursorTimeIndex`。

### 2.5 `@qpulse/lwc-ta-primitives/drawings`（`4.99 KB gz`）

- **`InteractiveDrawingPrimitive`**：支持趋势线、水平线、射线、平行通道、矩形框、斐波那契黄金口袋（`0.618/0.65`）、垂直时间线、测幅标尺与盈亏比框；内置暗色防撞色主题、选中高亮、吸附与草稿预览。
- **`drawingGeometry.ts`**：纯函数几何工具箱（`fibLevels`、`channelParallel`、`distToSegment`、`magnetPrice`、`measureMetrics`、`rrMetrics`、`rayEnd`）。
- **`DrawingStorageAdapter` 5 方法契约**：`list`、`create`、`update?`、`remove`、`clear`，与后端数据库完全解耦。

## 3. 分钟线时间戳规范（重要）

Lightweight Charts v5 对日线及以上周期接受 `'YYYY-MM-DD'` 字符串，但对**分钟线（intraday）强制要求传入 Unix 秒整数（`number`）**。传入 `'2026-07-18 14:30'` 会导致时间轴报错或错位。可使用 MCP 工具 `lwc_ta_validate_payload` 自动校验。

## 4. Vue 3 适配层（`@qpulse/lwc-ta-vue`）

```ts
import '@qpulse/lwc-ta-vue/style.css'
import { useKlineChart, useDrawingController, StructureTooltip } from '@qpulse/lwc-ta-vue'
```

- `useKlineChart`：统一管理主副图生命周期、ResizeObserver 与视口联动。
- `useDrawingController`：将鼠标绘制、拖拽编辑、磁吸与 `DrawingStorageAdapter` 持久化（内置 Memory / LocalStorage / REST 示例）解耦封装。
- `StructureTooltip.vue`：开箱即用的响应式悬浮详情组件（样式独立打包至 `dist/lwc-ta-vue.css`）。

## 5. MCP 工具（3 个）与一键 AI 配置

```bash
npx -y @qpulse/lwc-ta-mcp
npx @qpulse/lwc-ta-cli init-ai --client claude --print-only
node packages/lwc-ta-mcp/bin/lwc-ta-mcp.mjs --check
node packages/lwc-ta-cli/bin/lwc-ta-cli.mjs --check
```

| MCP 工具名 | 功能 |
| --- | --- |
| `lwc_ta_list_primitives` | 返回全部 5 个子路径导出清单与实测体积预算 |
| `lwc_ta_generate_integration` | 按白名单参数生成框架无关或 Vue 3 集成代码与存储适配器模板（防注入校验） |
| `lwc_ta_validate_payload` | 校验中枢 `zg >= zd`、索引越界、分钟线 Unix 秒时间戳等载荷契约 |

## 6. 性能基准与复现

在 `100,000` 根 K 线压测（`viewportPerf100k.spec.ts`）与 `vite build` 下的实测结果：

- **Core 整包 gzip 体积**：`22.15 KB gz`（`/core 1.70` + `/channel 2.94` + `/structure 8.22` + `/chanlun 4.30` + `/drawings 4.99`）
- **`@qpulse/lwc-ta-vue` 体积**：`2.54 KB gz`（JS `2.25 KB` + CSS `0.30 KB`）
- **100,000 根联合渲染中位耗时**：`1.010 ms/帧`（远优于 `< 4 ms` / `≥55 FPS` 预算）
- **10,000 次二分查找耗时**：`1.263 ms`

## 7. 许可与反馈

- 协议：**Apache-2.0**（允许闭源商业使用）
- 问题与功能建议：<https://github.com/lb1121/lwc-ta-primitives/issues>
- 私密安全漏洞报告：<https://github.com/lb1121/lwc-ta-primitives/security/advisories/new>
