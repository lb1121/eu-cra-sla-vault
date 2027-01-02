---
title: QPulse 开源量化体系总览与部署手册
subtitle: 严格因果计算内核（qstruct-core）× 十万 K 线画布原语（@qpulse/lwc-ta-primitives）
version: "0.1.0"
date: "2027-01-02"
---

## 1. 品牌定位与仓库拓扑

**QPulse（量化脉搏 / Quantitative Pulse）** 是由个人开发者 `lb1121` 独立维护的开源量化工程品牌与统一门户。目前不设立独立 GitHub Organization，全部仓库统一归属于 `https://github.com/lb1121/*`，通过 `lb1121/qpulse` 门户仓提供跨仓库双向导航、统一品牌资产、实盘演示 GIF 与 Pandoc 编译的技术手册。

| 仓库 | 定位 | 运行时依赖 | 许可协议 | 反馈与咨询 |
| --- | --- | --- | --- | --- |
| `lb1121/qpulse` | 生态总入口、品牌资产、端到端演示、Pandoc 技术手册 | 纯静态资产 | `Apache-2.0` | GitHub Issues |
| `lb1121/qstruct-core` | 零依赖严格 Point-in-Time Python 结构与闭式临界价计算内核 | Python 3.10+（0 必选依赖） | `AGPL-3.0-or-later OR LicenseRef-Commercial` | GitHub Issues |
| `lb1121/lwc-ta-primitives` | 框架无关 Lightweight Charts v5 原语 + Vue 3 适配 + MCP/CLI | TypeScript / LWC v5（核心 `22.15 KB gz`） | `Apache-2.0` | GitHub Issues |

## 2. 算绘分离数据契约（BYOD）

QPulse 全系遵循 **Bring Your Own Data（BYOD）** 原则：不内置任何行情源、不发起任何网络请求、零遥测上报。

1. **输入层（调用方提供）**：OHLCV 序列 `{ t/time, open, high, low, close, volume }`。分钟线喂给 Lightweight Charts v5 时必须为 **Unix 秒整数（`number`）**，不可直接传入带时分的字符串。
2. **因果计算层（`qstruct-core`）**：对每根已收盘 K 线执行确定性状态转移；当末根尚未收盘时显式传入 `confirmed_last_bar=False`，强制输出 `preview=True, triggered=False`。
3. **几何展示层（`@qpulse/lwc-ta-primitives`）**：接收计算层输出的 JSON 结构列表，按 `ISeriesPrimitive` 双坐标空间执行视口逻辑区间裁剪与 HiDPI 缩放渲染。回溯展示类结构（如分型/笔/线段/中枢）在内核侧显式标注 `pit_safe=False`，与因果状态机物理隔离。

## 3. 沪深 300 指数（`000300.SH`）实盘演示说明

仓库内附的两组演示动图均基于真实公开 **沪深 300 指数（`sh000300`，240 根日线）**，经由 `qstruct-core` 实时计算与构建后的 `@qpulse/lwc-ta-primitives` 在真实 Chromium 引擎中渲染截取：

- `assets/csi300-lwc-showcase.gif`（`1200×675`）：展示双 EMA 趋势通道与九转 Setup-9、MACD 背离结构叠加、缠论分型/笔/线段/`[ZD, ZG]` 中枢与买卖点、交互式斐波那契/趋势线/矩形画线，以及全图层视口裁剪效果。
- `assets/csi300-qstruct-pit.gif`（`1200×675`）：展示因果 MACD 与 `Decimal` 精确台阶截断、`confirmed_last_bar=False` 预览隔离、$O(1)$ 闭式临界价反解与多截点动态前缀不变性审计（PASS · 0 漂移）。

## 4. 个人顶级域名指定路由挂载指南

运行构建脚本即可生成零构建、可直接挂载到任意个人顶级域名指定路由（默认 `/qpulse`）的静态站点包：

```bash
python3.11 scripts/build_pandoc_docs.py \
  --output-site ../oss-exports/personal-homepage-site \
  --base-route /qpulse \
  --site-domain example.com
```

输出目录结构与路由映射见 `ROUTE_MANIFEST.json`：

| 挂载路由 | 文件 | 内容 |
| --- | --- | --- |
| `/qpulse/` | `index.html` | QPulse 中文生态总入口介绍页 |
| `/qpulse/manual.html` | `manual.html` | 本总览手册（Pandoc HTML5 + 侧边目录） |
| `/qpulse/qstruct-core/` | `qstruct-core/index.html` | `qstruct-core` 中文介绍页 |
| `/qpulse/qstruct-core/manual.html` | `qstruct-core/manual.html` | `qstruct-core` 完整技术手册（Pandoc） |
| `/qpulse/lwc-ta-primitives/` | `lwc-ta-primitives/index.html` | `@qpulse/lwc-ta-primitives` 中文介绍页 |
| `/qpulse/lwc-ta-primitives/manual.html` | `lwc-ta-primitives/manual.html` | `@qpulse/lwc-ta-primitives` 完整技术手册（Pandoc） |

### Nginx 挂载示例

```nginx
location /qpulse/ {
    alias /var/www/personal-homepage-site/qpulse/;
    index index.html;
    try_files $uri $uri/ =404;
}
```

### Caddy 挂载示例

```caddyfile
handle_path /qpulse/* {
    root * /var/www/personal-homepage-site/qpulse
    file_server
}
```

### Cloudflare Pages / Vercel

直接将 `personal-homepage-site/` 内的 `qpulse/` 子目录放入站点 `public/` 目录，静态路由即自动生效，且全部相对路径资源与跨仓库文档链接均可正常访问。

## 5. 双许可矩阵与商业边界

- **前端渲染与文档门户（`Apache-2.0`）**：允许自由修改、闭源嵌入与商业 SaaS 使用，保留版权与 `NOTICE` 即可。
- **后端计算内核（`AGPL-3.0-or-later OR LicenseRef-Commercial`）**：个人研究与兼容开源项目永久免费；若闭源分发或托管 SaaS 需豁免 AGPL §13 源码披露义务，可在 `lb1121/qstruct-core` 提交带 `[Commercial License]` 标题的 Issue。

## 6. 免责与非官方关联声明

- **理论参考**：Gerald Appel (1979) MACD；Thomas R. DeMark (1994) Setup-9；公开量化技术分析文献（含《数字化定量分析》，2009）；TradingView Lightweight Charts v5 (Apache-2.0)。
- **非官方关联**：独立洁净室开源项目，与任何商业交易终端厂商或个人作者均无关联或背书关系。
- **工具属性免责**：仅提供确定性数学计算与几何可视化工具，**不构成任何投资建议、交易信号或仓位指令**。
