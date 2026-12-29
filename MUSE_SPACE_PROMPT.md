# 给 Muse 的一键生成 Space 提示词

> 使用方法：把下面虚线框里的整段文字直接复制发给 **Muse**（确认 Muse 已连接你的 GitHub 账号 `jhjha`），Muse 会自动为你创建并上线这个手机竖屏「家宽控制中心」Space。

---

帮我创建一个名为 **「家宽控制中心」** 的 Muse Space 移动优先个人工作台（以 **iPhone 竖屏单列卡片流** 为主，电脑端居中最大宽度 `460px` 展示，整体视觉采用清爽的浅色卡片风或 iOS 质感圆角卡片，大按钮方便单手点击）。

### 1. 数据来源（绑定我的 GitHub 公开仓库 `jhjha/vpngate-home-pool`）
- **实时面板数据**：读取 `https://raw.githubusercontent.com/jhjha/vpngate-home-pool/main/dashboard.json`（拉取时加 `?t=时间戳` 防缓存；若需避免 CDN 延迟，也可通过已连接的 GitHub API 读取 `repos/jhjha/vpngate-home-pool/contents/dashboard.json` 并解码）。
- **`dashboard.json` 数据结构如下**：
  - `updated_at`：最近巡检时间（北京时间，如 `"2026-12-30 06:00 CST"`）
  - `stability`：`{ level: "green" | "yellow" | "red", title, message, jp_avg_days, jp_max_days, jp_kept, jp_replaced, kr_avg_days, kr_kept, kr_replaced }`
  - `slots.JP` / `slots.KR`：各 4 个对象数组，每项包含 `slot`（1~4）、`name`、`server`、`port`、`isp`（宽带运营商）、`label`（`"Clean"` / `"Res"` / `"DC"`）、`consecutive_days`（连续存活天数）、`first_seen`（入选日期）、`status`（`"KEPT"` 保活留用 / `"NEW"` 新补位）、`delay`（云端实测延迟 ms）
  - `history`：最近 7 天的巡检历史数组，每项包含 `date`、`jp_kept`、`jp_replaced`、`kr_kept`、`kr_replaced`、`jp_avg_days`、`kr_avg_days`

### 2. 页面布局（从上到下 3 个极简模块）
1. **顶部：稳定性结论卡片 + 一键刷新大按钮**
   - 根据 `stability.level` 显示醒目的 **🟢 绿灯 / 🟡 黄灯 / 🔴 红灯** 徽章和 `stability.title`、`stability.message` 大白话建议。
   - 展示上次巡检时间 `updated_at`，以及一个小的「重新拉取数据」图标按钮。
   - 放置一颗全宽大按钮：**「立即云端巡检刷新」**。
     - 点击后，使用你已连接的 GitHub 能力触发仓库 `jhjha/vpngate-home-pool` 的 workflow：`POST /repos/jhjha/vpngate-home-pool/actions/workflows/update.yml/dispatches`（`ref: "main"`）。
     - 触发后轮询最新运行状态（`GET /repos/jhjha/vpngate-home-pool/actions/workflows/update.yml/runs?per_page=1`），在按钮下方用中文清晰提示状态：**已提交排队 → 云端真测中（约 40 秒） → 巡检完成！**
     - 完成后自动重新拉取 `dashboard.json` 刷新页面卡片，并提示用户“现在可以去 Clash 的代理集合点刷新了”。
2. **中部：日本（JP）/ 韩国（KR）切换分段器 + 4 张槽位卡片**
   - 用 iOS 风格的双段切换 Tab：**日本 JP（默认）** / **韩国 KR**。
   - 单列展示 4 张节点卡片，每张卡片清晰展示：
     - 顶部一行：`#槽位号` + `纯净度徽章`（`Clean` 绿色、`Res` 琥珀色）+ 本次状态小标签（`保活` 蓝绿 / `新补位` 橙色）+ 右侧突出显示 **`已稳 X 天`**。
     - 中间主标题：宽带运营商 `isp`（字体加粗，一目了然），下方小字显示节点名 `name` 和 `server:port`（点节点名支持一键复制）。
     - 底部小字：入选日期 `first_seen` 与云端实测延迟 `delay ms`。
3. **底部：近 7 天换 IP 记录**
   - 极简紧凑列表（默认展开或可折叠），一行一天，格式例如：
     `12-30` ｜ `JP 保活 3 · 换 1` ｜ `KR 保活 4 · 换 0`
   - 如有更换（`replaced > 0`）用柔和橙色标注，全保活（`replaced === 0`）用绿色标注，方便一眼看出最近几天稳不稳。

### 3. 安全与极简原则
- 绝不存储或展示任何私人机场密码、订阅链接或个人账号密码；所有数据仅来自上述公开仓库。
- 手机端零多余弹窗、零复杂图表，保证 iPhone 打开 1 秒加载、单手可完成查看与一键触发刷新。
