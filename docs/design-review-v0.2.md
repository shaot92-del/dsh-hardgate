# `dsh-hardgate` 设计初稿 v0.2 工程评审报告

- **评审对象**：`dsh_hardgate_v0_2.md`
- **对照基线**：DSH `0.3.0-rc.4`（Cordis `4.2.1`、Node `24.22.x`）实测插件契约（参考 `@wfcj/dsh-job-board@2.10.3` 源码与 rc.4 兼容性审查）
- **评审结论**：方向准确、痛点真实，但 v0.2 有 **3 处 P0 底座假设偏差**、**3 处 P1 绕过/误报漏洞** 与 **2 处 P2 工程化缺口**；修正后可直接落地为**零外部依赖纯 ESM 的 DSH 真实插件包**（无需 `tsc`/联网装包即可在 DSH 0.3.0-rc.4 上加载运行）。

## 一、P0 阻断级发现（必须先改设计再写代码）

### P0-1：LR-01 押宝 `tools/pre-execute`，但 DSH 0.3.0-rc.4 实证底座是 `agent/created` + `actx.tools.restrict`
- **现状问题**：v0.2 把 LR-01（Lead 越权写代码/跑测试）全部押在 `tools/pre-execute` 钩子上。但在 DSH 0.3.0-rc.4 现有实证插件中，并不存在公开验证过的 `tools/pre-execute` / `tools/result` 事件；真正经过四轮审计验证的原生机制是：
  1. 在 `agent/created` 事件中拿到 `event.agent.ctx`；
  2. 调用 `actx.tools.restrict({ deny: [...] })` 直接把被禁工具从该会话的工具视图中移除；
  3. 将返回的 `lift` 卸载函数挂到 `actx.effect(() => lift)`，随会话销毁自动释放。
- **修订方案**：
  - **主防线**：以 `agent/created` + `actx.tools.restrict({ deny })` 作为 LR-01 工具级硬隔离（Lead 压根看不到写文件/执行类工具，比执行前报错更彻底），且失败时立刻重试一次，仍失败则置 `restrictBroken = true`（fail-closed，绝不静默放行）。
  - **增强防线**：`tools/pre-execute` / `tools/result` 降级为**可选宿主能力探测**——仅当宿主明确支持时才挂载命令级拦截；否则在 `hardgate_status` 中如实报告 `preExecuteHook: "unavailable"`，严禁假绿。

### P0-2：忽略了 DSH 0.3.0 Cordis 作用域隔离陷阱（直接 `ctx.on` 会静默收不到事件）
- **现状问题**：v0.2 计划直接在插件入口 `ctx.on(...)` 监听会话与工具事件。但自 DSH `0.3.0-rc.1`（Cordis 4.2 + `dsh-scope`）起，`agent/created` / `agent/error` 按 agent 作用域派发，插件的 `ctx` 与 agent 载体属于兄弟作用域，直接 `ctx.on('agent/created', ...)` **不会报错，但永远收不到任何事件**（最危险的静默 fail-open）。
- **修订方案**：
  - 独立实现 `lib/event-ctx.js`，优先通过 `ctx[Symbol.for('cordis.root')]` 获取根上下文挂载监听，失败才回退插件 `ctx` 并记录 `listenerKind` 与 `listenerError`。
  - 在 `hardgate_status` 诊断输出中显式暴露监听落点（`root` / `plugin` / `none`）。

### P0-3：LR-04 / LR-08 挂钩点错位——模型“嘴上胡说”不走工具管道
- **现状问题**：v0.2 把“全仓清零 / 零明文 / 我的问题抱歉”等高危词拦截挂在“汇报/验收输出校验”，目录结构中却只有 `hooks/post-result.ts`（工具返回层）。但模型说出绝对化结论或空口滑跪时，通常发生在**最终对话文本**、**子代理汇报文本**或**落盘的 Markdown 报告**里，不经过工具返回值。
- **修订方案**：
  - 提供独立机械校验器 `phrase-linter` + DSH 工具 `hardgate_check_text` + 统一发版体检 `hardgate_verify`（自动扫描报告/证据目录下的 `.md` / `.txt` / `.json` 汇报文件）。
  - 任何汇报/归档落盘前走 `hardgate_verify` 强校验，缺六要素/四要素直接 `BLOCK`。

## 二、P1 高风险发现（绕过与误报漏洞）

### P1-1：LR-01 命令黑名单极易被壳命令变体绕过
- **问题**：v0.2 示例仅写了 `denyCommands: ["npm test", "git diff"]`。模型用 `npx vitest`、`node --test`、`git -C . diff`、`cmd /c "npm test"` 或管道/分号拼接（`echo ok && npm test`）即可轻松绕过简单前缀匹配。
- **修订**：
  - 工具层优先在 Lead 会话直接 `tools.restrict({ deny: [...] })` 禁掉写文件与通用执行工具；
  - 若某项目确需给 Lead 保留受限 shell，在命令解析层拆分子命令段（按 `&&`、`||`、`;`、`|`、子壳包装拆分），提取规范化命令签名，并支持 **白名单优先（`allowCommands`）** 替代无底洞黑名单。

### P1-2：LR-05 密钥扫描器存在“自伤误报”与“报告二次泄密”风险
- **问题**：
  1. 仓库里的规则文档（如 `README.md`、`dsh_hardgate_v0_2.md`）、测试夹具经常包含 `sk-` 或 `channelSecrets` 字样，不做忽略与脱敏示例识别会导致全仓扫描永远误报。
  2. 如果扫描器把命中的原文整段写进 `gate-report.json`，门禁报告本身就会变成新的泄密源。
- **修订**：
  - 内置 `ignorePaths`、`maxFileBytes`、二进制文件跳过与显式示例标记过滤；
  - 所有命中片段在输出前强制打码（仅保留前 4 位与后 2 位，中间 `***`），保证 `gate-report.json` 绝对安全。

### P1-3：LR-07 删改测试断言检测容易误杀正常重构
- **问题**：仅看 `git diff` 里测试文件有 `-` 行就拦截，会把“重构测试代码、把旧断言替换成更强断言”也一并拦死。
- **修订**：
  - 区分“纯删除断言 / 注释掉断言 / 把 `strictEqual` 改弱成 `ok` 或 `>= 0` / 新增 `.skip` / `t.skip()`”与“增删平衡的正常重构”；
  - 对净减少断言数、新增 skip/todo、或日志中出现 `ENOBUFS` / 非零退出码被吞的场景精准报 `BLOCK`，对仅重命名/重构给出 `WARN` 或放行。

## 三、P2 工程化与 DSH 打包规范修正

1. **零依赖纯 ESM 替代重型 TS 编译链路**：v0.2 目录规划为 `src/*.ts`，但参考 `dsh-job-board` 的 DSH 0.3.0-rc.4 实战经验，插件直接采用 **Node ≥ 22 原生 ESM（`lib/*.js`）+ JSDoc 类型注解 + 原生 `node --test`**，零外部依赖、不 import `@deepseek-ai/*`、不导出 `schemastery`（避免 profile 外解析崩溃），开箱即装即跑。
2. **补齐 DSH 真实包清单与热重载防泄漏**：必须提供 `cordis.patch.yml`（含 `- insert:` 与 `inject: ['tools']`）和 `package.json` 的 `dsh.bundle.patch` 字段；`apply()` 必须带幂等 `cleanup` 并挂 `ctx.effect(() => cleanup)`（回退 `ctx.on('dispose', cleanup)`），防止插件重载叠加监听。

## 四、v0.2 文末 4 个待拍板细节的默认定稿结论

| 编号 | 议题 | 拍板默认值 | 理由 |
|---|---|---|---|
| 1 | 配置优先级 | **`.dsh-gates.json` 优先，不存在则回退解析 `AGENTS.md` 中的 `dsh-hardgate` 标记区块**，均不存在则使用内置安全默认配置 | 兼顾零配置项目的 `AGENTS.md` 习惯与复杂项目的强 Schema 校验 |
| 2 | 角色识别方式 | **四级优先级链路**：① 显式会话/事件元数据（`agent.role` / `session.role`）→ ② 会话 ID 前缀正则（可配置，默认 `worker-`/`coder-`/`tester-`/`reviewer-` 判为子代理，其余主会话在 `team` 模式下判为 `lead`）→ ③ 环境变量 `DSH_HARDGATE_ROLE` → ④ 回退配置 `defaultRole` | 完美兼容 DSH 0.3.0 实际会话 ID 命名（如 `worker-*`）且不依赖未验证的私有字段 |
| 3 | 拦截策略 | **默认硬阻断（`block`），放行必须走带到期时间 + 责任人 + 版本绑定的 `waivers.json` 显式台账**；不提供无痕一键跳过 | 堵死 LR-06 静默豁免复发，同时保留受控紧急通道 |
| 4 | 单对话默认行为 | `solo` 模式下**关闭 LR-01 角色越权拦截**，保留 **LR-05 密钥扫描 / LR-04&08 禁词校验 / LR-06 豁免检查 / LR-07 反假绿**，默认按需通过 `hardgate_verify` 或发版前 CLI 触发（实时钩子仅在发现高危密钥时告警/阻断） | 避免单人日常探索写代码时被频繁打断，同时守住泄密与发版红线 |
