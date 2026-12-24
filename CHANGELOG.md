## [Unreleased]

- 修复跨工作区 `FILE-GUARD` 漏拦：结构化写工具（`write` / `edit` / `apply_patch` 等）除 `projectRoot` 外，现自动按当前 DSH 会话工作区（`sessionCwd`，取自 `exec.host.cwd` / `agent.session.header.cwd` 等）、子目录 `AGENTS.md` 及用户级 `~/.dsh/AGENTS.md`（与 `~/.agents/AGENTS.md`）归一化匹配（含符号链接/Junction 与大小写处理）；主对话在 `ask` 模式下触发原生一次性审批弹窗并按真实绝对路径核销 `.dsh/audit.jsonl` 的 `HUMAN_OVERRIDE`，`never` / 子代理 / immutable 路径仍硬拒。
- 修复 Shell `FILE-GUARD` 只读误杀：剥离外层子壳包装后按引号感知分段校验，忽略 `2>&1` / `2>$null` / 引号内 `>` 与关键字、以及重定向到非受保护临时文件的只读命令；真实重定向写入与修改受保护文件的命令仍硬阻断。
- 兼容 DSH 0.3.0-rc.5 工具作用域语义：`tools.restrict` 只遮断继承工具，新增同会话 `tools.guard` 单调运行时拒绝，拦截在 agent 自有作用域注册的 `sh_write` / `sh_run`（作业板等插件）；guard 按 `exec.agent` 只约束该受限会话的主控，子代理与其他并发会话不受影响。
- guard 注册失败时自动回滚 `restrict` 并显式报错，不进入半套 `team` 模式；`/hardgate solo`、插件 cleanup 会成对释放 `restrict` 与 guard。
- `hardgate_status` / 摘要新增 `runtimeGuardSupported`、`runtimeGuardedSessions`、`runtimeGuardFailures`、`runtimeGuardBroken`、`runtimeGuardNote`、`restrictResidualVisibleTools`、`restrictResidualProbeNote`；`getAll` 探测不可用时如实标注「未完整枚举」，不把未探测当成无残留。

## [0.2.3] - 2026-12-23

- 配置基线只收紧不放宽，运行期校验配置完整性，阻止静默降级。
- 密钥扫描与门禁异常路径统一 fail-closed，降低敏感信息泄漏和误放行风险。
- 发包链路增加文件白名单、真实 tarball 解包与 LICENSE/内容校验，并接入 `prepublishOnly`。
- CI 覆盖 Ubuntu/Windows × Node 22/24 四腿矩阵，新增测试防篡改检查与唯一必需聚合检查 `ci`，四腿均执行 `npm run pack-check`。
