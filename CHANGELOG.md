## [Unreleased]

- 极简体感重构（面向普通用户 + 完全权限模式兼容）：
  - **仅 `AGENTS.md`（含 `AGENTS.local.md` 及全局 `~/.dsh/AGENTS.md` 等）保留 L1 确认弹窗**：将 `package.json`、`.dsh-gates.json`、`.dsh-acceptance.json`、`docs/waivers.json` 及 `npm/yarn/pnpm version/pkg/init` 从默认拦截/弹窗清单移出，解除发版本流程卡死与重复确认（用户仍可在 `.dsh-gates.json` 显式收紧追加）。
  - **接入 `ctx.userQuestions.ask()` 独立确认通道**：在 DSH「完全权限模式（`danger-full-access` / `approval=never`）」下，主对话改写 `AGENTS.md` 改为弹出原生 2 选 1 确认卡（`允许本次修改` / `拒绝`，无「始终允许」），文案去黑话；批准后签发同会话 + 同文件 3 分钟放行令牌防连环弹窗，写入后核销 `.dsh/audit.jsonl`（`HUMAN_OVERRIDE`）；拒绝、空选或 `NO_PROVIDER` / `ASK_ABORTED` / `ASK_TIMED_OUT` / `DELEGATED_CALLER` 等异常一律 Fail-Closed 拦截。无 `userQuestions` 通道时回退原有 `ctx.approval` 逻辑。
  - **补强 `run_code` 防绕过**：静默拦截通过 `run_code` 写入/修改 `AGENTS.md` 或硬底线文件（`.git`、`cordis.patch.yml`、`.dsh/audit.jsonl`）的调用（提前对齐 DSH `0.4.0` `unmaskable` `run_code`）；普通只读/业务 `run_code` 放行。
- 修复跨工作区 `FILE-GUARD` 漏拦：结构化写工具（`write` / `edit` / `apply_patch` 等）除 `projectRoot` 外，现自动按当前 DSH 会话工作区（`sessionCwd`，取自 `exec.host.cwd` / `agent.session.header.cwd` 等）、子目录 `AGENTS.md` 及用户级 `~/.dsh/AGENTS.md`（与 `~/.agents/AGENTS.md`）归一化匹配（含符号链接/Junction 与大小写处理）；主对话在 `ask` 模式下触发原生一次性审批弹窗并按真实绝对路径核销 `.dsh/audit.jsonl` 的 `HUMAN_OVERRIDE`，`never` / 子代理 / immutable 路径仍硬拒。
- 修复 Shell `FILE-GUARD` 只读误杀：剥离外层子壳包装后按引号感知分段校验，忽略 `2>&1` / `2>$null` / 引号内 `>` 与关键字、以及重定向到非受保护临时文件的只读命令；真实重定向写入与修改受保护文件的命令仍硬阻断。
- 兼容 DSH 0.3.0-rc.5 工具作用域语义：`tools.restrict` 只遮断继承工具，新增同会话 `tools.guard` 单调运行时拒绝，拦截在 agent 自有作用域注册的 `sh_write` / `sh_run`（作业板等插件）；guard 按 `exec.agent` 只约束该受限会话的主控，子代理与其他并发会话不受影响。
- guard 注册失败时自动回滚 `restrict` 并显式报错，不进入半套 `team` 模式；`/hardgate solo`、插件 cleanup 会成对释放 `restrict` 与 guard。
- `hardgate_status` / 摘要新增 `runtimeGuardSupported`、`runtimeGuardedSessions`、`runtimeGuardFailures`、`runtimeGuardBroken`、`runtimeGuardNote`、`restrictResidualVisibleTools`、`restrictResidualProbeNote`；`getAll` 探测不可用时如实标注「未完整枚举」，不把未探测当成无残留。

## [0.2.3] - 2026-12-23

- 配置基线只收紧不放宽，运行期校验配置完整性，阻止静默降级。
- 兼容 v0.2.0 `init` 生成的旧配置：仅对可识别的旧形状自动补齐 `package.json` 保护/审批基线并标记 `configVersion: 2`，保留用户自定义收紧字段；新版配置显式删除基线或非旧形状缺项仍拒绝并回落安全默认。
- 明确 `schemas/gates.schema.json` 仅作编辑器辅助/结构约束，非 loader 运行时完全等价校验，最终以运行时校验为准。
- 密钥扫描遇到符号链接、超大/二进制或不可读等跳过项时 fail-closed（返回 BLOCK），降低敏感信息泄漏和误放行风险；审计哈希链异常等提醒项仍按 WARN 处理。
- 发包链路增加文件白名单、真实 tarball 解包与 LICENSE/内容校验，并接入 `prepublishOnly`。
- `check-pack` 的 `gitTagChecked` 仅在成功读取 HEAD 实际 git tag 时为 `true`；git 失败/超时或非仓库为 `false` 且 `headTags` 为 `null`，版本未确认仍按 WARN 提示。
- CI 覆盖 Ubuntu/Windows × Node 22/24 四腿矩阵，新增测试防篡改检查与唯一必需聚合检查 `ci`，四腿均执行 `npm run pack-check`。
