## [0.3.2] - 2026-12-29

- **可选受保护契约清单与 `.dsh-gates.json` 条件自保护（`v0.3.2` 规划项改动一）**：
  - `.dsh-gates.json` 与 `schemas/gates.schema.json` 新增顶层可选数组 `protectedContracts` 与 `protectedExclude`（默认 `[]`，零配置行为与 `v0.3.1` 完全一致）；仅支持仓库相对精确路径或以 `/` 结尾的简单目录前缀，统一规范化 `\` / `./` 并拒绝 `..`、绝对路径及通配符/正则；`protectedExclude` 不得豁免 `AGENTS.md` / `AGENTS.local.md` / 硬底线或启用后的 `.dsh-gates.json`。
  - 项目配置非空 `protectedContracts` 时自动将 `.dsh-gates.json` 纳入 L1 一次性审批与篡改快照；结构化写工具（主通道，含跨路径/符号链接归一化）与 Shell 应用层护栏（Best-Effort，非 OS 沙箱；支持相对/绝对路径、`..` 折叠、`sessionCwd`/简单 `cd`、引号含空格、bash 转义、`\\?\` 前缀与常见环境变量前缀）均识别契约与排除子路径（如保护 `.arch/` 同时放行 `.arch/.evolve/`）；`userQuestions` 确认卡动态展示目标类别（`受保护契约` / `门禁配置文件` / `规矩文件`）。
- **验收报告客观“变更版图（Change Footprint）”摘要（`v0.3.2` 规划项改动二）**：
  - `runGateVerify` 新增 `changeFootprint` 纯事实采集（兼容 `baseRef`、已暂存/未暂存与未跟踪文件，非 git 仓优雅跳过、零误报不触发阻断/告警），按业务/源码（含顶层目录）、测试、配置与依赖、规则与契约四类归类；`formatPlainReportMarkdown` 在报告顶部（`【逐项体检】` 前）输出紧凑的 4 行 `【变更版图】` 摘要。
- **DSH `0.4.0-rc.1` 预防性兼容补丁**：
  - `code_exec` 工具分类与 `UNKNOWN_CODE_EXEC_TOOL_RE` 新增 `scoped_repl`、`repl`、`execute_code`（及 `*_scoped_repl` / `*_repl` / `*_execute_code` 命名族），对 DSH 0.4.0 统一后的 PTC `scoped-repl` 模式执行通道无条件按 Fail-Closed 拦截。
  - 新增 `test/dsh-040-compat.test.mjs` 回归测试，覆盖上述新工具名无条件拦截及 Cordis 0.4.0 严格契约（`ctx.on`/`once` 拒绝布尔第三参数、服务键名不含点号分隔符）。

## [0.3.1] - 2026-12-27

- **修复 `AGENTS.md` / `AGENTS.local.md` 跨外部仓库与 Git worktree 漏保护（HG-DEF-01）**：结构化写工具（`write` / `edit` / `apply_patch` / `sh_write` 等）除 `projectRoot`、当前 DSH 会话工作区（`sessionCwd`）、子目录 `AGENTS.md` 及用户级 `~/.dsh/AGENTS.md` / `~/.agents/AGENTS.md` 外，对任意磁盘路径 / 外部仓库 / Git worktree 下的 `AGENTS.md` 与 `AGENTS.local.md` 做归一化兜底保护（含符号链接/Junction、`../` 穿越与大小写）；主对话在普通审批档触发原生一次性审批、在完全权限档走 `userQuestions` 确认卡，并按真实绝对路径核销 `.dsh/audit.jsonl` 的 `HUMAN_OVERRIDE`，`never` / 子代理 / immutable 路径仍硬拒。
- **修复外部已批准规则文件误入 `projectRoot` 启动基线**：仅 `projectRoot` 内受保护文件的批准写入会启动/更新 `protectedBaseline`，外部仓库与临时 Git worktree 的规则文件不写入 `projectRoot` 启动基线；清理外部临时 worktree 后不再误报 `TAMPER_DETECTED`，审批写入仍按真实绝对路径核销 `.dsh/audit.jsonl` 留痕。

## [0.3.0] - 2026-12-25

- 极简体感重构（面向普通用户 + 完全权限模式兼容）：
  - **仅 `AGENTS.md` 保留默认 L1 确认**：将 `package.json`、`.dsh-gates.json`、`.dsh-acceptance.json`、`docs/waivers.json` 及 `npm` / `yarn` / `pnpm` 的 `version` / `init` / 非 `scripts` 字段 `pkg` 等常规发版命令移出默认拦截与弹窗清单（L0 放行），解除发版流程卡死与重复确认；`team` 模式下 LR-01 新增对 `npm`/`pnpm`/`yarn` 的结构化 `scripts.*` 改写判定（剥离多层 `cmd /d /s /c` 与 `pwsh` 包装、PowerShell `&`/引号/`.ps1` 后缀，覆盖未知带值全局选项、变量子命令与 `Set-Alias`），防止主控篡改评分入口；`.git`、`cordis.patch.yml`、`.dsh/audit.jsonl` 仍为不可审批的硬底线，用户仍可在 `.dsh-gates.json` 中显式追加保护。
  - **普通审批档与完全权限档分流 + 有限超时**：普通审批档（`workspace-write` / `read-only` + `ask`）即使挂载 `userQuestions` 也始终回退宿主原生审批且不签发插件令牌；仅在「完全权限 / 免审批」档且宿主提供 `userQuestions` 时改走 2 选 1 确认卡（`允许本次修改` / `拒绝`，无「始终允许」，文案展示真实目标路径），默认传入有限 `timeoutMs`（120 秒，支持 `questionTimeoutMs` 配置），并同时监听本地 `AbortSignal` 与兜底定时器（即使宿主忽略取消信号也立即拒绝为 `ASK_ABORTED`，防永久挂起）。批准后签发同会话、同文件 3 分钟放行令牌，写入后核销 `.dsh/audit.jsonl`（`HUMAN_OVERRIDE`）；拒绝、空选、超时、取消或确认通道异常一律 Fail-Closed 拦截；无 `userQuestions` 通道时回退原有 `ctx.approval` 逻辑（完全权限下仍被拒绝）。
  - **补强执行入口与 Fail-Closed 守卫（P1-1 ~ P1-3 / P1-6 / P1-ROLE / P1-SHELL）**：工具分类新增 `terminal_send`、`cua_run_code`、`str_replace_editor` 与未知高危工具名兜底；放弃脆弱的 `run_code` 正则/字面量静态分析，将 `terminal_send` 与已识别的代码执行工具（`run_code`、`cua_run_code` 及 `*_run_code` / `*_eval` 命名族）统一改为**无条件 Fail-Closed 直接拦截**（不再宣称放行所谓纯只读/纯计算/静态路径代码），读写操作请改用结构化工具；Shell 分支明确为**应用层 Best-Effort 护栏**（防 AI 常规/顺手绕过，不承诺在图灵完备 Shell 中绝对防住恶意混淆对抗），支持多层子壳剥离（含前置 `&`、`-InputFormat` 与 `bash -lc`）与按语句/管道阶段检查，补充 `ren`/`rename`、PowerShell 别名（`ri`/`rni`/`mi`/`cpi`/`clc`/`si`/`ni`）、跨管道下游写删守卫（如 `Get-Item 'AGENTS.md' | Remove-Item -Force`）、外部写文件命令（`curl -o`/`-so`/`-s -oFILE`、`wget -O`/`-qOFILE`、`iwr -OutFile`、`dd of=`）、无条件拦截 `.NET` I/O 写入 / 变量拼接路径写删 / 动态 `& $cmd` 与 `& (...)`，并对动态变量重定向封堵 `$env:TEMP` 的 `..` 穿越与同命令重赋值。高安全隔离场景请配合 OS 权限/容器或将 `pwsh`/`bash` 加入 `denyTools`。
- 修复跨工作区 `FILE-GUARD` 漏拦：结构化写工具（`write` / `edit` / `apply_patch` 等）除 `projectRoot` 外，按当前 DSH 会话工作区（`sessionCwd`）、子目录 `AGENTS.md` 及用户级 `~/.dsh/AGENTS.md` / `~/.agents/AGENTS.md` 归一化匹配（含符号链接/Junction 与大小写处理）；主对话在普通审批模式下触发原生一次性审批并按真实绝对路径核销 `.dsh/audit.jsonl` 的 `HUMAN_OVERRIDE`，`never` / 子代理 / immutable 路径仍硬拒。
- 修复 Shell `FILE-GUARD` 只读误杀：剥离外层子壳包装后按引号感知分段校验，忽略 `2>&1` / `2>$null` / 引号内 `>` 与关键字，以及重定向到非受保护临时文件的只读命令；真实重定向写入与修改受保护文件的命令仍硬阻断。
- 兼容 DSH 0.3.0-rc.5 工具作用域语义：`tools.restrict` 只遮断继承工具，新增同会话 `tools.guard` 单调运行时拒绝，拦截在 agent 自有作用域注册的 `sh_write` / `sh_run`（作业板等插件）；guard 按 `exec.agent` 只约束该受限会话的主控，子代理与其他并发会话不受影响。
- guard 注册失败时自动回滚 `restrict` 并显式报错，不进入半套 `team` 模式；`/hardgate solo` 与插件卸载清理会成对释放 `restrict` 与 guard。
- `hardgate_status` / 摘要新增 `runtimeGuardSupported`、`runtimeGuardedSessions`、`runtimeGuardFailures`、`runtimeGuardBroken`、`runtimeGuardNote`、`restrictResidualVisibleTools`、`restrictResidualProbeNote`；`getAll` 探测不可用时如实标注「未完整枚举」，不把未探测当成无残留。
- **旧配置迁移与新版默认对齐**：新版 `init`、运行时默认与 Schema 默认值统一为最小保护集（保护：`AGENTS.md`、`cordis.patch.yml`、`.git`、`.dsh/audit.jsonl`；可确认：仅 `AGENTS.md`）；旧版 v0.2.0 `init` 形状配置仍自动迁移并标记 `configVersion: 2`，保留其已有额外保护与用户收紧字段，但不再补回 `package.json` 保护，避免升级后继续阻断发版。缺少必保基线或包含其他削弱项的配置仍被拒绝并回落安全默认。

## [0.2.3] - 2026-12-23

- 配置基线只收紧不放宽，运行期校验配置完整性，阻止静默降级。
- 兼容 v0.2.0 `init` 生成的旧配置：仅对可识别的旧形状自动补齐 `package.json` 保护/审批基线并标记 `configVersion: 2`，保留用户自定义收紧字段；新版配置显式删除基线或非旧形状缺项仍拒绝并回落安全默认。
- 明确 `schemas/gates.schema.json` 仅作编辑器辅助/结构约束，非 loader 运行时完全等价校验，最终以运行时校验为准。
- 密钥扫描遇到符号链接、超大/二进制或不可读等跳过项时 fail-closed（返回 BLOCK），降低敏感信息泄漏和误放行风险；审计哈希链异常等提醒项仍按 WARN 处理。
- 发包链路增加文件白名单、真实 tarball 解包与 LICENSE/内容校验，并接入 `prepublishOnly`。
- `check-pack` 的 `gitTagChecked` 仅在成功读取 HEAD 实际 git tag 时为 `true`；git 失败/超时或非仓库为 `false` 且 `headTags` 为 `null`，版本未确认仍按 WARN 提示。
- CI 覆盖 Ubuntu/Windows × Node 22/24 四腿矩阵，新增测试防篡改检查与唯一必需聚合检查 `ci`，四腿均执行 `npm run pack-check`。
