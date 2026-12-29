# dsh-hardgate（铁走廊 / Iron Corridor）

[![CI](https://github.com/shaot92-del/dsh-hardgate/actions/workflows/ci.yml/badge.svg)](https://github.com/shaot92-del/dsh-hardgate/actions/workflows/ci.yml)
[![declauded](https://raw.githubusercontent.com/delip/declauded/main/declauded.svg)](https://github.com/delip/declauded)

> **给不会编程的人用的 AI 监工：AI 说做完了，它替你验收是不是真做完了。**
> 一句话原则：**不让 AI 自己给自己判卷，也不让它改卷子的评分标准。**

不会写代码的人用 AI 搭产品时，最难辨别的是 AI 一句“全部通过”——它可能为了过关偷偷删掉了检查项，或者顺手改了你的规则文件。`dsh-hardgate` 是零外部依赖的本地机械监工（提供独立 CLI 与 DeepSeek Harness `0.3.0-rc.4+` 插件两种用法，v0.3.0 起兼容 rc.5 的 own-scope 工具语义），用客观证据替你盯住结果。

## 它主要替你守住 4 件事

1. **不让 AI 改评分标准（规则自保护 + 人类一次性确认）**
   - 硬底线文件（`.git`、`cordis.patch.yml`、`.dsh/audit.jsonl`）：始终拦截，不弹窗。
   - `AGENTS.md`（含 `AGENTS.local.md`、子目录、用户级与任意外部仓库 / Git worktree 路径下的规则文件）：v0.3.0 默认唯一保留 L1 确认的规则文件。子代理、交互式终端（`terminal_send`）、已识别的代码执行工具（`run_code`、`cua_run_code`、`scoped_repl`、`repl`、`execute_code` 及 `*_run_code` / `*_eval` / `*_repl` 命名族，无条件 Fail-Closed 拦截）直接硬拒；Shell 通道提供应用层 Best-Effort 护栏（拦住常见写/删别名、`ren`、跨管道删改、组合短选项、`.NET` I/O 写入、动态调用运算符、`$env:TEMP` 穿越/重赋值及多层子壳包装等常规/顺手绕过，但不承诺在图灵完备 Shell 中绝对防住恶意混淆对抗）；主对话在普通审批档（如 `workspace-write` / `read-only` + `ask`）始终走宿主原生一次性审批且不签发插件令牌；仅在「完全权限 / 免审批」且宿主提供 `userQuestions` 时改走 2 选 1 确认卡（仅“允许本次修改 / 拒绝”，无“始终允许”，文案展示真实目标路径，默认超时 120 秒，可通过 `questionTimeoutMs` 配置）。批准后签发同会话、同文件 3 分钟放行令牌，写入后核销并记入 `.dsh/audit.jsonl`（体检标出 `HUMAN_OVERRIDE ×N`）；拒绝、空选、超时、取消或通道异常一律 Fail-Closed 拦截，无 `userQuestions` 时回退宿主审批或拒绝，不静默放行。
   - `package.json`、`.dsh-gates.json`、`.dsh-acceptance.json`、`docs/waivers.json` 与 `npm` / `yarn` / `pnpm` 的 `version` / `init` / 非 `scripts` 字段 `pkg` 等常规发版命令已移出默认拦截与弹窗清单（L0 放行），不再阻断发版；`team` 模式下主控改写 `scripts.*`（对 `npm`/`pnpm`/`yarn` 结构化识别 `set`/`delete` 目标 `scripts`，覆盖未知全局选项、`.cmd`/`.exe`/`.ps1` 后缀、PowerShell `&` / 引号 / 变量、`cmd /d /s /c` 与 `Set-Alias` 等写法）仍被 LR-01 拦截，且用户仍可在 `.dsh-gates.json` 的 `fileGuard` 中显式追加保护。
   - **可选受保护契约清单（`protectedContracts` / `protectedExclude`）**：默认均为空数组，零配置行为与 `v0.3.1` 100% 一致。需要额外保护低频核心契约（如 `arch-model` 正式架构图 `.arch/`、`docs/API_CONTRACT.md`）时，可在 `.dsh-gates.json` 顶层配置（仅支持仓库相对精确路径或以 `/` 结尾的简单目录前缀，不支持通配符/正则/`..`/绝对路径），并用 `protectedExclude` 放行高频沙盘子目录（如 `.arch/.evolve/`，不得豁免 `AGENTS.md` / `AGENTS.local.md` / 硬底线 / 启用后的 `.dsh-gates.json`）。配置非空 `protectedContracts` 时自动将 `.dsh-gates.json` 纳入 L1 确认与篡改快照，防止 AI 先删清单再改契约。结构化写工具为主保护通道，Shell 通道提供应用层 Best-Effort 护栏（与既有 Shell 边界声明一致，支持相对/绝对路径、`..` 折叠、`sessionCwd`/简单 `cd`、引号含空格、bash 转义、`\\?\` 前缀与常见环境变量前缀，不宣称 OS 级沙箱）。**提醒：只应放入低频核心契约，切勿放入高频草稿或工作笔记，以免引发弹窗疲劳。**
   - 外部绕过篡改：插件启动时记录 `projectRoot` 下生效受保护文件的 SHA-256 基线，运行中若被偷偷改动直接报 `TAMPER_DETECTED`（跨工作区/外部 worktree/用户级规则文件不写入 `projectRoot` 启动基线以免清理临时 worktree 后误报，但在通过审批写入时仍按真实绝对路径核销 `.dsh/audit.jsonl` 留痕）。
2. **不让 AI 删测试“造假绿”（反假绿）**
   - 启动时锁定 `sessionBaseSha` 作为比对基准，防止 AI “先 `git commit` 洗白”。
   - 检查测试文件是否净删断言、注释断言、或新增 `.skip` / `.only` / `xit` / `it.todo` 等跳过标记（支持中文文件名、`--no-renames` 与未跟踪测试文件）。
   - 非 git 仓或基准引用无效时直接判 `BLOCK`，绝不静默放行。
3. **你可以自己定“什么才算真做完”（自定义验收契约）**
   - 在项目根目录放一份 `.dsh-acceptance.json`（或在 `.dsh-gates.json` 的 `acceptance.items` 中配置），支持 `file_exists`、`file_contains`、`file_not_contains`（0-Token 机械核对，含路径越界拦截）和 `manual`（人工 / 独立第三方核对清单）。
4. **给你看懂的大白话体检单 + 客观变更版图 + 现成返工指令**
   - `hardgate_verify` 和 CLI `verify --plain` 在报告顶部输出基于 `git diff`（兼容 `baseRef` 与未跟踪文件，非 git 仓优雅跳过）的 4 行客观**变更版图摘要**（业务/源码、测试、配置与依赖、规则与契约，纯事实统计、不猜测不拦截），紧接着给出红绿灯结论（`✅ 通过` / `⚠️ 有提醒` / `🛑 已拦下`）和逐项人话体检卡；被拦下时自动生成一段**可直接复制发给干活 AI 的返工指令**。
   - 机械门禁过关后，可用 `review-prompt --plain` 一键生成独立第三方盲审提示词（自动带上你的 `manual` 人工核对清单）。

> **能力与边界说明**：本项目初衷是**把 `AGENTS.md` 里的软约定变成零依赖的硬门禁**（防忘规矩、防改评分标准、防删断言造假绿、防漏密钥），**不是操作系统级安全沙箱**，也不承诺在任意图灵完备 Shell 下绝对防住恶意对抗。高安全隔离场景请配合 OS 权限、容器或服务端 CI 门禁使用。内核零外部依赖且不 import `@deepseek-ai/*`，DSH 只是第一个接入宿主。

> **审批会等人，也可能耗时（诚实使用提醒）**：本插件的规则自保护在普通审批档依赖宿主原生审批，而审批需要同步等待人工响应。如果会话处于会弹审批窗的权限档，而人暂时不在电脑前，或上班时无法点到审批按钮，对话会一直停在等待审批的状态——**我们实际使用时曾因此卡了十几个小时**；回到电脑前点一次「允许一次」或「拒绝」即可继续。子代理不能直接向人弹审批，遇到受保护的文件或规则时会被直接拒绝，或交回主对话向用户申请；任务被门禁拦住、等待复核或审批可能比预期更花时间，**我们也遇到过子代理因被门禁阻拦而跑了很久**。建议在有人能及时处理审批时操作受保护文件或规则。另外，若会话预设为「完全权限」，宿主不会弹原生的「允许一次 / 拒绝」审批窗：修改 `AGENTS.md` 会改走宿主 `userQuestions` 的 2 选 1 确认卡（需宿主提供该通道，默认超时 120 秒且可通过 `questionTimeoutMs` 调整；拒绝、空选、超时、取消、通道不可用或异常均 Fail-Closed），批准后的 3 分钟令牌仅对同会话、同文件生效；普通审批档始终回退宿主原生审批而不签发插件令牌；硬底线文件、子代理、`terminal_send` 及已识别的代码执行工具（`run_code`、`cua_run_code`、`scoped_repl`、`repl`、`execute_code` 及 `*_run_code` / `*_eval` / `*_repl` 命名族）仍直接拒绝，不会静默放行。

## 快速开始

### 1. 独立 CLI（零依赖，Node >= 22）

```bash
# 在目标仓库生成默认 .dsh-gates.json
npx dsh-hardgate init --root /path/to/your-repo

# 运行全量机械监工检查（JSON 输出，适合脚本与 CI）
npx dsh-hardgate verify --root /path/to/your-repo

# 输出面向非程序员的大白话红绿灯体检单 + 返工指令
npx dsh-hardgate verify --root /path/to/your-repo --plain

# 机械门禁通过后，生成给独立第三方 AI 交叉验收的大白话盲审指令
npx dsh-hardgate review-prompt --root /path/to/your-repo --plain

# 一键环境体检（只读：查 git、配置、验收契约、审计账本、CI 与 .gitignore）
npx dsh-hardgate doctor --root /path/to/your-repo --plain

# 一键生成验收契约模板（可选 web / plugin / doc，零手写 JSON）
npx dsh-hardgate acceptance init --root /path/to/your-repo --template plugin

# 发版前真实打包检查：实际 npm pack 生成 tarball 到临时目录并安全解包，
# 校验 package/LICENSE 与入口、清单一致性、敏感残留（打包/隐私类校验失败非零退出）
# 未传 --tag 时只读核对 HEAD 上的真实 git tag；缺失、不匹配或 git 不可用仅 WARN 提醒（退出 0），
# 只有成功读到实际 tag 时 JSON 的 gitTagChecked 才为 true（git 失败/超时为 false，headTags 为 null）
# --tag <tag> 仅核对期望标签字符串与 package.json 版本一致（不检查实际 git tag），不一致时 BLOCK（退出 2）
npx dsh-hardgate check-pack --root /path/to/your-repo --plain

# 一键生成默认规则与防假绿 GitHub Actions CI 模板
npx dsh-hardgate init --ci --root /path/to/your-repo

# 单独检查密钥、汇报文本、豁免台账或 git diff
npx dsh-hardgate scan-secrets --root /path/to/your-repo --dirs release-evidence-1.0,logs
npx dsh-hardgate check-text docs/release-report.md --root /path/to/your-repo
npx dsh-hardgate check-waivers --root /path/to/your-repo
npx dsh-hardgate check-diff --root /path/to/your-repo
```

退出码约定：`0` 表示通过（`PASS` / `WARN`），`2` 表示阻断（`BLOCK`）。

**可选：自定义验收契约（`.dsh-acceptance.json` 示例）**

```json
{
  "items": [
    { "id": "A1", "title": "必须交付成品页面", "type": "file_exists", "path": "dist/index.html" },
    { "id": "A2", "title": "不能残留 TODO 占位符", "type": "file_not_contains", "path": "dist/index.html", "pattern": "TODO" },
    { "id": "A3", "title": "手机端排版不溢出", "type": "manual" }
  ]
}
```

**可选：与 `arch-model` 等协同保护核心契约（`.dsh-gates.json` 示例）**

```json
{
  "protectedContracts": [".arch/"],
  "protectedExclude": [".arch/.evolve/"]
}
```

配置后，`.arch/.evolve/` 沙盘推演保持 L0 零打扰，正式 `.arch/` 契约图与 `.dsh-gates.json` 自动纳入 L1 一次性确认（弹窗明确标出“受保护契约”或“门禁配置文件”）。

### 2. 作为 DSH 插件安装（`0.3.0-rc.4+`，v0.3.0 已兼容 rc.5）

本包提供标准 `cordis.patch.yml`（含 `inject: ['tools']`）与 `package.json` 的 `dsh.bundle.patch` 声明：

1. 在你的 DSH profile 的 `package.json` 中加入本地依赖 `"dsh-hardgate": "file:<path-to>/dsh-hardgate"`，并将 `"dsh-hardgate"` 加入 `dsh.profile.bundles`；在 `node_modules` 下创建指向本目录的 Junction（或执行依赖安装）。
2. 在 profile 的 `cordis.patch.yml` 顶层按 `id: hardgate` 整块覆盖 `config`（不写 `inject`，沿用包内补丁声明）：

```yaml
- id: hardgate
  name: dsh-hardgate
  config:
    projectRoot: 'D:/your-project'
    mode: 'solo'  # 全局默认 solo；单个对话需要主控/子代理隔离时，直接在该对话输入 /hardgate team
    subagentIdPattern: '^(worker|coder|tester|reviewer|subagent)[-_]'
    enableOptionalHooks: true
    reportPath: ''
```

3. 重启 DSH Host 后调用 `hardgate_status`，确认 `agent/created 监听=root`、`restrictBroken=false`、`运行时 guard：supported=true` 且 `broken=false`、`可选 pre-execute 钩子=root`、`sessionBaseSha` 已锁定即表示就绪。

### 3. 单会话一键开关与动态切换（v0.2，仅人类可操作）

全局默认保持 `solo`，日常聊天与轻活不受影响。某一个对话需要多代理分工时，有两种等效方式（**只锁当前这一个对话，其他并发对话不受影响**）：

- **可视化一键按钮（推荐）**：对话输入框左侧（`conversation.input.left`）提供 `🛡️ 铁走廊: solo` / `🔒 铁走廊: team` 胶囊按钮，点击即可切换；刚新建的空白对话也能提前点击预锁定，首条消息触发 `agent/created` 后自动生效。
- **斜杠命令（兜底 / 快捷输入）**：
  - `/hardgate team`：仅将**当前对话**切换为 `team` 模式并禁用主控写文件与跑测工具。
  - `/hardgate status`：查看当前对话模式、全局默认模式与 `sessionBaseSha`。
  - `/hardgate solo`：仅恢复**当前对话**为 `solo` 模式，反假绿、规则自保护与原生审批弹窗依然生效。

## 进阶与可选模块（默认低打扰）

- **团队角色边界（LR-01）**：仅在 `mode: 'team'` 下生效，通过 `actx.tools.restrict` 隐藏继承的写入工具；DSH 0.3.0-rc.5 起 `restrict` 不会隐藏插件在 agent 自有作用域注册的工具（如作业板的 `sh_write` / `sh_run`），因此在同一作用域注册 `tools.guard` 做单调运行时拒绝，按 `exec.agent` 只拦截该受限会话的主控，子代理与其他会话放行。guard 注册失败时回滚 `restrict` 并报错，不进入半套 `team` 模式；`/hardgate solo` 与插件卸载会成对释放两者。`hardgate_status` 的 `runtimeGuardedSessions` / `restrictResidualVisibleTools` 会如实报告 guard 生效情况和 `restrict` 未隐藏的禁用工具。命令拆解采用引号感知分段作为最后兜底（`team` 模式下主控默认保留 `pwsh` 供只读检查，但不是操作系统级进程沙箱；如需彻底禁用终端，可把 `pwsh` 加入 `roles.lead.denyTools`）。
- **跨工作区规则文件保护与 Fail-Closed 执行守卫**：结构化写工具（含 `str_replace_editor` 及未知高危写入工具名）除 `projectRoot`、当前 DSH 会话工作区（`sessionCwd`）、子目录 `AGENTS.md` 及用户级 `~/.dsh/AGENTS.md` / `~/.agents/AGENTS.md` 外，还会对**任意磁盘路径 / 外部仓库 / Git worktree 下的 `AGENTS.md` 与 `AGENTS.local.md`** 做归一化兜底保护（含符号链接/Junction、`../` 穿越与大小写）；主对话批准后按真实绝对路径核销 `.dsh/audit.jsonl`。`terminal_send` 交互按键流以及已识别的代码执行工具（`run_code`、`cua_run_code`、`scoped_repl`、`repl`、`execute_code` 及 `*_run_code` / `*_eval` / `*_repl` 命名族）无法在插件层静态证明安全，默认按 **Fail-Closed 直接拦截**（不再尝试靠正则放行所谓只读/纯计算/静态路径代码），需要读写请改用结构化工具（`read` / `edit` / `apply_patch`）；未命中名称规则的未知执行工具与高安全隔离仍需 OS/容器沙箱。
- **Shell 应用层护栏与只读防误杀（Best-Effort，非 OS 沙箱）**：剥离外层子壳包装（含前置 `&`、`cmd /d /s /c`、`pwsh`/`powershell` 多参数如 `-InputFormat` 及 `bash -lc`）后按语句与管道阶段分段校验，覆盖 PowerShell 常见写/删别名（含 `ren`/`rename`/`ri`/`rni`/`mi`/`cpi`/`clc`/`si`/`ni`）、跨管道下游写删动作（如 `Get-Item 'AGENTS.md' | Remove-Item -Force`）、外部写文件命令（`curl -o`/`-so`/`-s -oFILE`、`wget -O`/`-qOFILE`、`iwr -OutFile`、`dd of=`）、`.NET` 文件写入、变量/拼接路径写删与动态 `& $cmd` / `& (...)` 调用运算符；动态变量重定向（除未重赋值、无 `..` 穿越且不命中受保护名的 `$env:TEMP`/`$TMPDIR`/`/tmp/` 外）按 Fail-Closed 拦截，同时继续忽略 `2>&1`、`2>$null`、引号内 `>` 与关键字（如 `Get-Content AGENTS.md | Select-String "Set-Content"`）及静态非受保护临时文件的只读命令。本层旨在防 AI 惯性/顺手绕过，**不承诺防住图灵完备 Shell 中的任意恶意混淆对抗**；高安全隔离请配合 OS 权限/容器或将 `pwsh`/`bash` 加入 `denyTools`。
- **防泄密扫描（LR-05）**：扫描证据/日志/备份目录，高危凭据默认 `BLOCK`（输出自动打码），个人路径与内网 IP 默认 `WARN`。扫描因符号链接、超大文件、二进制、不可读文件/目录或特殊文件而跳过任何内容时（`skippedFiles > 0`），按 fail-closed 返回 `BLOCK` 并附 `reason` / `skipDetails`，不会静默 PASS；配置中的 `ignorePaths` 属于显式排除项，单独计入 `ignoredFiles`。
- **汇报要素提醒（LR-04 / LR-08）**：默认降级为 `WARN` 提醒（仅在显式配置 `action: "block"` 时阻断）。
- **豁免台账（LR-06）与规则防截断（MEMORY-GUARD）**：按需启用，适合重流程项目。
- **语义终审提示词（`hardgate_semantic_prompt`）**：机械层通过后生成与主控上下文隔离的只读终审指令，支持 `audience: "plain"` 输出面向非程序员的大白话盲审版本。

## 规则配置优先级

1. 优先读取目标仓库根目录的 `.dsh-gates.json`（完整 Schema 见 `schemas/gates.schema.json`）。
2. 若不存在，回退解析仓库根目录 `AGENTS.md` 中的 `<!-- dsh-hardgate:start --> ... <!-- dsh-hardgate:end -->`（或 ```` ```json dsh-hardgate ```` 代码块）。
3. 若两者都不存在，自动启用内置安全默认规则。

仓库级配置（`.dsh-gates.json` 或 `AGENTS.md` 内嵌块）**只能收紧、不能削弱**内置安全基线：`secrets.action` 必须为 `block`、`secrets.enabled` / 各项检测与 `maxFileBytes` 不得放宽、`ignorePaths` 不得新增；默认基线数组只能追加、不能清空或用子集替换，且不得含空白项——包括 `secrets.scanDirs` / `patterns`、`roles.lead.denyTools` / `denyCommands`、`phraseLinter.absoluteClaims` 与 `apologyCheck` 的 `triggers` / `requiredFields`、`fileGuard.protectedPaths`（v0.3.0 默认必保基线为 `AGENTS.md`、`cordis.patch.yml`、`.git`、`.dsh/audit.jsonl`；`package.json` 等可按需显式追加） / `immutablePaths` / `approvablePaths`（默认仅 `AGENTS.md`）、`antiFakeGreen.testFilePatterns`、`memoryGuard.files`、`semanticReview.checklist`。`fileGuard` / `antiFakeGreen` / `waivers` / `phraseLinter` / `memoryGuard` / `semanticReview` / `acceptance` 的安全开关不得关闭，且 `approvablePaths` 不得把 `immutablePaths` 变为可审批，`memoryGuard` 上限不得比默认宽松；`waivers.ledgerPath` 与 `acceptance.filePath` 不得偏离默认路径，防止重定向绕过默认台账或外部验收契约。`nonCredentialAction: "block"`、`humanApproval: "deny"`、`phraseLinter.action` / `memoryGuard.action: "block"`、`waivers.requireLedgerFile: true`、追加扫描目录/pattern/角色限制或更严格上限等合法收紧允许。削弱配置会产生明确的校验错误，且整份配置不被采用、回落安全内置默认。

**旧配置兼容迁移（v0.2.0 → v0.3.0）**：新版 `init` 生成的配置带 `"configVersion": 2`。为兼容 v0.2.0 已生成的配置，loader 仅对形状可确认为旧版产物的配置执行迁移：`version` 为 `"1.0"`、不带 `configVersion`，且 `fileGuard.protectedPaths` / `approvablePaths` / `immutablePaths` 均完整包含当前必保基线、`protectedPaths` 与 `approvablePaths` 又都不含 `package.json`；满足时标记 `configVersion: 2`，保留旧配置已有的额外保护与用户追加的收紧字段，**不再补回 `package.json` 保护**（v0.3.0 默认放行发版链路）。新版配置缺少任一必保基线、非旧版形状的缺项或包含其他削弱项时仍报错并回落安全默认，不做“见缺项就补”的宽放行；显式把 `package.json` 等加入 `protectedPaths` / `approvablePaths` 属于合法收紧。

**Schema 与运行时校验边界**：`schemas/gates.schema.json` 仅作为编辑器辅助与结构/收紧约束参考，与 loader 运行时校验**并非完全等价**（例如个别空白/非法模式、未知字段、非整数或 `acceptance.items` 回退字段的接受范围可能不同；v0.3.0 已将 Schema 的 `fileGuard` 默认值与运行时默认最小集对齐，但两者仍非完全等价）；最终配置是否被接受、合并后实际生效的值，一律以 `loadGateConfig` / `validateGateConfig` 的运行时结果为准。

## 运行本仓库自测

当前 `v0.3.2` 包含 **124 项自动化测试**（涵盖核心门禁规则、Cordis 4.2 双子 fiber 注入/卸载、`/api/hardgate/session-mode` 路由安全校验、前端按钮模拟渲染冒烟、自定义验收契约与 `--plain` CLI 端到端测试、`doctor` / `acceptance init` / `check-pack` / `init --ci`、CI 防篡改与聚合 required check，以及 `v0.2.2`/`v0.2.3` 权限预设硬阻断、哈希链与消除误报回归测试、LR-05 skip fail-closed、`scanDirs` 回落行为夹具与配置只能收紧回归测试、Schema 默认与运行时代表性收紧规则校验、v0.2.0 旧配置形状受限迁移与 check-pack 实际 tag 核对行为、DSH 0.3.0-rc.5 own-scope 工具的 guard 兜底、回滚、按会话释放与状态诚实探测回归测试、跨工作区/外部 Git worktree/全局 `AGENTS.md` 保护（含清理外部临时 worktree 不误报 `TAMPER_DETECTED`）、Shell 只读防误杀与危险写法 Fail-Closed（含 `ren`、跨管道删改、组合短选项）、普通审批档回退原生审批、完全权限确认卡与有限超时/提前取消 Fail-Closed + 3 分钟放行令牌、L0 发版命令放行、`scripts.*` 结构化防改写保护、`terminal_send` / 已识别代码执行工具无条件 Fail-Closed 拦截、DSH `0.4.0-rc.1` 预防性兼容回归测试（`scoped_repl`/`repl`/`execute_code` 拦截与 Cordis 0.4.0 严格 `EventOptions` / 服务键契约），以及 `protectedContracts`/`protectedExclude` 可选契约保护、`.dsh-gates.json` 条件自保护与变更版图客观摘要回归测试）：

```bash
npm test
npm run gate
npm run pack-check
```

## 许可证与 deClauded

本项目采用 [MIT + NO CLAUDE License（MITNC-1.0）](LICENSE)：在 MIT 条款基础上，明确排除 Anthropic, PBC 及其关联方对项目内容的使用、训练、评测等权利（详见 [LICENSE](LICENSE) 第 2 节）。本项目符合 deClauded 的 **Bans Anthropic** 条件，并在 README 顶部展示其徽章。
