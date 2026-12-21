# dsh-hardgate（铁走廊 / Iron Corridor）

[![declauded](https://raw.githubusercontent.com/delip/declauded/main/declauded.svg)](https://github.com/delip/declauded)

> **给不会编程的人用的 AI 监工：AI 说做完了，它替你验收是不是真做完了。**
> 一句话原则：**不让 AI 自己给自己判卷，也不让它改卷子的评分标准。**

不会写代码的人用 AI 搭产品时，最难辨别的是 AI 一句“全部通过”——它可能为了过关偷偷删掉了检查项，或者顺手改了你的规则文件。`dsh-hardgate` 是零外部依赖的本地机械监工（目前提供独立 CLI 与 DeepSeek Harness `0.3.0-rc.4+` 插件两种用法），用客观证据替你盯住结果。

## 它主要替你守住 3 件事

1. **不让 AI 改评分标准（规则自保护 + 人类一次性确认）**
   - 硬底线文件（`.git`、`cordis.patch.yml`、`.dsh/audit.jsonl`）：始终拦截，不弹窗。
   - 规则文件（`.dsh-gates.json`、`AGENTS.md`、`docs/waivers.json`）：AI 想改时你不用自己打开 TXT 手改；主对话会触发宿主原生一次性审批弹窗（仅“允许一次 / 拒绝”，无“始终允许”）。点允许后自动记入 `.dsh/audit.jsonl`，体检报告会标出 `HUMAN_OVERRIDE ×N`。
   - 外部绕过篡改：插件启动时记录受保护文件 SHA-256 基线，运行中若被偷偷改动直接报 `TAMPER_DETECTED`。
2. **不让 AI 删测试“造假绿”（反假绿）**
   - 启动时锁定 `sessionBaseSha` 作为比对基准，防止 AI “先 `git commit` 洗白”。
   - 检查测试文件是否净删断言、注释断言、或新增 `.skip` / `.only` / `xit` / `it.todo` 等跳过标记（支持中文文件名、`--no-renames` 与未跟踪测试文件）。
   - 非 git 仓或基准引用无效时直接判 `BLOCK`，绝不静默放行。
3. **给你看懂的大白话结论**
   - 体检工具（`hardgate_verify`）会直接吐出通俗中文结论（如*“AI 嘴上说做完了，但它在某文件里删掉了原有检查项，不能算通过”*），同时保留结构化字段、SHA 基准与审计记录方便核对。

> **能力说明**：零散的防泄密、TDD Guard、git hook 工具一直存在；本项目的定位是把“防改规则 + 防删断言 + 证据绑定 SHA + 人类一次性确认 + 大白话验收”打包成一个开箱即用的闭环。内核零外部依赖且不 import `@deepseek-ai/*`，DSH 只是第一个接入宿主。

## 快速开始

### 1. 独立 CLI（零依赖，Node >= 22）

```bash
# 在目标仓库生成默认 .dsh-gates.json
node bin/dsh-hardgate.mjs init --root /path/to/your-repo

# 运行全量机械监工检查
node bin/dsh-hardgate.mjs verify --root /path/to/your-repo

# 单独检查密钥、汇报文本、豁免台账或 git diff
node bin/dsh-hardgate.mjs scan-secrets --root /path/to/your-repo --dirs release-evidence-1.0,logs
node bin/dsh-hardgate.mjs check-text docs/release-report.md --root /path/to/your-repo
node bin/dsh-hardgate.mjs check-waivers --root /path/to/your-repo
node bin/dsh-hardgate.mjs check-diff --root /path/to/your-repo
```

退出码约定：`0` 表示通过（`PASS` / `WARN`），`2` 表示阻断（`BLOCK`）。

### 2. 作为 DSH 插件安装（`0.3.0-rc.4+`）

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

3. 重启 DSH Host 后调用 `hardgate_status`，确认 `agent/created 监听=root`、`restrictBroken=false`、`可选 pre-execute 钩子=root`、`sessionBaseSha` 已锁定即表示就绪。

### 3. 单会话动态切换（`/hardgate` 斜杠命令，仅人类可调用）

全局默认保持 `solo`，日常聊天与轻活不受影响；某一个对话需要多代理分工时，直接在该对话输入框敲：

- `/hardgate team`：仅将**当前对话**切换为 `team` 模式并禁用主控写文件与跑测工具，其他并发对话不受影响。
- `/hardgate status`：查看当前对话模式、全局默认模式与 `sessionBaseSha`。
- `/hardgate solo`：仅恢复**当前对话**为 `solo` 模式，反假绿、规则自保护与原生审批弹窗依然生效。

## 进阶与可选模块（默认低打扰）

- **团队角色边界（LR-01）**：仅在 `mode: 'team'` 下生效，通过 `actx.tools.restrict` 隐藏主控的写入工具；命令拆解采用引号感知分段作为最后兜底（`team` 模式下主控默认保留 `pwsh` 供只读检查，但不是操作系统级进程沙箱；如需彻底禁用终端，可把 `pwsh` 加入 `roles.lead.denyTools`）。
- **防泄密扫描（LR-05）**：扫描证据/日志/备份目录，高危凭据默认 `BLOCK`（输出自动打码），个人路径与内网 IP 默认 `WARN`。
- **汇报要素提醒（LR-04 / LR-08）**：默认降级为 `WARN` 提醒（仅在显式配置 `action: "block"` 时阻断）。
- **豁免台账（LR-06）与规则防截断（MEMORY-GUARD）**：按需启用，适合重流程项目。
- **语义终审提示词（`hardgate_semantic_prompt`）**：机械层通过后生成与主控上下文隔离的只读终审指令。

## 规则配置优先级

1. 优先读取目标仓库根目录的 `.dsh-gates.json`（完整 Schema 见 `schemas/gates.schema.json`）。
2. 若不存在，回退解析仓库根目录 `AGENTS.md` 中的 `<!-- dsh-hardgate:start --> ... <!-- dsh-hardgate:end -->`（或 ```` ```json dsh-hardgate ```` 代码块）。
3. 若两者都不存在，自动启用内置安全默认规则。

## 运行本仓库自测

```bash
npm test
npm run gate
```

## 许可证与 deClauded

本项目采用 [MIT + NO CLAUDE License（MITNC-1.0）](LICENSE)：在 MIT 条款基础上，明确排除 Anthropic, PBC 及其关联方对项目内容的使用、训练、评测等权利（详见 [LICENSE](LICENSE) 第 2 节）。本项目符合 deClauded 的 **Bans Anthropic** 条件，并在 README 顶部展示其徽章。
