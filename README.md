# dsh-hardgate

面向 DeepSeek Harness（DSH `0.3.0-rc.4+`）的零依赖工程治理与硬门禁插件。

它本身不写死任何项目业务逻辑，而是读取你仓库里的 `.dsh-gates.json`（或 `AGENTS.md` 中的规则块），在多智能体协作和日常发版前自动守住红线：防止主控越权写代码、防止证据目录夹带密钥或本机路径、防止豁免项过期后静默继承、防止测试删断言造“假绿”，以及防止空口汇报与空口道歉。

## 核心能力

- **团队角色边界硬隔离（LR-01）**：在 DSH 创建新会话时，自动识别主控（Lead）与子代理，直接通过 DSH 原生 `tools.restrict` 隐藏主控不应调用的写文件/执行工具；同时支持命令链拆解检查。
- **防泄密递归扫描（LR-05）**：扫描证据目录、日志和备份目录中的 `sk-`、`nt_`、`channelSecrets`、`Bearer`、内网 IP 与本机个人路径，输出报告强制打码避免二次泄密。
- **汇报与复盘要素校验（LR-04 / LR-08）**：当报告中出现“全仓清零”“全部通过”“我的问题/抱歉”等高危表述时，自动检查是否附带必需的核查范围与改进证据字段。
- **豁免台账闭环（LR-06）**：校验 `docs/waivers.json` 是否缺少责任人、缺少理由、已过期或跨版本静默继承。
- **反假绿与防吞错（LR-07）**：校验子进程真实退出码、`ENOBUFS` 等吞错特征、跳过的测试用例，以及 `git diff` 中净删除或注释掉测试断言的行为。
- **语义终审隔离模板（LR-02 / LR-03）**：机械层全部通过后，生成与主控上下文隔离的只读终审提示词，用于核对 README 可读性、真实 UI 体验与外审副本质量。

## 快速开始

### 1. 作为独立 CLI 使用（零依赖，Node >= 22）

```bash
# 在目标仓库生成默认 .dsh-gates.json
node bin/dsh-hardgate.mjs init --root /path/to/your-repo

# 运行全量机械门禁并输出 gate-report.json
node bin/dsh-hardgate.mjs verify --root /path/to/your-repo --out gate-report.json

# 单独检查密钥、汇报文本、豁免台账或 git diff
node bin/dsh-hardgate.mjs scan-secrets --root /path/to/your-repo --dirs release-evidence-1.0,logs
node bin/dsh-hardgate.mjs check-text docs/release-report.md --root /path/to/your-repo
node bin/dsh-hardgate.mjs check-waivers --root /path/to/your-repo
node bin/dsh-hardgate.mjs check-diff --root /path/to/your-repo
```

退出码约定：`0` 表示通过（`PASS` / `WARN`），`2` 表示门禁阻断（`BLOCK`），可直接接入 `npm run gate` 或 CI。

### 2. 作为 DSH 插件安装使用

本包零外部依赖，直接提供标准 `cordis.patch.yml`（含 `inject: ['tools']`）与 `package.json` 的 `dsh.bundle.patch` 声明：

1. 在你的 DSH profile 的 `package.json` 中加入本地依赖 `"dsh-hardgate": "file:D:/dsh_hardgate"`，并将 `"dsh-hardgate"` 加入 `dsh.profile.bundles`（使 DSH 加载包内 `cordis.patch.yml` 的插入行）；在 `node_modules` 下创建指向本目录的 Junction（或执行依赖安装）。
2. 在 profile 的 `cordis.patch.yml` 顶层按 `id: hardgate` 整块覆盖 `config`（不写 `inject`，沿用包内补丁声明）：

```yaml
- id: hardgate
  name: dsh-hardgate
  config:
    projectRoot: 'D:/your-project'
    mode: 'solo'  # 单对话默认 solo；需要主控/子代理分工隔离时改为 'team'
    subagentIdPattern: '^(worker|coder|tester|reviewer|subagent)[-_]'
    enableOptionalHooks: true
    reportPath: ''
```

3. 重启 DSH Host 后，在对话中调用 `hardgate_status`，确认 `agent/created 监听=root`、`restrictBroken=false`、`可选 pre-execute 钩子=root` 即表示双层隔离已就绪。

> **DSH `0.3.0-rc.4` 双层隔离说明**：DSH 原生 `actx.tools.restrict` 负责隐藏全局继承的写入工具（`write`、`edit`、`apply_patch`），但不会遮蔽由其他插件直接注册在会话 `own layer` 的工具（如作业板的 `sh_write`、`sh_run`）。保持 `enableOptionalHooks: true` 即可通过 `tools/pre-execute` waterfall 在执行前统一拦截 `own layer` 禁调工具及 `pwsh` 禁令（如 `npm test`、`node --test`），同时正常放行 `git status` / `git diff` 等只读命令和本地子代理。
>
> **安全边界说明**：`team` 模式下主控默认保留 `pwsh` 用于只读检查（`git status` / `git diff` 等），`pre-execute` 通过命令黑名单与 `FILE-GUARD` 拦住常见写/改/删命令，但它不是操作系统级进程沙箱；如需对主控彻底禁用终端，可在 `.dsh-gates.json` 中把 `pwsh` 加入 `roles.lead.denyTools`。
>
> **人类弹窗审批说明（两档 FILE-GUARD）**：`.git`、`cordis.patch.yml`、`.dsh/audit.jsonl` 属于永不放开的硬底线（始终 `deny`）；`.dsh-gates.json`、`AGENTS.md`、`docs/waivers.json` 在主对话通过 `write`/`edit`/`apply_patch` 修改时默认触发 DSH 原生一次性审批弹窗（`ask`，仅“允许一次 / 拒绝”，无“始终允许”），批准后自动记入 `.dsh/audit.jsonl` 并在体检报告中标注 `HUMAN_OVERRIDE ×N`；本地子代理修改规则文件始终 `deny` 并提示交回主对话向用户申请。

### DSH 内置工具一览

- `hardgate_status`：查看当前模式、配置来源、监听绑定状态与隔离计数。
- `hardgate_verify`：运行全量机械门禁并可选落盘 `gate-report.json`。
- `hardgate_scan_secrets`：定向扫描目录或文本中的敏感凭据与个人路径。
- `hardgate_check_text`：检查汇报或复盘文本是否缺要素。
- `hardgate_check_waivers`：检查豁免台账是否过期或跨版本继承。
- `hardgate_semantic_prompt`：机械层通过后生成无状态只读终审指令。

## 规则配置优先级

1. 优先读取目标仓库根目录的 `.dsh-gates.json`（完整 Schema 见 `schemas/gates.schema.json`）。
2. 若不存在，则回退解析仓库根目录 `AGENTS.md` 中的 `<!-- dsh-hardgate:start --> ... <!-- dsh-hardgate:end -->`（或 ```` ```json dsh-hardgate ```` 代码块）。
3. 若两者都不存在，自动启用内置安全默认规则。

## 运行本仓库自测

```bash
npm test
npm run gate
```
