# `dsh-hardgate`（DSH 硬门禁管理员）架构设计稿 v0.3

> **项目定位**：面向 DeepSeek Harness（DSH `0.3.0-rc.4+` / Cordis `4.2+`）生态的零依赖通用“空白壳”工程治理与硬门禁插件。插件本身不写死项目业务规则，通过读取目标仓库的 `.dsh-gates.json` 或 `AGENTS.md` 门禁块，在**多智能体团队（`team`）**与**单点对话（`solo`）**中提供 0 Token 机械硬门禁与无状态语义终审模板。

## 一、从 v0.2 到 v0.3 的核心架构修订

基于 DSH `0.3.0-rc.4` 实测插件契约与《[设计评审报告 v0.2](docs/design-review-v0.2.md)》，v0.3 做出以下关键定型：

1. **零外部依赖原生 ESM 架构**：运行在 Node `>= 22` 原生 ESM（`lib/*.js`），不引入 `@deepseek-ai/*` 直接依赖，不导出 `schemastery` schema，避免 profile 外路径解析崩溃；单测使用 Node 原生 `node --test`。
2. **LR-01 切换到 DSH 实证原生能力**：通过 `Symbol.for('cordis.root')` 跨作用域订阅 `agent/created`，对命中受限角色的会话直接调用 `actx.tools.restrict({ deny })` 从工具视图层彻底隐藏禁调工具，并绑定 `actx.effect(() => lift)` 自动随会话释放；失败即时重试一次，仍失败则标记 `restrictBroken`（fail-closed）。
3. **可选钩子诚实降级（遵守 LR-07 反假绿）**：对未在全宿主版本证实的 `tools/pre-execute` / `tools/result` 事件采用运行时能力探测，支持则挂接命令级/输出级检查，不支持则在 `hardgate_status` 如实上报，绝不伪装“已生效”。
4. **工具 + CLI 双通道机械闭环**：既通过 `ctx.tools.register` 向模型暴露 `hardgate_*` 工具，也提供独立 CLI `bin/dsh-hardgate.mjs`（可挂入 `npm run gate` / CI / pre-commit），保证汇报文本（LR-04/08）、密钥目录（LR-05）、豁免台账（LR-06）与测试假绿（LR-07）在任何环境下都能 100% 机械校验并落盘脱敏 `gate-report.json`。

## 二、规则映射矩阵（`LR-01 ~ LR-08`）

| 门禁编号 | 治理目标 | 执行层级 | 落地载体 | 核心机制 |
| :--- | :--- | :--- | :--- | :--- |
| **LR-01** | 角色边界防越权 | 机械层（0 Token） | `agent/created` + `actx.tools.restrict` + `role-guard.js` | 按会话角色计算 `denyTools` 直接从会话视野遮断；支持命令链拆分（`&&`/`\|`/`;`/`npx`/`git -C`）与白名单优先模式 |
| **LR-04 / LR-08** | 反绝对化 & 防空口滑跪 | 机械层（0 Token） | `phrase-linter.js` + `hardgate_check_text` + `gate-verify` | 扫描文本/报告（自动跳过代码块），命中“全仓清零/零明文/全部通过/我的问题/抱歉”时强制校验六要素/四要素，缺项 `BLOCK` |
| **LR-05** | 证据与备份防泄密 | 机械层（0 Token） | `secret-scanner.js` + `hardgate_scan_secrets` + `gate-verify` | 递归扫描指定目录，匹配 `sk-`、`nt_`、`channelSecrets`、`Bearer`、内网 IP、本机个人路径；支持 `ignorePaths` 与示例豁免；报告强制打码防二次泄密 |
| **LR-06** | 豁免闭环 & 防静默继承 | 机械层（0 Token） | `waiver-guard.js` + `hardgate_check_waivers` + `gate-verify` | 校验 `waivers.json` 的 `id`、`rule`、`owner`、`reason`、`expiresAt` 与 `version`；过期、缺责任人或跨版本静默继承一律 `BLOCK` |
| **LR-07** | 反假绿 & 防吞错 | 机械层（0 Token） | `fake-green.js` + `gate-verify` | 校验真实 exit code、检测日志中的 `ENOBUFS`/吞错与 `skip/warn`、分析 `git diff` 识别测试断言净删除/弱化与新增 `.skip` |
| **LR-02 / LR-03** | 产品/UI/README 与外审实质复核 | 语义层（隔离只读子代理） | `semantic-prompt.js` + `hardgate_semantic_prompt` | 仅在机械层全绿后生成无状态隔离审验指令，明确禁止沿用 Lead 历史辩解，要求独立复跑与实证核对 |

## 三、定稿目录结构

```text
dsh-hardgate/
├── package.json                  # DSH 插件清单（type: module, dsh.bundle.patch, bin）
├── cordis.patch.yml              # DSH bundle 插入补丁（声明 inject: ['tools']）
├── README.md                     # 面向用户的安装与使用说明（遵循 LR-02）
├── dsh_hardgate_v0_2.md          # 初稿留档
├── dsh_hardgate_v0_3.md          # 本定稿文档
├── docs/
│   └── design-review-v0.2.md     # v0.2 工程评审报告
├── schemas/
│   └── gates.schema.json         # .dsh-gates.json 规范 Schema
├── bin/
│   └── dsh-hardgate.mjs          # 独立 CLI（verify / scan-secrets / check-text / check-waivers / check-diff / init）
├── lib/
│   ├── index.js                  # Cordis 插件入口（apply / root agent/created / tools.register / dispose）
│   ├── event-ctx.js              # Cordis 4.2 跨作用域 root 事件订阅与 fail-closed 诊断
│   ├── loader/
│   │   ├── config-loader.js      # .dsh-gates.json 优先 + AGENTS.md 回退 + Schema 校验
│   │   └── role-resolver.js      # solo/team 与 lead/coder/tester/reviewer 角色解析
│   ├── guards/
│   │   ├── role-guard.js         # LR-01：工具遮断列表 + 规范化命令链拦截
│   │   ├── secret-scanner.js     # LR-05：递归密钥/路径扫描 + 脱敏输出
│   │   ├── phrase-linter.js      # LR-04 & LR-08：高危词与要素结构校验
│   │   ├── waiver-guard.js       # LR-06：豁免台账到期与防跨版本继承
│   │   └── fake-green.js         # LR-07：退出码、吞错、skip 与测试断言删改检测
│   ├── tools/
│   │   └── gate-verify.js        # 统一机械体检引擎，输出 gate-report.json
│   └── reviewer/
│       └── semantic-prompt.js    # Phase 3 无状态只读审验子代理 Prompt 构造器
└── test/
    ├── config-loader.test.mjs
    ├── role-guard.test.mjs
    ├── secret-scanner.test.mjs
    ├── phrase-linter.test.mjs
    ├── waiver-guard.test.mjs
    ├── fake-green.test.mjs
    ├── gate-verify.test.mjs
    └── plugin-integration.test.mjs
```

## 四、配置加载与模式契约

- **优先级**：`<projectRoot>/.dsh-gates.json` → `<projectRoot>/AGENTS.md` 中的 `<!-- dsh-hardgate:start --> ... <!-- dsh-hardgate:end -->`（或 ```` ```json dsh-hardgate ```` 代码块）→ 内置安全默认配置。
- **双模行为**：
  - `mode: "team"`：开启全量机械门禁，包括 `agent/created` 时对 `lead` 会话执行 `actx.tools.restrict`。
  - `mode: "solo"`：自动关闭 LR-01 角色工具遮断，保留 LR-04/05/06/07/08 校验。

## 五、DSH 暴露工具清单

- `hardgate_status`：查看当前配置来源、运行模式、root 监听绑定状态、`restrict` 生效/失败计数与可选钩子支持度。
- `hardgate_verify`：运行全量机械门禁并可选落盘 `gate-report.json`。
- `hardgate_scan_secrets`：定向扫描目录或文本中的密钥、凭据、内网 IP 与个人路径（结果自动打码）。
- `hardgate_check_text`：校验一段汇报文本或 Markdown 文件是否触发 LR-04 / LR-08 缺项。
- `hardgate_check_waivers`：校验 `waivers.json` 是否存在过期、缺责任人或跨版本静默继承。
- `hardgate_semantic_prompt`：在机械层通过后，生成 LR-02 / LR-03 无状态只读审验子代理的隔离提示词。
