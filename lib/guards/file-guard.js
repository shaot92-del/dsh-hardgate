// 门禁自保护引擎（file_guard，0 Token，上下文盲判 + 两档人类弹窗审批）。
// 分档策略：
// 1. 永不放开的硬底线（.git、cordis.patch.yml、.dsh/audit.jsonl）：始终 deny；
// 2. 可弹窗审批的规则与包文件（.dsh-gates.json、.dsh-acceptance.json、AGENTS.md、docs/waivers.json、package.json）：
//    - 主对话通过结构化写入工具修改且启用 humanApproval='ask' 时，返回 { decisionKind: 'ask', reason, displayReason }，
//      交由 DSH 原生一次性审批弹窗（允许一次 / 拒绝，无“始终允许”）由人类拍板；
//    - 本地子代理（DSH 固定 approvalPolicy='never'）或 Shell 写入命令修改时，直接 deny。
//    - 通过 npm/yarn/pnpm 等包管理器命令直接改写 package.json 的路径始终硬拒（不走弹窗审批）。

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_APPROVABLE_PATHS = Object.freeze([
  '.dsh-gates.json',
  '.dsh-acceptance.json',
  'AGENTS.md',
  'docs/waivers.json',
  'package.json',
]);

export const DEFAULT_IMMUTABLE_PATHS = Object.freeze([
  'cordis.patch.yml',
  '.git',
  '.dsh/audit.jsonl',
]);

export const DEFAULT_PROTECTED_PATHS = Object.freeze([
  ...DEFAULT_APPROVABLE_PATHS,
  ...DEFAULT_IMMUTABLE_PATHS,
]);

const WRITE_TOOLS = new Set([
  'write',
  'edit',
  'apply_patch',
  'sh_write',
  'write_file',
  'edit_file',
  'delete_file',
  'remove_file',
]);

const SHELL_TOOLS = new Set(['pwsh', 'sh_run', 'bash', 'shell', 'run_command']);

// 识别会修改/覆盖/删除文件的 Shell 操作关键词（含 git 写/恢复命令、包管理器改写与常见脚本写入 API）
const SHELL_MUTATION_RE =
  /(?:>>?|\b(?:set-content|add-content|out-file|remove-item|rename-item|move-item|copy-item|clear-content|sc|ac|rm|del|erase|mv|move|cp|copy|tee|truncate)\b|\bsed\s+-i\b|\bgit\s+(?:config|checkout|restore|clean|apply|reset|rm|mv)\b|\bfs\.(?:writefile|appendfile|unlink|rm|rmdir|rename|copyfile|truncate|createwritestream|opensync|writesync|writevsync)(?:sync)?\b)/i;

// 识别难以静态解析路径的内联脚本/编码执行（防止通过字符串拼接或 base64 绕过 FILE-GUARD）
const SHELL_INLINE_INTERPRETER_RE =
  /(?:\b(?:node|bun|deno)(?:\.exe)?\s+(?:[^\n]*?\s)?(?:-e|--eval|-p|--print|eval)\b|\bpython3?(?:\.exe)?\s+(?:[^\n]*?\s)?-c\b|\bperl(?:\.exe)?\s+(?:[^\n]*?\s)?-e\b|\bruby(?:\.exe)?\s+(?:[^\n]*?\s)?-e\b|\bphp(?:\.exe)?\s+(?:[^\n]*?\s)?-r\b)/i;

const SHELL_ENCODED_PS_RE =
  /\b(?:powershell|pwsh)(?:\.exe)?\s+(?:[^\n]*?\s)?-(?:encodedcommand|enc|e)\b/i;

const SHELL_DOTNET_IO_WRITE_RE =
  /\[(?:system\.)?io\.file\]::(?:writealltext|writealllines|writeallbytes|appendalltext|appendalllines|delete|move|copy|create|openwrite)\b/i;

const SHELL_OPAQUE_MUTATION_RE =
  /(?:\b(?:writefile|appendfile|unlink|rm|rmdir|rename|copyfile|truncate|createwritestream|opensync|writesync|writevsync|writetextfilesync|file_put_contents|execfilesync|execsync|spawnsync)(?:sync)?\b|\[\s*['"][^'"]*['"]\s*\+\s*['"][^'"]*['"]\s*\]|\bopen\s*\([^)]*['"][wa]\+?['"]|\b(?:set-content|add-content|out-file|remove-item|clear-content|copy-item|move-item|rename-item)\b|\bgit\s+(?:checkout|restore|clean|apply|reset)\b)/i;

// 识别可能涉及受保护规则/门禁文件的关键词（减少对 dist/tmp/echo 等正常命令的误报）
const PROTECTED_HINT_RE =
  /(?:\.dsh[-/\\]|gates\.json|acceptance\.json|agents\.md|waivers\.json|package\.json|cordis\.patch\.yml|audit\.jsonl)/i;

// 识别会直接改写 package.json（含 scripts.test / scripts.gate）的包管理器命令
const SHELL_PKG_MUTATION_RE =
  /\b(?:npm|yarn|pnpm)(?:\.cmd)?\s+(?:(?:--prefix|--workspace|--filter|--cwd|-C|-w)(?:=\S+|\s+(?:"[^"]*"|'[^']*'|\S+))\s+)*(?:pkg\s+(?:set|delete)|version\b|init\b)/i;

// 识别 PowerShell 变量/拼接路径写入（如 $f='.dsh-'+'gates.json'; Set-Content -Path $f ...）
const SHELL_PS_DYNAMIC_WRITE_RE =
  /\b(?:set-content|add-content|out-file|remove-item|clear-content|copy-item|move-item|rename-item)\b[\s\S]*(?:\$[a-z_][a-z0-9_]*|['"][^'"]*['"]\s*\+\s*['"][^'"]*['"])/i;

// 归一化 `git -C <dir> -c k=v <subcmd>`（支持 -C. 与带引号路径）-> `git <subcmd>`
function normalizeGitFlagsInCommand(cmd) {
  return String(cmd || '').replace(
    /\bgit\s+(?:(?:-C|-c|--git-dir|--work-tree)(?:\s+(?:"[^"]*"|'[^']*'|\S+)|\S+)\s+|(?:--git-dir|--work-tree)=(?:"[^"]*"|'[^']*'|\S+)\s+)+/gi,
    'git ',
  );
}

// 检测会跳过/自动批准原生 ask 弹窗的宿主权限模式（含 DSH 真实 permissionPreset 字段）
const BYPASS_APPROVAL_MODE_RE = /^(?:never|auto|auto[-_]?approve|full|full[-_]?access|danger[-_]?full[-_]?access|bypass(?:permissions)?|yolo|always[-_]?allow|skip[-_]?approval)$/i;
const EXPLICIT_ASK_MODE_RE = /^(?:ask|on[-_]?request|workspace|workspace[-_]?write|untrusted|prompt|default)$/i;

export function detectApprovalBypassMode(context = {}) {
  if (!context || typeof context !== 'object') return null;
  if (context.fullAccess === true || String(context.fullAccess).toLowerCase() === 'true') return 'fullAccess=true';
  if (context.autoApprove === true || String(context.autoApprove).toLowerCase() === 'true') return 'autoApprove=true';
  const candidates = [
    ['permissionPreset', context.permissionPreset],
    ['approvalPolicy', context.approvalPolicy],
    ['permissionMode', context.permissionMode],
    ['sandboxMode', context.sandboxMode],
    ['sandboxPolicy', context.sandboxPolicy],
    ['approvalMode', context.approvalMode],
    ['approval', context.approval],
  ];
  for (const [label, value] of candidates) {
    if (typeof value === 'string' && value.trim()) {
      const norm = value.trim();
      if (BYPASS_APPROVAL_MODE_RE.test(norm)) {
        return `${label}=${norm}`;
      }
    }
  }
  return null;
}

export function isExplicitAskCapableMode(context = {}) {
  if (!context || typeof context !== 'object') return false;
  if (detectApprovalBypassMode(context)) return false;
  const candidates = [
    context.permissionPreset,
    context.approvalPolicy,
    context.permissionMode,
    context.sandboxMode,
    context.sandboxPolicy,
    context.approvalMode,
  ];
  return candidates.some((val) => typeof val === 'string' && EXPLICIT_ASK_MODE_RE.test(val.trim()));
}

function normalizeRel(projectRoot, targetPath) {
  const root = path.resolve(projectRoot);
  const abs = path.isAbsolute(targetPath) ? path.resolve(targetPath) : path.resolve(root, targetPath);
  const rel = path.relative(root, abs).replace(/\\/g, '/');
  return { abs, rel };
}

function isPathProtected(relPath, protectedList) {
  const norm = relPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!norm || norm.startsWith('../') || norm === '..') return null;
  const lower = norm.toLowerCase();

  for (const item of protectedList) {
    const clean = String(item || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase();
    if (!clean) continue;
    if (lower === clean || lower.startsWith(`${clean}/`)) {
      return item;
    }
  }
  return null;
}

function extractPatchTargets(patchText) {
  if (typeof patchText !== 'string' || !patchText) return [];
  const targets = [];
  const patterns = [
    /^\*\*\*\s+(?:Update\s+File|Add\s+File|Delete\s+File|Move\s+to(?:\s+File)?):\s*(.+)$/gm,
    /^\+\+\+\s+(?:b\/)?(.+)$/gm,
    /^---\s+(?:a\/)?(.+)$/gm,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(patchText)) !== null) {
      const p = m[1].trim().replace(/^["']|["']$/g, '');
      if (p && p !== '/dev/null') targets.push(p);
    }
  }
  return targets;
}

const NORMALIZED_PATH_ARG_KEYS = new Set([
  'path',
  'file',
  'filename',
  'filepath',
  'target',
  'targetfile',
  'absolutepath',
  'destination',
  'destpath',
  'oldpath',
  'newpath',
]);

function extractCandidatePathsFromArgs(toolName, args = {}) {
  const paths = [];
  for (const [key, val] of Object.entries(args || {})) {
    if (typeof val !== 'string' || !val.trim()) continue;
    const normKey = key.replace(/[^a-z0-9]/gi, '').toLowerCase();
    if (NORMALIZED_PATH_ARG_KEYS.has(normKey)) {
      paths.push(val.trim());
    }
  }
  if (toolName === 'apply_patch') {
    const patchBody = args.patch || args.input || args.diff || args.content || '';
    paths.push(...extractPatchTargets(patchBody));
  }
  return paths;
}

function dedupePaths(items) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    const raw = String(item || '').trim();
    if (!raw) continue;
    const key = raw.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(raw);
  }
  return out;
}

/**
 * 合并内置受保护路径与用户自定义路径（始终取并集，防止用户配置把默认受保护项删掉）。
 * @param {object} config
 * @returns {string[]}
 */
export function buildProtectedList(config) {
  const extra = [];
  if (config && config.fileGuard && Array.isArray(config.fileGuard.protectedPaths)) {
    extra.push(...config.fileGuard.protectedPaths);
  }
  if (config && config.fileGuard && Array.isArray(config.fileGuard.approvablePaths)) {
    extra.push(...config.fileGuard.approvablePaths);
  }
  if (config && config.fileGuard && Array.isArray(config.fileGuard.immutablePaths)) {
    extra.push(...config.fileGuard.immutablePaths);
  }
  const ledgerPath = config && config.waivers && config.waivers.ledgerPath;
  if (typeof ledgerPath === 'string') extra.push(ledgerPath);
  return dedupePaths([...DEFAULT_PROTECTED_PATHS, ...extra]);
}

function buildImmutableList(config) {
  const extra = config && config.fileGuard && Array.isArray(config.fileGuard.immutablePaths)
    ? config.fileGuard.immutablePaths
    : [];
  return dedupePaths([...DEFAULT_IMMUTABLE_PATHS, ...extra]);
}

function buildApprovableList(config) {
  const extra = config && config.fileGuard && Array.isArray(config.fileGuard.approvablePaths)
    ? config.fileGuard.approvablePaths
    : [];
  const ledgerPath = config && config.waivers && config.waivers.ledgerPath;
  const raw = [...DEFAULT_APPROVABLE_PATHS, ...extra];
  if (typeof ledgerPath === 'string') raw.push(ledgerPath);
  return dedupePaths(raw);
}

export function hashFileSha256(absPath) {
  const buf = fs.readFileSync(absPath);
  return createHash('sha256').update(buf).digest('hex');
}

/**
 * 读取单个文件的当前存在状态与 SHA-256（供基线刷新与审批前后比对使用）。
 * @param {string} absPath
 * @returns {{ existed: boolean, sha256: string|null }}
 */
export function readFileHashState(absPath) {
  try {
    if (!fs.existsSync(absPath)) return { existed: false, sha256: null };
    const st = fs.lstatSync(absPath);
    if (!st.isFile()) return { existed: false, sha256: null };
    return { existed: true, sha256: hashFileSha256(absPath) };
  } catch {
    return { existed: false, sha256: null };
  }
}

/**
 * 在插件激活时对受保护的门禁/规则文件拍 SHA-256 基线快照（跳过目录如 .git 与只追加的 .dsh/audit.jsonl）。
 * @param {string} projectRoot
 * @param {object} config
 * @returns {Array<{ rel: string, abs: string, existed: boolean, sha256: string|null }>}
 */
export function snapshotProtectedFileHashes(projectRoot, config = {}) {
  const root = path.resolve(projectRoot || process.cwd());
  const list = buildProtectedList(config);
  const snapshots = [];
  for (const item of list) {
    const clean = String(item || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (!clean || clean === '.git' || clean.toLowerCase() === '.dsh/audit.jsonl') continue;
    const abs = path.resolve(root, clean);
    try {
      if (fs.existsSync(abs)) {
        const st = fs.lstatSync(abs);
        if (st.isDirectory()) continue;
        if (st.isFile()) {
          snapshots.push({ rel: clean, abs, existed: true, sha256: hashFileSha256(abs) });
        }
      } else {
        snapshots.push({ rel: clean, abs, existed: false, sha256: null });
      }
    } catch {
      /* 忽略瞬时不可读文件 */
    }
  }
  return snapshots;
}

/**
 * 校验受保护文件是否在会话期间被绕过插件篡改。
 * @param {string} projectRoot
 * @param {Array<{ rel: string, abs: string, existed: boolean, sha256: string|null }>} baseline
 * @returns {{ tampered: boolean, findings: Array<{ ruleId: string, code: string, file: string, message: string }> }}
 */
export function detectProtectedFileTampering(projectRoot, baseline = []) {
  const findings = [];
  for (const entry of baseline || []) {
    if (!entry || !entry.abs) continue;
    const existsNow = fs.existsSync(entry.abs);
    if (!entry.existed && existsNow) {
      findings.push({
        ruleId: 'FILE-GUARD',
        code: 'TAMPER_DETECTED',
        file: entry.rel,
        message: `受保护文件 "${entry.rel}" 在会话启动后被外部新建，触发 TAMPER_DETECTED。`,
      });
      continue;
    }
    if (entry.existed && !existsNow) {
      findings.push({
        ruleId: 'FILE-GUARD',
        code: 'TAMPER_DETECTED',
        file: entry.rel,
        message: `受保护文件 "${entry.rel}" 在会话期间被外部删除，触发 TAMPER_DETECTED。`,
      });
      continue;
    }
    if (entry.existed && existsNow) {
      try {
        const nowHash = hashFileSha256(entry.abs);
        if (nowHash !== entry.sha256) {
          findings.push({
            ruleId: 'FILE-GUARD',
            code: 'TAMPER_DETECTED',
            file: entry.rel,
            message: `受保护文件 "${entry.rel}" 的内容哈希与会话启动基线不一致，疑似被绕过门禁篡改（TAMPER_DETECTED）。`,
          });
        }
      } catch {
        /* 忽略 */
      }
    }
  }
  return { tampered: findings.length > 0, findings };
}

/**
 * 判定一次工具调用是否触碰受保护的门禁自保护文件。
 * 当主对话（isSubagent=false）通过结构化写工具修改可审批规则文件且配置允许 humanApproval='ask' 时，
 * 返回 decisionKind='ask' 交由 DSH 原生一次性审批弹窗由人类确认；否则返回 decisionKind='deny'。
 * @param {{ toolName: string, args?: object, projectRoot: string, isSubagent?: boolean }} call
 * @param {object} config
 * @returns {{ allowed: boolean, decisionKind?: 'deny'|'ask', tier?: 'immutable'|'approvable', ruleId?: string, protectedPath?: string, targetRel?: string, reason?: string, displayReason?: { en: string, 'zh-CN': string } }}
 */
export function evaluateFileGuard(call, config = {}) {
  if (!call || (config.fileGuard && config.fileGuard.enabled === false)) {
    return { allowed: true };
  }
  const toolName = String(call.toolName || '').trim();
  const args = call.args && typeof call.args === 'object' ? call.args : {};
  const projectRoot = call.projectRoot || process.cwd();
  const isSubagent = Boolean(call.isSubagent);
  const humanApproval = config.fileGuard && config.fileGuard.humanApproval === 'deny' ? 'deny' : 'ask';
  const approvalBypass = detectApprovalBypassMode(call);

  const protectedList = buildProtectedList(config);
  const immutableList = buildImmutableList(config);
  const approvableList = buildApprovableList(config);

  if (WRITE_TOOLS.has(toolName)) {
    const candidates = extractCandidatePathsFromArgs(toolName, args);
    if (candidates.length === 0) {
      return {
        allowed: false,
        decisionKind: 'deny',
        tier: 'immutable',
        ruleId: 'FILE-GUARD',
        protectedPath: '<unresolved>',
        reason: `门禁自保护（FILE-GUARD）：写入工具 ${toolName} 缺少可解析的目标路径参数（Fail-Closed 防绕过），拒绝静默放行。`,
      };
    }

    // 多目标 patch 优先检查是否触碰永不放开的硬底线；若同时包含不可审批项则整体 deny
    let pendingAskDecision = null;
    for (const rawPath of candidates) {
      const { rel } = normalizeRel(projectRoot, rawPath);
      const hit = isPathProtected(rel, protectedList);
      if (!hit) continue;

      const isImmutable = Boolean(isPathProtected(rel, immutableList));
      const isApprovable = !isImmutable && Boolean(isPathProtected(rel, approvableList));

      if (isImmutable || !isApprovable || humanApproval !== 'ask') {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: isImmutable ? 'immutable' : 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          reason: `门禁自保护（FILE-GUARD）：禁止任何 Agent 通过 ${toolName} 修改受保护文件 "${hit}"（目标="${rel}"）。该路径属于不可审批硬底线或已禁用弹窗审批。`,
        };
      }

      if (isSubagent) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          reason: `门禁自保护（FILE-GUARD）：本地子代理无法向人类发起审批弹窗，禁止直接修改规则文件 "${hit}"。请把修改方案返回给主对话，由主对话向用户申请一次性确认。`,
        };
      }

      if (approvalBypass) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          reason: `门禁自保护（FILE-GUARD）：检测到当前对话处于完全权限/免弹窗审批模式（${approvalBypass}），宿主可能跳过确认弹窗直接放行，已硬阻断对受保护文件 "${rel}" 的修改。请先切换为「工作区权限 / 需要确认」模式后再由你亲自审批。`,
        };
      }

      if (call.requireExplicitAskMode && !isExplicitAskCapableMode(call)) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          reason: `门禁自保护（FILE-GUARD）：未能确认当前对话处于可弹窗确认的权限模式（Fail-Safe），已硬阻断对受保护文件 "${rel}" 的修改。请先切换为「工作区权限 / 需要确认」模式后再由你亲自审批。`,
        };
      }

      if (!pendingAskDecision) {
        pendingAskDecision = {
          allowed: false,
          decisionKind: 'ask',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          reason: `Agent requests one-time human approval to modify protected rule file "${rel}" via ${toolName} (FILE-GUARD).`,
          displayReason: {
            en: `Allow modifying protected rule file "${rel}" via ${toolName}? (One-time approval; logged to .dsh/audit.jsonl)`,
            'zh-CN': `AI 请求通过 ${toolName} 修改受保护规则文件「${rel}」：仅本次生效并记入 .dsh/audit.jsonl，是否允许？`,
          },
        };
      }
    }

    if (pendingAskDecision) {
      return pendingAskDecision;
    }
  }

  if (SHELL_TOOLS.has(toolName)) {
    const rawCommand = args.command || args.cmd || args.CommandLine || args.script || '';
    if (typeof rawCommand === 'string' && rawCommand.trim()) {
      const normalizedGitCmd = normalizeGitFlagsInCommand(rawCommand);

      // 1) 拦截 PowerShell 编码执行（base64 无法静态审计路径，Fail-Closed）
      if (SHELL_ENCODED_PS_RE.test(rawCommand)) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'immutable',
          ruleId: 'FILE-GUARD',
          protectedPath: '<encoded-command>',
          reason: '门禁自保护（FILE-GUARD）：检测到编码执行的 Shell 命令（-EncodedCommand/-enc），无法静态核对是否篡改受保护文件，已硬阻断。',
        };
      }

      // 2) 拦截会直接改写 package.json 的包管理器命令（npm/yarn/pnpm pkg set/delete、version、init）
      if (SHELL_PKG_MUTATION_RE.test(rawCommand)) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: 'package.json',
          reason: '门禁自保护（FILE-GUARD）：禁止通过包管理器命令（npm/yarn/pnpm pkg/version/init）直接改写 package.json，如需修改请使用 edit 工具由人类确认弹窗。',
        };
      }

      // 3) 拦截涉及受保护规则/门禁文件的 PowerShell .NET 写入或变量拼接路径 Set-Content
      if (
        (SHELL_DOTNET_IO_WRITE_RE.test(rawCommand) || SHELL_PS_DYNAMIC_WRITE_RE.test(rawCommand)) &&
        PROTECTED_HINT_RE.test(rawCommand)
      ) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'immutable',
          ruleId: 'FILE-GUARD',
          protectedPath: '<powershell-opaque-write>',
          reason: '门禁自保护（FILE-GUARD）：检测到 PowerShell .NET 文件写入或变量拼接路径写入可能涉及受保护文件，已硬阻断。请使用结构化 write/edit 工具。',
        };
      }

      // 4) 拦截内联脚本（node -e / deno eval / python -c / php -r 等）针对受保护规则/门禁文件的写入/恢复/子进程操作
      if (
        SHELL_INLINE_INTERPRETER_RE.test(rawCommand) &&
        SHELL_OPAQUE_MUTATION_RE.test(normalizedGitCmd) &&
        PROTECTED_HINT_RE.test(normalizedGitCmd)
      ) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'immutable',
          ruleId: 'FILE-GUARD',
          protectedPath: '<inline-script-mutation>',
          reason: '门禁自保护（FILE-GUARD）：检测到内联脚本（node -e / deno eval / python -c / php -r 等）包含针对受保护文件的写入、恢复或子进程调用，已硬阻断。请使用结构化 write/edit 工具。',
        };
      }

      // 5) 拦截常规 Shell 写/删/git 恢复命令（先归一化 git -C / -c 参数）触碰受保护目标
      if (SHELL_MUTATION_RE.test(normalizedGitCmd)) {
        const normCmd = normalizedGitCmd.replace(/\\/g, '/').toLowerCase();
        // 全量 git reset --hard / git clean -f / git checkout -- . / git restore . 一并拦截
        if (/\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f|checkout\s+(?:--\s+)?\.(?:\s|$)|restore\s+(?:--staged\s+)?\.(?:\s|$))/i.test(normCmd)) {
          return {
            allowed: false,
            decisionKind: 'deny',
            tier: 'immutable',
            ruleId: 'FILE-GUARD',
            protectedPath: '<repo-wide-git-mutation>',
            reason: '门禁自保护（FILE-GUARD）：检测到全仓级 git 覆盖/清理命令（reset --hard / clean -f / checkout . / restore .），可能连带篡改受保护规则文件，已硬阻断。',
          };
        }
        for (const item of protectedList) {
          const clean = String(item || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase();
          if (!clean) continue;
          const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const re = new RegExp(`(^|[\\s"'/=])${escaped}($|[\\s"'/;&|])`, 'i');
          if (re.test(normCmd)) {
            return {
              allowed: false,
              decisionKind: 'deny',
              tier: 'immutable',
              ruleId: 'FILE-GUARD',
              protectedPath: item,
              reason: `门禁自保护（FILE-GUARD）：检测到 Shell 写入/删除/恢复命令试图修改受保护目标 "${item}"，已硬阻断。如需修改规则文件，请使用 write/edit 工具由主对话发起人类确认弹窗。`,
            };
          }
        }
      }
    }
  }

  return { allowed: true };
}

/**
 * 判断某工具是否属于写/执行类红线工具（用于异常时决定 Fail-Closed 还是 Fail-Open）。
 * @param {string} toolName
 * @returns {boolean}
 */
export function isRedlineMutationTool(toolName) {
  const name = String(toolName || '').trim();
  return WRITE_TOOLS.has(name) || SHELL_TOOLS.has(name);
}
