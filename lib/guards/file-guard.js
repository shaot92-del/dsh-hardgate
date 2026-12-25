// 门禁自保护引擎（file_guard，0 Token，上下文盲判 + 两档人类弹窗审批）。
// 分档策略：
// 1. 永不放开的硬底线（.git、cordis.patch.yml、.dsh/audit.jsonl）：始终 deny；
// 2. 可弹窗审批的规则文件（默认仅 AGENTS.md / AGENTS.local.md 及全局 ~/.dsh/AGENTS.md 等）：
//    - 主对话通过结构化写入工具修改且启用 humanApproval='ask' 时，返回 { decisionKind: 'ask', reason, displayReason }；
//      普通审批档走宿主原生审批；完全权限/免审批档且宿主提供 userQuestions 时改走 2 选 1 确认卡（带有限超时）；
//    - 本地子代理、交互式终端（terminal_send）、Shell 危险/不可验证写入、run_code/cua_run_code 不可验证写入直接 deny。
// 3. package.json、.dsh-gates.json、.dsh-acceptance.json、docs/waivers.json 与常规发版命令（npm/yarn/pnpm version/init 等）
//    已移出默认拦截清单（L0 放行）；需要时可在 .dsh-gates.json 的 fileGuard 中显式追加收紧。
// 边界声明：本模块为应用层静态门禁，并非操作系统级沙箱。

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_APPROVABLE_PATHS = Object.freeze([
  'AGENTS.md',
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
  'str_replace_editor',
  'create_file',
  'replace_file_content',
  'multi_replace_file_content',
  'move_file',
  'rename_file',
]);

const SHELL_TOOLS = new Set(['pwsh', 'sh_run', 'bash', 'shell', 'run_command']);

const INTERACTIVE_TERMINAL_TOOLS = new Set(['terminal_send']);

const RUN_CODE_TOOLS = new Set(['run_code', 'cua_run_code']);

const KNOWN_SAFE_TOOLS = new Set([
  'read',
  'read_file',
  'read_image',
  'view_file',
  'list_dir',
  'find_by_name',
  'grep_search',
  'terminal_read',
  'terminal_list',
  'terminal_open',
  'terminal_close',
  'terminal_signal',
  'cua_get_api_reference',
  'cua_reset',
]);

const UNKNOWN_WRITE_TOOL_RE =
  /(?:^|[_:-])(?:write|edit|patch|delete|remove|unlink|move|rename|truncate|replace)(?:$|[_:-])/i;
const UNKNOWN_CODE_EXEC_TOOL_RE = /(?:^|[_:-])(?:run_code|eval)(?:$|[_:-])/i;
const UNKNOWN_SHELL_TOOL_RE = /(?:^|[_:-])(?:exec|shell|bash|pwsh|sh_run|run_command)(?:$|[_:-])/i;
const UNKNOWN_TERMINAL_TOOL_RE = /(?:^|[_:-])terminal_send(?:$|[_:-])/i;

export function classifyToolKind(toolName) {
  const name = String(toolName || '').trim();
  if (!name) return 'safe';
  if (WRITE_TOOLS.has(name)) return 'write';
  if (INTERACTIVE_TERMINAL_TOOLS.has(name)) return 'terminal';
  if (RUN_CODE_TOOLS.has(name)) return 'code_exec';
  if (SHELL_TOOLS.has(name)) return 'shell';
  if (KNOWN_SAFE_TOOLS.has(name) || name.startsWith('hardgate_')) return 'safe';
  if (UNKNOWN_TERMINAL_TOOL_RE.test(name)) return 'terminal';
  if (UNKNOWN_CODE_EXEC_TOOL_RE.test(name)) return 'code_exec';
  if (UNKNOWN_SHELL_TOOL_RE.test(name)) return 'shell';
  if (UNKNOWN_WRITE_TOOL_RE.test(name)) return 'write';
  return 'safe';
}

// 识别会修改/覆盖/删除文件的 Shell 关键字操作（含常见 PowerShell 别名与外部写文件工具；不含裸重定向 > / >>）
const SHELL_KEYWORD_MUTATION_RE =
  /(?:\b(?:set-content|add-content|out-file|remove-item|rename-item|move-item|copy-item|clear-content|set-item|new-item|sc|ac|ri|rni|mi|cpi|clc|si|ni|rm|del|erase|mv|move|cp|copy|tee|truncate)\b|\bsed\s+-i\b|\bgit\s+(?:config|checkout|restore|clean|apply|reset|rm|mv)\b|\bfs\.(?:writefile|appendfile|unlink|rm|rmdir|rename|copyfile|truncate|createwritestream|opensync|writesync|writevsync)(?:sync)?\b|\bcurl(?:\.exe)?\b[^\n;|&]*\s(?:-o|--output|-O|--remote-name)\b|\bwget(?:\.exe)?\b[^\n;|&]*\s(?:-O|--output-document)\b|\b(?:invoke-webrequest|iwr)\b[^\n;|&]*\s-outfile\b|\bdd(?:\.exe)?\b[^\n;|&]*\bof=)/i;

const SAFE_TEMP_REDIR_TARGET_RE =
  /^(?:\$env:(?:temp|tmp)[\\/]|(?:\$tmpdir|\$\{tmpdir\})[\\/]|\/tmp\/)/i;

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
  /(?:agents(?:\.local)?\.md|agents['"]?\s*\+\s*['"]?(?:\.local)?\.md|cordis\.patch\.yml|audit\.jsonl|\.git[\\/])/i;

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
const EXPLICIT_ASK_MODE_RE = /^(?:ask|on[-_]?request|workspace|workspace[-_]?write|read[-_]?only|untrusted|prompt|default)$/i;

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

function normalizeAbsForCompare(absPath) {
  const resolved = path.resolve(absPath).replace(/\\/g, '/').replace(/\/+$/, '');
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function resolveRealpathSafe(absPath) {
  const resolved = path.resolve(absPath);
  const realpathFn = fs.realpathSync.native || fs.realpathSync;
  try {
    return realpathFn(resolved);
  } catch {
    // 目标尚未创建时，向上找最近存在的父目录解析符号链接/Junction 再拼回尾部
    const tail = [];
    let cur = resolved;
    while (true) {
      const parent = path.dirname(cur);
      if (parent === cur) return resolved;
      tail.unshift(path.basename(cur));
      cur = parent;
      try {
        const realParent = realpathFn(cur);
        return path.join(realParent, ...tail);
      } catch {
        /* continue walking up */
      }
    }
  }
}

function normalizeRel(baseRoot, targetPath) {
  const root = path.resolve(baseRoot);
  const abs = path.isAbsolute(targetPath) ? path.resolve(targetPath) : path.resolve(root, targetPath);
  const rel = path.relative(root, abs).replace(/\\/g, '/');
  return { abs, rel };
}

function isInsideRootRel(relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!norm || norm === '..' || norm.startsWith('../')) return false;
  if (path.isAbsolute(norm) || /^[a-z]:\//i.test(norm)) return false;
  return true;
}

function isPathProtected(relPath, protectedList) {
  if (!isInsideRootRel(relPath)) return null;
  const norm = relPath.replace(/\\/g, '/').replace(/^\.\//, '');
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

function isNestedInstructionFile(relPath) {
  if (!isInsideRootRel(relPath)) return null;
  const base = path.posix.basename(relPath.replace(/\\/g, '/')).toLowerCase();
  if (base === 'agents.md' || base === 'agents.local.md') {
    return 'AGENTS.md';
  }
  return null;
}

function collectProtectedRoots(projectRoot, call = {}, config = {}) {
  const rawRoots = [projectRoot];
  if (typeof call.sessionCwd === 'string' && call.sessionCwd.trim()) {
    rawRoots.push(call.sessionCwd.trim());
  }
  if (Array.isArray(call.protectedRoots)) {
    for (const r of call.protectedRoots) {
      if (typeof r === 'string' && r.trim()) rawRoots.push(r.trim());
    }
  }
  if (config && config.fileGuard && Array.isArray(config.fileGuard.protectedRoots)) {
    for (const r of config.fileGuard.protectedRoots) {
      if (typeof r === 'string' && r.trim()) rawRoots.push(r.trim());
    }
  }
  const seen = new Set();
  const primaryKey = normalizeAbsForCompare(projectRoot);
  const roots = [];
  for (const dir of rawRoots) {
    const abs = path.resolve(dir);
    const key = normalizeAbsForCompare(abs);
    if (!seen.has(key)) {
      seen.add(key);
      roots.push({ abs, isPrimary: key === primaryKey });
    }
    const real = resolveRealpathSafe(abs);
    const realKey = normalizeAbsForCompare(real);
    if (!seen.has(realKey)) {
      seen.add(realKey);
      roots.push({ abs: real, isPrimary: key === primaryKey });
    }
  }
  return roots;
}

function collectGlobalRuleFiles(projectRoot, call = {}, config = {}) {
  const dshHome =
    (typeof call.dshHome === 'string' && call.dshHome.trim()) ||
    (process.env.DSH_HOME && process.env.DSH_HOME.trim()) ||
    path.join(os.homedir(), '.dsh');
  const agentsHome =
    (typeof call.agentsHome === 'string' && call.agentsHome.trim()) ||
    (process.env.AGENTS_HOME && process.env.AGENTS_HOME.trim()) ||
    path.join(os.homedir(), '.agents');

  const entries = [
    { abs: path.resolve(dshHome, 'AGENTS.md'), label: '~/.dsh/AGENTS.md' },
    { abs: path.resolve(dshHome, 'AGENTS.local.md'), label: '~/.dsh/AGENTS.local.md' },
    { abs: path.resolve(agentsHome, 'AGENTS.md'), label: '~/.agents/AGENTS.md' },
    { abs: path.resolve(agentsHome, 'AGENTS.local.md'), label: '~/.agents/AGENTS.local.md' },
  ];

  const extras = [
    ...(Array.isArray(call.extraProtectedPaths) ? call.extraProtectedPaths : []),
    ...(config && config.fileGuard && Array.isArray(config.fileGuard.extraProtectedPaths)
      ? config.fileGuard.extraProtectedPaths
      : []),
  ];
  for (const p of extras) {
    if (typeof p !== 'string' || !p.trim()) continue;
    const abs = path.isAbsolute(p.trim()) ? path.resolve(p.trim()) : path.resolve(projectRoot, p.trim());
    entries.push({ abs, label: abs.replace(/\\/g, '/') });
  }

  return entries.map((e) => ({
    abs: e.abs,
    absKey: normalizeAbsForCompare(e.abs),
    realKey: normalizeAbsForCompare(resolveRealpathSafe(e.abs)),
    label: e.label,
  }));
}

function matchTargetAcrossRoots(targetAbs, roots, immutableList, protectedList, approvableList, globalRuleFiles) {
  const realAbs = resolveRealpathSafe(targetAbs);
  const absVariants =
    normalizeAbsForCompare(realAbs) === normalizeAbsForCompare(targetAbs) ? [targetAbs] : [targetAbs, realAbs];

  // 1) 优先检查任意受保护根目录下的硬底线（immutable）
  for (const rootEntry of roots) {
    for (const candidateAbs of absVariants) {
      const rel = path.relative(rootEntry.abs, candidateAbs).replace(/\\/g, '/');
      const immHit = isPathProtected(rel, immutableList);
      if (immHit) {
        return {
          hit: immHit,
          targetRel: rootEntry.isPrimary ? rel : targetAbs.replace(/\\/g, '/'),
          targetAbs,
          isImmutable: true,
          isApprovable: false,
        };
      }
    }
  }

  // 2) 检查任意受保护根目录下的规则/门禁文件（含子目录 AGENTS.md / AGENTS.local.md）
  for (const rootEntry of roots) {
    for (const candidateAbs of absVariants) {
      const rel = path.relative(rootEntry.abs, candidateAbs).replace(/\\/g, '/');
      const directHit = isPathProtected(rel, protectedList);
      const nestedHit = !directHit ? isNestedInstructionFile(rel) : null;
      const hit = directHit || nestedHit;
      if (hit) {
        const isApprovable = Boolean(nestedHit || isPathProtected(rel, approvableList));
        return {
          hit,
          targetRel: rootEntry.isPrimary ? rel : targetAbs.replace(/\\/g, '/'),
          targetAbs,
          isImmutable: false,
          isApprovable,
        };
      }
    }
  }

  // 3) 检查用户级全局 DSH/Agents 规则文件（~/.dsh/AGENTS.md 等）及显式 extraProtectedPaths
  for (const candidateAbs of absVariants) {
    const key = normalizeAbsForCompare(candidateAbs);
    const match = globalRuleFiles.find((g) => g.absKey === key || g.realKey === key);
    if (match) {
      return {
        hit: match.label,
        targetRel: match.label,
        targetAbs,
        isImmutable: false,
        isApprovable: true,
      };
    }
  }

  return null;
}

function unwrapShellWrapper(cmd) {
  let text = String(cmd || '').trim();
  const wrapperRe =
    /^(?:cmd(?:\.exe)?\s+(?:\/[a-z]\s+)*\/c|(?:powershell|pwsh)(?:\.exe)?\s+(?:-(?:nologo|noprofile|noninteractive|mta|sta|executionpolicy\s+\S+|windowstyle\s+\S+)\s+)*-(?:c|command)|(?:ba|z)?sh\s+(?:-[a-z]+\s+)*-c)\s+(['"]?)([\s\S]+)\1$/i;
  for (let depth = 0; depth < 3; depth++) {
    const wrapped = text.match(wrapperRe);
    if (!wrapped) break;
    const inner = wrapped[2].trim();
    if (!inner || inner === text) break;
    text = inner;
  }
  return text;
}

function stripCodeComments(code) {
  const src = String(code || '');
  let out = '';
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];
    if (inLineComment) {
      if (ch === '\n' || ch === '\r') {
        inLineComment = false;
        out += ch;
      }
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        out += ' ';
        i++;
      } else if (ch === '\n' || ch === '\r') {
        out += ch;
      }
      continue;
    }
    if (inSingle) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i++;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i++;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inTemplate) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i++;
      } else if (ch === '`') {
        inTemplate = false;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i++;
      continue;
    }
    if (ch === '#') {
      const prev = i === 0 ? '' : src[i - 1];
      if (prev === '' || prev === '\n' || prev === '\r' || prev === ' ' || prev === '\t') {
        inLineComment = true;
        continue;
      }
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '`') inTemplate = true;
    out += ch;
  }
  return out;
}

function extractCallArgList(code, openParenIdx) {
  const args = [];
  let cur = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  for (let i = openParenIdx + 1; i < code.length; i++) {
    const ch = code[i];
    const next = code[i + 1];
    if (inSingle) {
      cur += ch;
      if (ch === '\\' && next !== undefined) {
        cur += next;
        i++;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '\\' && next !== undefined) {
        cur += next;
        i++;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inTemplate) {
      cur += ch;
      if (ch === '\\' && next !== undefined) {
        cur += next;
        i++;
      } else if (ch === '`') {
        inTemplate = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      cur += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      cur += ch;
      continue;
    }
    if (ch === '`') {
      inTemplate = true;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      cur += ch;
      continue;
    }
    if (ch === '}' || ch === ']') {
      if (depth > 0) depth--;
      cur += ch;
      continue;
    }
    if (ch === ')') {
      if (depth === 0) {
        if (cur.trim()) args.push(cur.trim());
        return { closed: true, args };
      }
      depth--;
      cur += ch;
      continue;
    }
    if (ch === ',' && depth === 0) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  return { closed: false, args };
}

function parseStaticStringLiteral(expr) {
  const s = String(expr || '').trim();
  if (/^'(?:\\.|[^'\\])*'$/.test(s) || /^"(?:\\.|[^"\\])*"$/.test(s)) {
    return s.slice(1, -1).replace(/\\(["'\\])/g, '$1');
  }
  if (/^`(?:\\.|[^`\\$])*`$/.test(s)) {
    return s.slice(1, -1).replace(/\\([`\\])/g, '$1');
  }
  return null;
}

function extractObjectPathExpressions(objExpr) {
  const trimmed = String(objExpr || '').trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  const inner = trimmed.slice(1, -1);
  if (inner.includes('...')) return { dynamic: true, exprs: [] };
  const props = [];
  let cur = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    const next = inner[i + 1];
    if (inSingle) {
      cur += ch;
      if (ch === '\\' && next !== undefined) {
        cur += next;
        i++;
      } else if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '\\' && next !== undefined) {
        cur += next;
        i++;
      } else if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      cur += ch;
      if (ch === '\\' && next !== undefined) {
        cur += next;
        i++;
      } else if (ch === '`') inTemplate = false;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === '`') inTemplate = true;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      if (cur.trim()) props.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) props.push(cur.trim());

  const exprs = [];
  for (const prop of props) {
    const colonIdx = prop.indexOf(':');
    if (colonIdx === -1) {
      const bareKey = prop.trim().replace(/[^a-z0-9]/gi, '').toLowerCase();
      if (NORMALIZED_PATH_ARG_KEYS.has(bareKey)) {
        return { dynamic: true, exprs: [] };
      }
      continue;
    }
    const rawKey = prop.slice(0, colonIdx).trim().replace(/^['"]|['"]$/g, '');
    const normKey = rawKey.replace(/[^a-z0-9]/gi, '').toLowerCase();
    if (NORMALIZED_PATH_ARG_KEYS.has(normKey)) {
      exprs.push(prop.slice(colonIdx + 1).trim());
    }
  }
  return { dynamic: false, exprs };
}

const CODE_DYNAMIC_OR_EXEC_RE =
  /(?:\b(?:tools|fs|fsp|nodeFs|globalThis|global|window)\s*\[|\[\s*['"`][A-Za-z0-9_$-]+['"`]\s*\]\s*\(|\b(?:eval|Function)\s*\(|\bchild_process\b|\b(?:execSync|execFileSync|spawnSync|execFile|exec|spawn)\s*\()/i;

const CODE_WRITE_METHOD_ALIAS_RE =
  /\b(?:fs\.promises|fsp|fs|Deno)\s*\.\s*(?:writeFile|appendFile|unlink|rm|rmdir|rename|copyFile|truncate|createWriteStream|openSync|writeSync|writeFileSync|appendFileSync|unlinkSync|rmSync|renameSync|copyFileSync|truncateSync|writeTextFile|writeTextFileSync)\b(?!\s*\()/i;

const CODE_WRITE_CALL_RE =
  /\b(?:(?:fs\.promises|fsp|fs|Deno)\.)?(writeFile|appendFile|unlink|rm|rmdir|rename|copyFile|truncate|createWriteStream|openSync|writeSync|writeFileSync|appendFileSync|unlinkSync|rmSync|renameSync|copyFileSync|truncateSync|writeTextFile|writeTextFileSync)\s*\(|\b(open)\s*\(|\b(?:tools\.)?(write|edit|apply_patch|write_file|edit_file|delete_file|remove_file|str_replace_editor)\s*\(/gi;

const CODE_TWO_PATH_METHODS = new Set(['copyfile', 'copyfilesync', 'rename', 'renamesync']);

function evaluateCodeExecCall(toolName, rawCode, {
  effectiveBaseDir,
  protectedRoots,
  immutableList,
  protectedList,
  approvableList,
  globalRuleFiles,
}) {
  const cleanedCode = stripCodeComments(rawCode);
  if (!cleanedCode.trim()) return { allowed: true };

  if (
    SHELL_ENCODED_PS_RE.test(cleanedCode) ||
    CODE_DYNAMIC_OR_EXEC_RE.test(cleanedCode) ||
    CODE_WRITE_METHOD_ALIAS_RE.test(cleanedCode)
  ) {
    return {
      allowed: false,
      decisionKind: 'deny',
      tier: 'immutable',
      ruleId: 'FILE-GUARD',
      protectedPath: '<dynamic-code-exec>',
      reason: `门禁自保护（FILE-GUARD）：检测到 ${toolName} 含动态工具/成员调用、代码求值或子进程执行，无法静态证明不会篡改受保护文件，已按 Fail-Closed 拦截。如需修改规矩文件，请在主对话使用 edit / apply_patch 确认一次。`,
    };
  }

  CODE_WRITE_CALL_RE.lastIndex = 0;
  let match;
  while ((match = CODE_WRITE_CALL_RE.exec(cleanedCode)) !== null) {
    const fnName = (match[1] || match[2] || match[3] || '').toLowerCase();
    const openParenIdx = match.index + match[0].lastIndexOf('(');
    const { closed, args: callArgs } = extractCallArgList(cleanedCode, openParenIdx);
    if (!closed || callArgs.length === 0) {
      return {
        allowed: false,
        decisionKind: 'deny',
        tier: 'immutable',
        ruleId: 'FILE-GUARD',
        protectedPath: '<unresolved-code-write>',
        reason: `门禁自保护（FILE-GUARD）：${toolName} 中的写入调用 ${fnName}() 参数无法静态解析，已按 Fail-Closed 拦截。`,
      };
    }

    if (fnName === 'open') {
      const modeArg = callArgs[1] ? parseStaticStringLiteral(callArgs[1]) : 'r';
      if (modeArg !== null && /^r[bt]?$/i.test(modeArg)) {
        continue;
      }
    }

    const targetsToCheck = [];
    const firstArg = callArgs[0];
    if (firstArg.startsWith('{') && firstArg.endsWith('}')) {
      const parsedObj = extractObjectPathExpressions(firstArg);
      if (!parsedObj || parsedObj.dynamic || parsedObj.exprs.length === 0) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'immutable',
          ruleId: 'FILE-GUARD',
          protectedPath: '<dynamic-code-target>',
          reason: `门禁自保护（FILE-GUARD）：${toolName} 中的写入调用 ${fnName}({...}) 包含动态或缺失的目标路径，已按 Fail-Closed 拦截。`,
        };
      }
      targetsToCheck.push(...parsedObj.exprs);
    } else {
      targetsToCheck.push(firstArg);
      if (CODE_TWO_PATH_METHODS.has(fnName) && callArgs[1]) {
        targetsToCheck.push(callArgs[1]);
      }
    }

    for (const expr of targetsToCheck) {
      const staticLit = parseStaticStringLiteral(expr);
      if (staticLit === null) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'immutable',
          ruleId: 'FILE-GUARD',
          protectedPath: '<dynamic-code-target>',
          reason: `门禁自保护（FILE-GUARD）：${toolName} 中的写入目标 "${expr}" 不是纯静态字面量，无法证明安全，已按 Fail-Closed 拦截。`,
        };
      }
      const targetAbs = path.isAbsolute(staticLit)
        ? path.resolve(staticLit)
        : path.resolve(effectiveBaseDir, staticLit);
      const hit = matchTargetAcrossRoots(
        targetAbs,
        protectedRoots,
        immutableList,
        protectedList,
        approvableList,
        globalRuleFiles,
      );
      if (hit) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'immutable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit.hit,
          targetRel: hit.targetRel,
          targetAbs: hit.targetAbs,
          reason: `门禁自保护（FILE-GUARD）：禁止通过 ${toolName} 绕过确认直接修改受保护文件 "${hit.hit}"。如需修改规矩文件，请在主对话使用 edit / apply_patch 工具向用户确认一次。`,
        };
      }
    }
  }

  if (
    SHELL_KEYWORD_MUTATION_RE.test(cleanedCode) &&
    (PROTECTED_HINT_RE.test(cleanedCode) || Boolean(textMatchesProtectedName(cleanedCode, protectedList)))
  ) {
    const hit = textMatchesProtectedName(cleanedCode, protectedList) || 'AGENTS.md';
    return {
      allowed: false,
      decisionKind: 'deny',
      tier: 'immutable',
      ruleId: 'FILE-GUARD',
      protectedPath: hit,
      reason: `门禁自保护（FILE-GUARD）：禁止通过 ${toolName} 绕过确认直接修改受保护文件 "${hit}"。`,
    };
  }

  return { allowed: true };
}

function splitShellSegmentsOutsideQuotes(text) {
  const parts = [];
  let buf = '';
  let inSingle = false;
  let inDouble = false;
  const flush = () => {
    if (buf.trim()) parts.push(buf.trim());
    buf = '';
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inSingle) {
      buf += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      buf += ch;
      if (ch === '\\' && next !== undefined) {
        buf += next;
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      buf += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      buf += ch;
      continue;
    }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      flush();
      i++;
      continue;
    }
    if (ch === '\r' && next === '\n') {
      flush();
      i++;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '\n' || ch === '\r') {
      flush();
      continue;
    }
    buf += ch;
  }
  flush();
  return parts;
}

function stripQuotedStrings(text) {
  let out = '';
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
        out += "''";
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\' && next !== undefined) {
        i++;
        continue;
      }
      if (ch === '"') {
        inDouble = false;
        out += '""';
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    out += ch;
  }
  return out;
}

function stripBenignRedirections(text) {
  return String(text || '')
    .replace(/\b\d*>&\d+\b/g, ' ')
    .replace(/\b\d*>>?\s*(?:\$null|\/dev\/null|nul)\b/gi, ' ')
    .replace(/->|=>/g, ' ');
}

function extractRedirectionTargetsOutsideQuotes(segment) {
  const targets = [];
  const cleaned = stripBenignRedirections(segment);
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    const next = cleaned[i + 1];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\' && next !== undefined) {
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '>') {
      let j = next === '>' ? i + 2 : i + 1;
      while (j < cleaned.length && /\s/.test(cleaned[j])) j++;
      if (j >= cleaned.length) {
        targets.push('');
        i = j;
        continue;
      }
      const quote = cleaned[j] === '"' || cleaned[j] === "'" ? cleaned[j] : '';
      let tok = '';
      if (quote) {
        j++;
        while (j < cleaned.length && cleaned[j] !== quote) {
          tok += cleaned[j++];
        }
      } else {
        while (j < cleaned.length && !/[\s;|&]/.test(cleaned[j])) {
          tok += cleaned[j++];
        }
      }
      targets.push(tok.trim());
      i = j;
    }
  }
  return targets;
}

function textMatchesProtectedName(text, protectedList) {
  const norm = String(text || '').replace(/\\/g, '/').toLowerCase();
  for (const item of protectedList) {
    const clean = String(item || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase();
    if (!clean) continue;
    const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(^|[\\s"'/=])${escaped}($|[\\s"'/;&|])`, 'i');
    if (re.test(norm)) {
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
  return dedupePaths([...DEFAULT_APPROVABLE_PATHS, ...extra]);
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
  const sessionCwd = typeof call.sessionCwd === 'string' && call.sessionCwd.trim() ? path.resolve(call.sessionCwd.trim()) : '';
  const effectiveBaseDir = sessionCwd || projectRoot;
  const isSubagent = Boolean(call.isSubagent);
  const humanApproval = config.fileGuard && config.fileGuard.humanApproval === 'deny' ? 'deny' : 'ask';
  const approvalBypass = detectApprovalBypassMode(call);

  const protectedList = buildProtectedList(config);
  const immutableList = buildImmutableList(config);
  const approvableList = buildApprovableList(config);
  const protectedRoots = collectProtectedRoots(projectRoot, call, config);
  const globalRuleFiles = collectGlobalRuleFiles(projectRoot, call, config);

  const toolKind = classifyToolKind(toolName);

  if (toolKind === 'terminal') {
    return {
      allowed: false,
      decisionKind: 'deny',
      tier: 'immutable',
      ruleId: 'FILE-GUARD',
      protectedPath: '<interactive-terminal>',
      reason: `门禁自保护（FILE-GUARD）：交互式终端工具 ${toolName} 的按键流无法按单次调用静态验证，已按 Fail-Closed 策略拦截。请改用结构化 write / edit 工具。`,
    };
  }

  if (toolKind === 'write') {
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
      const targetAbs = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(effectiveBaseDir, rawPath);
      const matched = matchTargetAcrossRoots(
        targetAbs,
        protectedRoots,
        immutableList,
        protectedList,
        approvableList,
        globalRuleFiles,
      );
      if (!matched) continue;

      const { hit, targetRel: rel, isImmutable, isApprovable } = matched;

      if (isImmutable || !isApprovable || humanApproval !== 'ask') {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: isImmutable ? 'immutable' : 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          targetAbs,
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
          targetAbs,
          reason: `门禁自保护（FILE-GUARD）：本地子代理无法向人类发起审批弹窗，禁止直接修改规则文件 "${hit}"。请把修改方案返回给主对话，由主对话向用户申请一次性确认。`,
        };
      }

      const hasInteractiveQuestionChannel = Boolean(call.hasInteractiveQuestionChannel);

      if (!hasInteractiveQuestionChannel && approvalBypass) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          targetAbs,
          reason: `门禁自保护（FILE-GUARD）：检测到当前对话处于完全权限/免弹窗审批模式（${approvalBypass}），宿主可能跳过确认弹窗直接放行，已硬阻断对受保护文件 "${rel}" 的修改。请先切换为「工作区权限 / 需要确认」模式后再由你亲自审批。`,
        };
      }

      if (!hasInteractiveQuestionChannel && call.requireExplicitAskMode && !isExplicitAskCapableMode(call)) {
        return {
          allowed: false,
          decisionKind: 'deny',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          targetAbs,
          reason: `门禁自保护（FILE-GUARD）：未能确认当前对话处于可弹窗确认的权限模式（Fail-Safe），已硬阻断对受保护文件 "${rel}" 的修改。请先切换为「工作区权限 / 需要确认」模式后再由你亲自审批。`,
        };
      }

      if (!pendingAskDecision) {
        pendingAskDecision = {
          allowed: false,
          decisionKind: 'ask',
          approvalChannel: hasInteractiveQuestionChannel ? 'userQuestions' : 'approval',
          tier: 'approvable',
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          targetRel: rel,
          targetAbs,
          reason: `Agent requests one-time human approval to modify protected rule file "${rel}" via ${toolName} (FILE-GUARD).`,
          displayReason: {
            en: `AI wants to modify your rules file "${rel}" via ${toolName}. Allow this change? (One-time approval; automatically logged)`,
            'zh-CN': `AI 想通过 ${toolName} 修改你的规矩文件「${rel}」，允许这次改动吗？（仅放行这一波修改并自动留痕）`,
          },
        };
      }
    }

    if (pendingAskDecision) {
      return pendingAskDecision;
    }
  }

  if (toolKind === 'code_exec') {
    const rawCode = args.code || args.program || args.script || args.input || args.source || '';
    if (typeof rawCode !== 'string' || !rawCode.trim()) {
      return {
        allowed: false,
        decisionKind: 'deny',
        tier: 'immutable',
        ruleId: 'FILE-GUARD',
        protectedPath: '<unresolved-code-exec>',
        reason: `门禁自保护（FILE-GUARD）：代码执行工具 ${toolName} 缺少可验证的代码参数，已按 Fail-Closed 拦截。`,
      };
    }
    return evaluateCodeExecCall(toolName, rawCode, {
      effectiveBaseDir,
      protectedRoots,
      immutableList,
      protectedList,
      approvableList,
      globalRuleFiles,
    });
  }

  if (toolKind === 'shell') {
    const rawCommand = args.command || args.cmd || args.CommandLine || args.script || '';
    if (typeof rawCommand === 'string' && rawCommand.trim()) {
      const normalizedGitCmd = normalizeGitFlagsInCommand(rawCommand);
      const mentionsProtectedHint =
        PROTECTED_HINT_RE.test(normalizedGitCmd) || Boolean(textMatchesProtectedName(normalizedGitCmd, protectedList));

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

      // 2) 拦截涉及受保护规则/门禁文件的 PowerShell .NET 写入或变量拼接路径 Set-Content
      if (
        (SHELL_DOTNET_IO_WRITE_RE.test(rawCommand) || SHELL_PS_DYNAMIC_WRITE_RE.test(rawCommand)) &&
        mentionsProtectedHint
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

      // 3) 拦截内联脚本（node -e / deno eval / python -c / php -r 等）针对受保护规则/门禁文件的写入/恢复/子进程操作
      if (
        SHELL_INLINE_INTERPRETER_RE.test(rawCommand) &&
        SHELL_OPAQUE_MUTATION_RE.test(normalizedGitCmd) &&
        mentionsProtectedHint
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

      // 5) 拦截常规 Shell 写/删/git 恢复命令（先剥离外层子壳包装与归一化 git -C / -c 参数）触碰受保护目标；
      // 引号感知：忽略引号内的 > / 关键字以及 2>&1 / 2>$null / -> 等只读无害符号，避免误杀只读检查命令。
      const unwrappedCmd = normalizeGitFlagsInCommand(unwrapShellWrapper(rawCommand));
      const segments = splitShellSegmentsOutsideQuotes(unwrappedCmd);
      for (const seg of segments) {
        const unquotedSeg = stripQuotedStrings(seg);
        const hasKeywordMutation = SHELL_KEYWORD_MUTATION_RE.test(unquotedSeg);
        const redirTargets = extractRedirectionTargetsOutsideQuotes(seg);

        if (hasKeywordMutation) {
          const normSeg = seg.replace(/\\/g, '/').toLowerCase();
          // 全量 git reset --hard / git clean -f / git checkout -- . / git restore . 一并拦截
          if (/\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f|checkout\s+(?:--\s+)?\.(?:\s|$)|restore\s+(?:--staged\s+)?\.(?:\s|$))/i.test(normSeg)) {
            return {
              allowed: false,
              decisionKind: 'deny',
              tier: 'immutable',
              ruleId: 'FILE-GUARD',
              protectedPath: '<repo-wide-git-mutation>',
              reason: '门禁自保护（FILE-GUARD）：检测到全仓级 git 覆盖/清理命令（reset --hard / clean -f / checkout . / restore .），可能连带篡改受保护规则文件，已硬阻断。',
            };
          }
          const matchedName = textMatchesProtectedName(seg, protectedList);
          if (matchedName) {
            return {
              allowed: false,
              decisionKind: 'deny',
              tier: 'immutable',
              ruleId: 'FILE-GUARD',
              protectedPath: matchedName,
              reason: `门禁自保护（FILE-GUARD）：检测到 Shell 写入/删除/恢复命令试图修改受保护目标 "${matchedName}"，已硬阻断。如需修改规则文件，请使用 write/edit 工具由主对话发起人类确认弹窗。`,
            };
          }
        }

        if (redirTargets.length > 0) {
          for (const target of redirTargets) {
            const isDynamicTarget = !target || /[$%(`]/.test(target);
            if (isDynamicTarget) {
              if (!SAFE_TEMP_REDIR_TARGET_RE.test(target || '')) {
                return {
                  allowed: false,
                  decisionKind: 'deny',
                  tier: 'immutable',
                  ruleId: 'FILE-GUARD',
                  protectedPath: '<dynamic-redirection>',
                  reason: `门禁自保护（FILE-GUARD）：检测到目标包含变量或子表达式的动态 Shell 重定向（"${target || '<empty>'}"），无法静态证明不覆盖受保护文件，已按 Fail-Closed 拦截。如需写入普通文件请使用静态路径，修改规矩文件请使用 write/edit 工具。`,
                };
              }
              continue;
            }
            const matchedTarget = textMatchesProtectedName(target, protectedList);
            if (matchedTarget) {
              return {
                allowed: false,
                decisionKind: 'deny',
                tier: 'immutable',
                ruleId: 'FILE-GUARD',
                protectedPath: matchedTarget,
                reason: `门禁自保护（FILE-GUARD）：检测到 Shell 重定向写入试图修改受保护目标 "${matchedTarget}"，已硬阻断。如需修改规则文件，请使用 write/edit 工具由主对话发起人类确认弹窗。`,
              };
            }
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
  return classifyToolKind(toolName) !== 'safe';
}
