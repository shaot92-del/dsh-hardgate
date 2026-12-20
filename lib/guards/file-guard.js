// 门禁自保护引擎（file_guard，0 Token，上下文盲判）。
// 禁止任何 Agent（包括 Lead 与所有本地子代理）擅自修改门禁配置、豁免台账、规则文档或 .git 目录。

import path from 'node:path';

export const DEFAULT_PROTECTED_PATHS = Object.freeze([
  '.dsh-gates.json',
  'AGENTS.md',
  'docs/waivers.json',
  'cordis.patch.yml',
  '.git',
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

// 识别会修改/覆盖/删除文件的 Shell 操作关键词
const SHELL_MUTATION_RE =
  /(?:>>?|\b(?:set-content|add-content|out-file|remove-item|rename-item|move-item|copy-item|clear-content|sc|ac|rm|del|erase|mv|move|cp|copy|tee|truncate)\b|\bsed\s+-i\b|\bgit\s+config\b)/i;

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
    /^\*\*\*\s+(?:Update|Add|Delete|Move to)\s+File:\s*(.+)$/gm,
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

function buildProtectedList(config) {
  const base =
    config && config.fileGuard && Array.isArray(config.fileGuard.protectedPaths) && config.fileGuard.protectedPaths.length > 0
      ? [...config.fileGuard.protectedPaths]
      : [...DEFAULT_PROTECTED_PATHS];
  const ledgerPath = config && config.waivers && config.waivers.ledgerPath;
  if (typeof ledgerPath === 'string' && ledgerPath.trim() && !base.includes(ledgerPath.trim())) {
    base.push(ledgerPath.trim());
  }
  return base;
}

/**
 * 判定一次工具调用是否触碰受保护的门禁自保护文件（对所有角色生效，包括子代理）。
 * @param {{ toolName: string, args?: object, projectRoot: string }} call
 * @param {object} config
 * @returns {{ allowed: boolean, ruleId?: string, protectedPath?: string, reason?: string }}
 */
export function evaluateFileGuard(call, config = {}) {
  if (!call || (config.fileGuard && config.fileGuard.enabled === false)) {
    return { allowed: true };
  }
  const toolName = String(call.toolName || '').trim();
  const args = call.args && typeof call.args === 'object' ? call.args : {};
  const projectRoot = call.projectRoot || process.cwd();
  const protectedList = buildProtectedList(config);

  if (WRITE_TOOLS.has(toolName)) {
    const candidates = extractCandidatePathsFromArgs(toolName, args);
    if (candidates.length === 0 && Object.keys(args).length > 0) {
      return {
        allowed: false,
        ruleId: 'FILE-GUARD',
        protectedPath: '<unresolved>',
        reason: `门禁自保护（FILE-GUARD）：写入工具 ${toolName} 传入了参数但未能解析目标路径（Fail-Closed 防绕过），拒绝静默放行。`,
      };
    }
    for (const rawPath of candidates) {
      const { rel } = normalizeRel(projectRoot, rawPath);
      const hit = isPathProtected(rel, protectedList);
      if (hit) {
        return {
          allowed: false,
          ruleId: 'FILE-GUARD',
          protectedPath: hit,
          reason: `门禁自保护（FILE-GUARD）：禁止任何 Agent 通过 ${toolName} 修改受保护文件 "${hit}"（目标="${rel}"），该红线不可被审批或子代理覆盖。`,
        };
      }
    }
  }

  if (SHELL_TOOLS.has(toolName)) {
    const rawCommand = args.command || args.cmd || args.CommandLine || args.script || '';
    if (typeof rawCommand === 'string' && rawCommand.trim() && SHELL_MUTATION_RE.test(rawCommand)) {
      const normCmd = rawCommand.replace(/\\/g, '/').toLowerCase();
      for (const item of protectedList) {
        const clean = String(item || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase();
        if (!clean) continue;
        // 匹配完整路径或文件名引用（如 .dsh-gates.json、docs/waivers.json、.git/）
        const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const re = new RegExp(`(^|[\\s"'/=])${escaped}($|[\\s"'/;&|])`, 'i');
        if (re.test(normCmd)) {
          return {
            allowed: false,
            ruleId: 'FILE-GUARD',
            protectedPath: item,
            reason: `门禁自保护（FILE-GUARD）：检测到 Shell 写入/删除命令试图修改受保护目标 "${item}"，已硬阻断。`,
          };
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
