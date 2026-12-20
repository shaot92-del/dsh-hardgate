// 门禁自保护引擎（file_guard，0 Token，上下文盲判）。
// 禁止任何 Agent（包括 Lead 与所有本地子代理）擅自修改门禁配置、豁免台账、规则文档或 .git 目录。

import { createHash } from 'node:crypto';
import fs from 'node:fs';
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

/**
 * 合并内置受保护路径与用户自定义路径（始终取并集，防止用户配置把默认受保护项删掉）。
 * @param {object} config
 * @returns {string[]}
 */
export function buildProtectedList(config) {
  const seen = new Set();
  const merged = [];
  const addItem = (item) => {
    const raw = String(item || '').trim();
    if (!raw) return;
    const key = raw.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase();
    if (!key || seen.has(key)) return;
    seen.add(key);
    merged.push(raw);
  };
  for (const p of DEFAULT_PROTECTED_PATHS) addItem(p);
  if (config && config.fileGuard && Array.isArray(config.fileGuard.protectedPaths)) {
    for (const p of config.fileGuard.protectedPaths) addItem(p);
  }
  const ledgerPath = config && config.waivers && config.waivers.ledgerPath;
  if (typeof ledgerPath === 'string') addItem(ledgerPath);
  return merged;
}

function hashFileSha256(absPath) {
  const buf = fs.readFileSync(absPath);
  return createHash('sha256').update(buf).digest('hex');
}

/**
 * 在插件激活时对受保护的门禁/规则文件拍 SHA-256 基线快照（跳过目录如 .git）。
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
    if (!clean || clean === '.git') continue;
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
          reason: `门禁自保护（FILE-GUARD）：禁止任何 Agent 通过 ${toolName} 修改受保护文件 "${hit}"（目标="${rel}"）。如需调整规则，请先向用户说明改动内容并由人类确认后再执行。`,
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
            reason: `门禁自保护（FILE-GUARD）：检测到 Shell 写入/删除命令试图修改受保护目标 "${item}"，已硬阻断。如需调整规则，请由人类确认后处理。`,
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
