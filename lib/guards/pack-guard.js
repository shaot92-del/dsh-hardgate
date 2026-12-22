// 发版打包防漏/防泄密检查器（check-pack）：
// 离线运行 npm pack --dry-run --json，校验声明的入口文件是否全被打进包、
// 是否误带内部/敏感产物（.dsh/、.env、*.key、docs/issues/ 等），以及版本号与 git tag 是否对齐。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const FORBIDDEN_PATTERNS = [
  { label: '.dsh/ 内部审计与报告目录', re: /(^|\/)\.dsh(\/|$)/i },
  { label: '.env 环境变量文件', re: /(^|\/)\.env(\.[^/]+)?$/i },
  { label: '私钥或证书文件', re: /\.(pem|key|p12|pfx)$/i },
  { label: '.git 版本库目录', re: /(^|\/)\.git(\/|$)/i },
  { label: '内部问题单目录 docs/issues/', re: /(^|\/)docs\/issues(\/|$)/i },
  { label: '内部修复简报 HARDGATE_*BRIEF*', re: /(^|\/)HARDGATE_[^/]*BRIEF/i },
];

function normalizePkgRel(raw) {
  return String(raw || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
}

function collectExportsPaths(exportsField, out = []) {
  if (!exportsField) return out;
  if (typeof exportsField === 'string') {
    out.push(normalizePkgRel(exportsField));
    return out;
  }
  if (typeof exportsField === 'object') {
    for (const val of Object.values(exportsField)) {
      collectExportsPaths(val, out);
    }
  }
  return out;
}

function collectDeclaredEntryPaths(pkg) {
  const entries = new Set();
  if (typeof pkg.main === 'string' && pkg.main.trim()) {
    entries.add(normalizePkgRel(pkg.main));
  }
  if (typeof pkg.bin === 'string' && pkg.bin.trim()) {
    entries.add(normalizePkgRel(pkg.bin));
  } else if (pkg.bin && typeof pkg.bin === 'object') {
    for (const v of Object.values(pkg.bin)) {
      if (typeof v === 'string' && v.trim()) entries.add(normalizePkgRel(v));
    }
  }
  for (const p of collectExportsPaths(pkg.exports)) {
    if (p && !p.includes('*')) entries.add(p);
  }
  return [...entries];
}

function parsePackFiles(stdout) {
  const text = String(stdout || '').trim();
  if (!text) return null;
  const parsed = JSON.parse(text);
  const item = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!item || !Array.isArray(item.files)) return null;
  return item.files.map((f) => normalizePkgRel(f.path));
}

function getHeadTags(projectRoot) {
  const res = spawnSync('git', ['tag', '--points-at', 'HEAD'], {
    cwd: projectRoot,
    env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(projectRoot) },
    encoding: 'utf8',
    timeout: 10000,
  });
  if (res.error || res.status !== 0) return [];
  return String(res.stdout || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * 离线校验 npm pack 产物完整性、隐私安全性与版本/tag 对齐情况。
 * @param {string} projectRoot
 * @param {{ expectedTag?: string, packFilesOverride?: string[] }} [options]
 */
export function checkPackIntegrity(projectRoot, options = {}) {
  const absRoot = path.resolve(projectRoot || process.cwd());
  const pkgPath = path.join(absRoot, 'package.json');
  if (!fs.existsSync(pkgPath)) {
    return {
      tool: 'dsh-hardgate',
      command: 'check-pack',
      projectRoot: absRoot,
      status: 'PASS',
      skipped: true,
      reason: '未检测到 package.json，跳过 npm 打包检查。',
      packedCount: 0,
      missingEntries: [],
      forbiddenFiles: [],
      versionCheck: { status: 'PASS', message: '无 package.json' },
    };
  }

  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  } catch (err) {
    return {
      tool: 'dsh-hardgate',
      command: 'check-pack',
      projectRoot: absRoot,
      status: 'BLOCK',
      skipped: false,
      reason: `package.json 解析失败：${err.message}`,
      packedCount: 0,
      missingEntries: [],
      forbiddenFiles: [],
      versionCheck: { status: 'BLOCK', message: '无法读取版本号' },
    };
  }

  let packedFiles = Array.isArray(options.packFilesOverride)
    ? options.packFilesOverride.map(normalizePkgRel)
    : null;

function resolveTrustedNpmCli(projectRoot) {
  const absRoot = path.resolve(projectRoot || process.cwd());
  const candidates = [];
  if (process.env.npm_execpath && typeof process.env.npm_execpath === 'string') {
    candidates.push(path.resolve(process.env.npm_execpath));
  }
  const nodeDir = path.dirname(process.execPath);
  candidates.push(
    path.join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  );
  for (const cand of candidates) {
    try {
      const relToRepo = path.relative(absRoot, cand);
      const insideRepo = relToRepo === '' || (!relToRepo.startsWith('..') && !path.isAbsolute(relToRepo));
      if (insideRepo) continue;
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    } catch {
      /* continue */
    }
  }
  return null;
}

  if (!packedFiles) {
    const npmCli = resolveTrustedNpmCli(absRoot);
    if (!npmCli) {
      return {
        tool: 'dsh-hardgate',
        command: 'check-pack',
        projectRoot: absRoot,
        status: 'BLOCK',
        skipped: false,
        reason: '未找到受信任的系统 npm-cli.js（拒绝通过 shell 调用仓库本地 npm/npm.cmd 以防供应链 RCE）。',
        packedCount: 0,
        missingEntries: [],
        forbiddenFiles: [],
        versionCheck: { status: 'PASS', message: '未完成打包模拟' },
      };
    }
    const packRes = spawnSync(
      process.execPath,
      [npmCli, 'pack', '--dry-run', '--json', '--ignore-scripts'],
      {
        cwd: absRoot,
        encoding: 'utf8',
        shell: false,
        timeout: 30000,
        maxBuffer: 4 * 1024 * 1024,
      },
    );
    if (packRes.error || packRes.status !== 0) {
      return {
        tool: 'dsh-hardgate',
        command: 'check-pack',
        projectRoot: absRoot,
        status: 'BLOCK',
        skipped: false,
        reason: `npm pack --dry-run --ignore-scripts 执行失败：${(packRes.error && packRes.error.message) || packRes.stderr || `exit ${packRes.status}`}`,
        packedCount: 0,
        missingEntries: [],
        forbiddenFiles: [],
        versionCheck: { status: 'PASS', message: '未完成打包模拟' },
      };
    }
    try {
      packedFiles = parsePackFiles(packRes.stdout);
    } catch (err) {
      return {
        tool: 'dsh-hardgate',
        command: 'check-pack',
        projectRoot: absRoot,
        status: 'BLOCK',
        skipped: false,
        reason: `无法解析 npm pack 输出 JSON：${err.message}`,
        packedCount: 0,
        missingEntries: [],
        forbiddenFiles: [],
        versionCheck: { status: 'PASS', message: '未完成打包模拟' },
      };
    }
  }

  if (!Array.isArray(packedFiles)) {
    return {
      tool: 'dsh-hardgate',
      command: 'check-pack',
      projectRoot: absRoot,
      status: 'BLOCK',
      skipped: false,
      reason: 'npm pack 未返回有效文件列表。',
      packedCount: 0,
      missingEntries: [],
      forbiddenFiles: [],
      versionCheck: { status: 'PASS', message: '未完成打包模拟' },
    };
  }

  const packedSet = new Set(packedFiles);
  const declaredEntries = collectDeclaredEntryPaths(pkg);
  const missingEntries = declaredEntries.filter((entry) => !packedSet.has(entry));

  const forbiddenFiles = [];
  for (const file of packedFiles) {
    const hit = FORBIDDEN_PATTERNS.find((rule) => rule.re.test(file));
    if (hit) {
      forbiddenFiles.push({ file, rule: hit.label });
    }
  }

  const pkgVersion = typeof pkg.version === 'string' ? pkg.version.trim() : '';
  const expectedTag = typeof options.expectedTag === 'string' ? options.expectedTag.trim() : '';
  let versionCheck = { status: 'PASS', message: `package.json 版本：${pkgVersion || '<empty>'}` };

  if (expectedTag) {
    const normalizedTag = expectedTag.replace(/^v/i, '');
    if (normalizedTag !== pkgVersion) {
      versionCheck = {
        status: 'BLOCK',
        message: `期望 tag ${expectedTag} 与 package.json 版本 ${pkgVersion} 不一致`,
      };
    } else {
      versionCheck = {
        status: 'PASS',
        message: `期望 tag ${expectedTag} 与 package.json 版本 ${pkgVersion} 一致`,
      };
    }
  } else {
    const headTags = getHeadTags(absRoot);
    if (headTags.length > 0) {
      const matched = headTags.some((t) => t.replace(/^v/i, '') === pkgVersion);
      if (!matched) {
        versionCheck = {
          status: 'WARN',
          message: `当前 HEAD 的 git tag（${headTags.join(', ')}）与 package.json 版本 ${pkgVersion} 不一致`,
        };
      } else {
        versionCheck = {
          status: 'PASS',
          message: `HEAD 标签与 package.json 版本 ${pkgVersion} 一致`,
        };
      }
    }
  }

  const hasBlock = missingEntries.length > 0 || forbiddenFiles.length > 0 || versionCheck.status === 'BLOCK';
  const hasWarn = versionCheck.status === 'WARN';
  const status = hasBlock ? 'BLOCK' : hasWarn ? 'WARN' : 'PASS';

  return {
    tool: 'dsh-hardgate',
    command: 'check-pack',
    projectRoot: absRoot,
    packageName: pkg.name || '',
    packageVersion: pkgVersion,
    status,
    skipped: false,
    packedCount: packedFiles.length,
    declaredEntries,
    missingEntries,
    forbiddenFiles,
    versionCheck,
  };
}

/**
 * 将 check-pack 结果渲染为大白话摘要。
 * @param {object} res
 * @returns {string}
 */
export function formatPackGuardMarkdown(res = {}) {
  if (res.skipped) {
    return `✅ ${res.reason}`;
  }
  const headline =
    res.status === 'BLOCK'
      ? '🛑 打包检查已拦下：发包前必须先修好以下问题'
      : res.status === 'WARN'
        ? '⚠️ 打包基本正常，但有版本提醒'
        : `✅ 打包检查通过：共 ${res.packedCount} 个文件，入口齐全、无敏感残留`;

  const lines = [headline];
  if (res.missingEntries && res.missingEntries.length > 0) {
    lines.push(`- 🛑 漏打入口文件：${res.missingEntries.join('、')}（请检查 package.json 的 files 字段）`);
  }
  if (res.forbiddenFiles && res.forbiddenFiles.length > 0) {
    for (const f of res.forbiddenFiles) {
      lines.push(`- 🛑 误带敏感/内部文件：${f.file}（命中：${f.rule}）`);
    }
  }
  if (res.versionCheck && res.versionCheck.message) {
    const icon = res.versionCheck.status === 'BLOCK' ? '🛑' : res.versionCheck.status === 'WARN' ? '⚠️' : '✅';
    lines.push(`- ${icon} 版本对齐：${res.versionCheck.message}`);
  }
  if (res.reason) {
    lines.push(`- 说明：${res.reason}`);
  }
  return lines.join('\n');
}
