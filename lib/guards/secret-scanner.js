// LR-05：证据、备份与文本防泄密扫描器（0 Token）。
// 强制对命中片段打码，确保门禁报告本身不会成为二次泄密源。

import fs from 'node:fs';
import path from 'node:path';

const PRIVATE_IP_RE = /\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b/g;
const PERSONAL_PATH_RE = /(?:[A-Za-z]:[\\/]Users[\\/][^\\/\s"'`<>|]+|\/(?:Users|home)\/[^/\s"'`<>|]+)/g;
const EXAMPLE_MARKER_RE = /(?:hardgate-ignore|example|placeholder|<your[-_a-z0-9]*>|xxx{2,})/i;

/**
 * 对敏感命中文案强制脱敏打码，防止报告二次泄密。
 * @param {string} raw
 * @returns {string}
 */
export function redactSecret(raw) {
  const s = String(raw || '');
  if (s.length <= 6) return '***';
  return `${s.slice(0, 4)}***${s.slice(-2)}`;
}

function globToRegex(pattern) {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function isLikelyBinary(buf) {
  const len = Math.min(buf.length, 4096);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function shouldIgnore(relPath, ignorePatterns) {
  const norm = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = norm.split('/');
  for (const ig of ignorePatterns) {
    const cleanIg = String(ig || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (!cleanIg) continue;
    const re = globToRegex(cleanIg);
    if (re.test(norm) || parts.some((p) => re.test(p))) {
      return true;
    }
  }
  return false;
}

/**
 * 扫描一段纯文本中的密钥、凭据、内网 IP 与个人路径。
 * @param {string} text
 * @param {object} secretsConfig
 * @param {{ fileLabel?: string }} [opts]
 * @returns {Array<{ ruleId: string, kind: string, file: string, line: number, redacted: string }>}
 */
export function scanTextForSecrets(text, secretsConfig = {}, opts = {}) {
  if (!text || typeof text !== 'string') return [];
  const fileLabel = opts.fileLabel || '<text>';
  const findings = [];
  const lines = text.split(/\r?\n/);

  const customRegexes = (Array.isArray(secretsConfig.patterns) ? secretsConfig.patterns : [])
    .map((p) => {
      try {
        return { raw: p, re: new RegExp(p, 'g') };
      } catch {
        return null;
      }
    })
    .filter(Boolean);

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (!line || EXAMPLE_MARKER_RE.test(line)) continue;
    const lineNo = idx + 1;

    for (const { raw, re } of customRegexes) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(line)) !== null) {
        findings.push({
          ruleId: 'LR-05',
          kind: `pattern:${raw}`,
          severity: 'credential',
          file: fileLabel,
          line: lineNo,
          redacted: redactSecret(m[0]),
        });
        if (m[0].length === 0) re.lastIndex++;
      }
    }

    if (secretsConfig.checkPrivateIp !== false) {
      PRIVATE_IP_RE.lastIndex = 0;
      let m;
      while ((m = PRIVATE_IP_RE.exec(line)) !== null) {
        findings.push({
          ruleId: 'LR-05',
          kind: 'private-ip',
          severity: 'non-credential',
          file: fileLabel,
          line: lineNo,
          redacted: redactSecret(m[0]),
        });
      }
    }

    if (secretsConfig.checkPersonalPaths !== false) {
      PERSONAL_PATH_RE.lastIndex = 0;
      let m;
      while ((m = PERSONAL_PATH_RE.exec(line)) !== null) {
        findings.push({
          ruleId: 'LR-05',
          kind: 'personal-path',
          severity: 'non-credential',
          file: fileLabel,
          line: lineNo,
          redacted: redactSecret(m[0]),
        });
      }
    }
  }

  return findings;
}

/**
 * 按凭据与非凭据（个人路径/内网 IP）分级计算 LR-05 状态。
 * 凭据命中默认 BLOCK，个人路径与内网 IP 默认 WARN（降低误报）。
 * @param {Array<{ severity?: string, kind?: string }>} findings
 * @param {object} [secretsConfig]
 * @returns {{ status: 'PASS'|'WARN'|'BLOCK', blockingCount: number, warningCount: number }}
 */
export function resolveSecretFindingsStatus(findings, secretsConfig = {}) {
  if (!Array.isArray(findings) || findings.length === 0) {
    return { status: 'PASS', blockingCount: 0, warningCount: 0 };
  }
  const credBlocks = secretsConfig.action !== 'warn';
  const nonCredBlocks = secretsConfig.nonCredentialAction === 'block';
  let blockingCount = 0;
  let warningCount = 0;
  for (const f of findings) {
    const isNonCred = f && (f.severity === 'non-credential' || f.kind === 'private-ip' || f.kind === 'personal-path');
    if (isNonCred ? nonCredBlocks : credBlocks) {
      blockingCount++;
    } else {
      warningCount++;
    }
  }
  return {
    status: blockingCount > 0 ? 'BLOCK' : 'WARN',
    blockingCount,
    warningCount,
  };
}

/**
 * 解析项目根目录下匹配 scanDirs（支持 * 通配符，如 release-evidence-*）的目标路径。
 * @param {string} projectRoot
 * @param {string[]} scanDirs
 * @returns {string[]}
 */
export function resolveScanTargets(projectRoot, scanDirs = []) {
  const root = path.resolve(projectRoot);
  const targets = new Set();
  let topEntries = [];
  try {
    topEntries = fs.readdirSync(root, { withFileTypes: true });
  } catch {
    return [];
  }

  for (const dirSpec of scanDirs) {
    if (!dirSpec || typeof dirSpec !== 'string') continue;
    if (dirSpec === '.' || dirSpec === './') {
      targets.add(root);
      continue;
    }
    if (dirSpec.includes('*') || dirSpec.includes('?')) {
      const re = globToRegex(dirSpec);
      for (const entry of topEntries) {
        if (re.test(entry.name)) {
          targets.add(path.join(root, entry.name));
        }
      }
    } else {
      const abs = path.resolve(root, dirSpec);
      if (fs.existsSync(abs)) {
        targets.add(abs);
      }
    }
  }
  return [...targets];
}

/**
 * 递归扫描指定目录/文件列表中的敏感信息。
 * @param {string} projectRoot
 * @param {object} secretsConfig
 * @param {{ explicitDirs?: string[] }} [opts]
 * @returns {{ status: 'PASS'|'BLOCK'|'WARN', scannedFiles: number, skippedFiles: number, scannedTargets: string[], findings: Array<object> }}
 */
export function scanDirectoriesForSecrets(projectRoot, secretsConfig = {}, opts = {}) {
  const root = path.resolve(projectRoot);
  const scanDirs = Array.isArray(opts.explicitDirs) && opts.explicitDirs.length > 0
    ? opts.explicitDirs
    : (Array.isArray(secretsConfig.scanDirs) ? secretsConfig.scanDirs : []);
  const ignorePaths = Array.isArray(secretsConfig.ignorePaths) ? secretsConfig.ignorePaths : ['.git', 'node_modules'];
  const maxFileBytes = Number(secretsConfig.maxFileBytes) || 1024 * 1024;

  const targets = resolveScanTargets(root, scanDirs);
  const findings = [];
  let scannedFiles = 0;
  let skippedFiles = 0;

  const walk = (absPath) => {
    const rel = path.relative(root, absPath).replace(/\\/g, '/');
    if (rel && shouldIgnore(rel, ignorePaths)) {
      skippedFiles++;
      return;
    }
    let stat;
    try {
      stat = fs.lstatSync(absPath);
    } catch {
      skippedFiles++;
      return;
    }
    if (stat.isSymbolicLink()) {
      skippedFiles++;
      return;
    }
    if (stat.isDirectory()) {
      let entries;
      try {
        entries = fs.readdirSync(absPath);
      } catch {
        skippedFiles++;
        return;
      }
      for (const name of entries) {
        walk(path.join(absPath, name));
      }
      return;
    }
    if (!stat.isFile()) return;
    if (stat.size > maxFileBytes) {
      skippedFiles++;
      return;
    }
    let buf;
    try {
      buf = fs.readFileSync(absPath);
    } catch {
      skippedFiles++;
      return;
    }
    if (isLikelyBinary(buf)) {
      skippedFiles++;
      return;
    }
    scannedFiles++;
    const text = buf.toString('utf8');
    const fileFindings = scanTextForSecrets(text, secretsConfig, { fileLabel: rel || path.basename(absPath) });
    findings.push(...fileFindings);
  };

  for (const target of targets) {
    walk(target);
  }

  const summary = resolveSecretFindingsStatus(findings, secretsConfig);
  return {
    status: summary.status,
    blockingCount: summary.blockingCount,
    warningCount: summary.warningCount,
    scannedFiles,
    skippedFiles,
    scannedTargets: targets.map((t) => path.relative(root, t).replace(/\\/g, '/') || '.'),
    findings,
  };
}
