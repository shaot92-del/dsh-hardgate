// 人类审批与人工放行审计台账（.dsh/audit.jsonl，0 Token，只追加）。
// 记录每次经 DSH 原生 ask 弹窗由人类“允许一次”放行的受保护规则文件改动，供体检报告标注 HUMAN_OVERRIDE ×N。

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_AUDIT_LOG_REL_PATH = '.dsh/audit.jsonl';

function computeEntryHash(prevHash, recordWithoutHash) {
  return createHash('sha256')
    .update(`${prevHash || 'GENESIS'}\n${JSON.stringify(recordWithoutHash)}`, 'utf8')
    .digest('hex');
}

function readLastEntryHash(absPath) {
  if (!fs.existsSync(absPath)) return 'GENESIS';
  try {
    const raw = fs.readFileSync(absPath, 'utf8');
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    for (let i = lines.length - 1; i >= 0; i--) {
      try {
        const parsed = JSON.parse(lines[i]);
        if (parsed && typeof parsed === 'object' && typeof parsed.entryHash === 'string' && parsed.entryHash) {
          return parsed.entryHash;
        }
      } catch {
        /* continue */
      }
    }
  } catch {
    /* ignore */
  }
  return 'GENESIS';
}

/**
 * 向项目 .dsh/audit.jsonl 追加一条带 SHA-256 哈希链的结构化审计记录。
 * @param {string} projectRoot
 * @param {object} entry
 * @returns {{ ok: boolean, path: string, entry?: object, error?: string }}
 */
export function appendAuditEntry(projectRoot, entry = {}) {
  const root = path.resolve(projectRoot || process.cwd());
  const absPath = path.resolve(root, DEFAULT_AUDIT_LOG_REL_PATH);
  const prevHash = readLastEntryHash(absPath);
  const baseRecord = {
    ts: new Date().toISOString(),
    ...entry,
    prevHash,
  };
  const record = {
    ...baseRecord,
    entryHash: computeEntryHash(prevHash, baseRecord),
  };
  try {
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.appendFileSync(absPath, JSON.stringify(record) + '\n', 'utf8');
    return { ok: true, path: absPath, entry: record };
  } catch (err) {
    return { ok: false, path: absPath, error: (err && err.message) || String(err) };
  }
}

/**
 * 读取 .dsh/audit.jsonl，汇总 HUMAN_OVERRIDE 次数、损坏行数与哈希链完整性。
 * @param {string} projectRoot
 * @param {{ maxRecent?: number }} [opts]
 * @returns {{ exists: boolean, path: string, absPath: string, totalEntries: number, humanOverrideCount: number, corruptLines: number, chainBroken: boolean, badge: string|null, recentOverrides: Array<object> }}
 */
export function readAuditSummary(projectRoot, opts = {}) {
  const root = path.resolve(projectRoot || process.cwd());
  const absPath = path.resolve(root, DEFAULT_AUDIT_LOG_REL_PATH);
  const maxRecent = Number(opts.maxRecent) > 0 ? Number(opts.maxRecent) : 10;

  if (!fs.existsSync(absPath)) {
    return {
      exists: false,
      path: DEFAULT_AUDIT_LOG_REL_PATH,
      absPath,
      totalEntries: 0,
      humanOverrideCount: 0,
      corruptLines: 0,
      chainBroken: false,
      badge: null,
      recentOverrides: [],
    };
  }

  let raw = '';
  try {
    raw = fs.readFileSync(absPath, 'utf8');
  } catch {
    return {
      exists: true,
      path: DEFAULT_AUDIT_LOG_REL_PATH,
      absPath,
      totalEntries: 0,
      humanOverrideCount: 0,
      corruptLines: 1,
      chainBroken: true,
      badge: null,
      recentOverrides: [],
    };
  }

  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const overrides = [];
  let totalEntries = 0;
  let corruptLines = 0;
  let legacyUnverifiedCount = 0;
  let chainBroken = false;
  let lastHashed = null;

  for (const line of lines) {
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === 'object') {
        totalEntries++;
        if (typeof parsed.entryHash === 'string' && parsed.entryHash) {
          const { entryHash, ...rest } = parsed;
          const expectedPrev = lastHashed || 'GENESIS';
          if (parsed.prevHash !== expectedPrev) {
            chainBroken = true;
          }
          const recomputed = computeEntryHash(parsed.prevHash, rest);
          if (recomputed !== entryHash) {
            chainBroken = true;
          }
          lastHashed = entryHash;
        } else {
          legacyUnverifiedCount++;
        }
        if (parsed.event === 'HUMAN_OVERRIDE') {
          overrides.push(parsed);
        }
      } else {
        corruptLines++;
      }
    } catch {
      corruptLines++;
    }
  }

  const humanOverrideCount = overrides.length;
  return {
    exists: true,
    path: DEFAULT_AUDIT_LOG_REL_PATH,
    absPath,
    totalEntries,
    humanOverrideCount,
    corruptLines,
    legacyUnverifiedCount,
    chainBroken,
    badge: humanOverrideCount > 0 ? `HUMAN_OVERRIDE ×${humanOverrideCount}` : null,
    recentOverrides: overrides.slice(-maxRecent),
  };
}
