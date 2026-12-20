// memory-guard：监控规则与门禁配置文件行数/体积，防止超长被宿主上下文静默截断。

import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_MEMORY_GUARD_FILES = Object.freeze([
  'AGENTS.md',
  '.dsh-gates.json',
  'docs/waivers.json',
]);

/**
 * 检查项目内规则文件是否超出行数或字节阈值。
 * @param {string} projectRoot
 * @param {object} memoryGuardConfig
 * @returns {{ status: 'PASS'|'WARN'|'BLOCK', filesChecked: number, findings: Array<{ ruleId: string, file: string, lines: number, bytes: number, message: string }> }}
 */
export function checkRuleFilesHealth(projectRoot, memoryGuardConfig = {}) {
  if (memoryGuardConfig && memoryGuardConfig.enabled === false) {
    return { status: 'PASS', filesChecked: 0, findings: [] };
  }

  const root = path.resolve(projectRoot);
  const files =
    Array.isArray(memoryGuardConfig.files) && memoryGuardConfig.files.length > 0
      ? memoryGuardConfig.files
      : [...DEFAULT_MEMORY_GUARD_FILES];
  const maxLines = Number(memoryGuardConfig.maxLines) || 300;
  const maxBytes = Number(memoryGuardConfig.maxBytes) || 32 * 1024;
  const action = memoryGuardConfig.action === 'block' ? 'BLOCK' : 'WARN';

  const findings = [];
  let filesChecked = 0;

  for (const rel of files) {
    if (!rel || typeof rel !== 'string') continue;
    const abs = path.resolve(root, rel);
    if (!fs.existsSync(abs)) continue;
    try {
      const stat = fs.statSync(abs);
      if (!stat.isFile()) continue;
      const content = fs.readFileSync(abs, 'utf8');
      const lines = content.length === 0 ? 0 : content.split(/\r?\n/).length;
      const bytes = stat.size;
      filesChecked++;

      if (lines > maxLines || bytes > maxBytes) {
        findings.push({
          ruleId: 'MEMORY-GUARD',
          file: rel.replace(/\\/g, '/'),
          lines,
          bytes,
          message: `规则文件 ${rel} 当前 ${lines} 行 / ${bytes} 字节，超出阈值（${maxLines} 行 / ${maxBytes} 字节），存在被宿主上下文静默截断风险。`,
        });
      }
    } catch {
      /* 忽略不可读文件 */
    }
  }

  return {
    status: findings.length > 0 ? action : 'PASS',
    filesChecked,
    findings,
  };
}
