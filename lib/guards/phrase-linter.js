// LR-04（反以偏概全绝对词）& LR-08（防空口滑跪道歉）机械校验器（0 Token）。

import fs from 'node:fs';
import path from 'node:path';

/**
 * 去除 Markdown 围栏代码块与行内代码，避免规则说明示例触发误报。
 * @param {string} text
 * @returns {string}
 */
function stripCodeBlocks(text) {
  return text
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`\n]+`/g, ' ');
}

/**
 * 校验单段文本是否命中 LR-04 绝对化结论或 LR-08 空口道歉且缺少必需字段。
 * @param {string} text
 * @param {object} linterConfig
 * @param {{ label?: string }} [opts]
 * @returns {{ status: 'PASS'|'BLOCK', violations: Array<{ ruleId: string, category: string, label: string, triggers: string[], missingFields: string[] }> }}
 */
export function lintReportText(text, linterConfig = {}, opts = {}) {
  if (!text || typeof text !== 'string') {
    return { status: 'PASS', violations: [] };
  }
  const label = opts.label || '<text>';
  const scanTarget = linterConfig.ignoreCodeBlocks === false ? text : stripCodeBlocks(text);
  const violations = [];

  const checkCategory = (ruleId, category, ruleSpec) => {
    if (!ruleSpec || !Array.isArray(ruleSpec.triggers) || ruleSpec.triggers.length === 0) return;
    const matchedTriggers = ruleSpec.triggers.filter((kw) => kw && scanTarget.includes(kw));
    if (matchedTriggers.length === 0) return;

    const requiredFields = Array.isArray(ruleSpec.requiredFields) ? ruleSpec.requiredFields : [];
    const missingFields = requiredFields.filter((field) => field && !text.includes(field));
    if (missingFields.length > 0) {
      violations.push({
        ruleId,
        category,
        label,
        triggers: matchedTriggers,
        missingFields,
      });
    }
  };

  checkCategory('LR-04', 'absoluteClaims', linterConfig.absoluteClaims);
  checkCategory('LR-08', 'apologyCheck', linterConfig.apologyCheck);

  const violationStatus = linterConfig.action === 'block' ? 'BLOCK' : 'WARN';
  return {
    status: violations.length > 0 ? violationStatus : 'PASS',
    violations,
  };
}

/**
 * 批量扫描配置文件中指定或额外传入的汇报文件列表。
 * @param {string} projectRoot
 * @param {object} linterConfig
 * @param {{ files?: string[] }} [opts]
 * @returns {{ status: 'PASS'|'WARN'|'BLOCK', scannedFiles: number, violations: Array<object> }}
 */
export function lintReportFiles(projectRoot, linterConfig = {}, opts = {}) {
  const root = path.resolve(projectRoot);
  const files = Array.isArray(opts.files) && opts.files.length > 0
    ? opts.files
    : (Array.isArray(linterConfig.scanFiles) ? linterConfig.scanFiles : []);

  const violations = [];
  let scannedFiles = 0;

  for (const rel of files) {
    if (!rel || typeof rel !== 'string') continue;
    const abs = path.resolve(root, rel);
    if (!fs.existsSync(abs)) continue;
    try {
      const stat = fs.statSync(abs);
      if (!stat.isFile()) continue;
      const content = fs.readFileSync(abs, 'utf8');
      scannedFiles++;
      const res = lintReportText(content, linterConfig, { label: path.relative(root, abs).replace(/\\/g, '/') });
      violations.push(...res.violations);
    } catch {
      /* 忽略不可读文件 */
    }
  }

  const violationStatus = linterConfig.action === 'block' ? 'BLOCK' : 'WARN';
  return {
    status: violations.length > 0 ? violationStatus : 'PASS',
    scannedFiles,
    violations,
  };
}
