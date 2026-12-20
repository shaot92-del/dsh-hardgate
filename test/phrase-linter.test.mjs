import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { lintReportText } from '../lib/guards/phrase-linter.js';

describe('phrase-linter (LR-04 & LR-08)', () => {
  it('命中绝对词且缺少六要素时默认返回 WARN，显式 action=block 返回 BLOCK', () => {
    const res = lintReportText('本次检查已实现全仓清零，零明文，全部通过！', DEFAULT_CONFIG.phraseLinter);
    assert.equal(res.status, 'WARN');
    assert.equal(res.violations.length, 1);
    assert.equal(res.violations[0].ruleId, 'LR-04');
    assert.ok(res.violations[0].missingFields.includes('对象范围'));
    assert.ok(res.violations[0].missingFields.includes('证据路径'));

    const strictRes = lintReportText('本次检查已实现全仓清零！', {
      ...DEFAULT_CONFIG.phraseLinter,
      action: 'block',
    });
    assert.equal(strictRes.status, 'BLOCK');
  });

  it('命中绝对词但完整附带六要素时返回 PASS', () => {
    const text = [
      '本次扫描结论：全仓清零。',
      '- 对象范围：release-evidence-1.0',
      '- 文件数：12',
      '- 规则版本：dsh-hardgate/1.0',
      '- 排除项：node_modules',
      '- 检查时间：2026-12-20T01:00:00Z',
      '- 证据路径：gate-report.json',
    ].join('\n');
    const res = lintReportText(text, DEFAULT_CONFIG.phraseLinter);
    assert.equal(res.status, 'PASS');
  });

  it('命中空口道歉且缺少四要素时默认 WARN、严格模式 BLOCK，补齐四要素后 PASS', () => {
    const bad = '抱歉，这是我的问题，管理失职，下次一定注意。';
    const r1 = lintReportText(bad, DEFAULT_CONFIG.phraseLinter);
    assert.equal(r1.status, 'WARN');
    assert.equal(r1.violations[0].ruleId, 'LR-08');

    const r1Strict = lintReportText(bad, { ...DEFAULT_CONFIG.phraseLinter, action: 'block' });
    assert.equal(r1Strict.status, 'BLOCK');

    const good = [
      '复盘（我的问题）：',
      '- 错误动作与时间：2026-12-20 01:00 未跑扫描直接归档',
      '- 影响范围：release-evidence-1.0',
      '- 补上的硬门禁：启用 LR-05 机械阻断',
      '- 验证结果：hardgate_verify PASS',
    ].join('\n');
    const r2 = lintReportText(good, DEFAULT_CONFIG.phraseLinter);
    assert.equal(r2.status, 'PASS');
  });

  it('围栏代码块和行内代码中的高危词示例不触发误报', () => {
    const doc = '规则说明中提到了 `全仓清零` 示例：\n```json\n{"triggers":["我的问题","抱歉"]}\n```\n正文未做任何绝对化承诺。';
    const res = lintReportText(doc, DEFAULT_CONFIG.phraseLinter);
    assert.equal(res.status, 'PASS');
  });
});
