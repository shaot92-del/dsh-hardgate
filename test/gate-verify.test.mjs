import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runGateVerify } from '../lib/tools/gate-verify.js';
import { buildSemanticReviewPrompt } from '../lib/reviewer/semantic-prompt.js';

describe('gate-verify & semantic-prompt & CLI', () => {
  it('端到端运行 runGateVerify：发现泄密与空口汇报时 BLOCK，落盘脱敏 gate-report.json，并阻断进入语义终审', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-e2e-'));
    try {
      const evDir = path.join(dir, 'release-evidence-1.0');
      fs.mkdirSync(evDir, { recursive: true });
      const secretVal = 'sk-VeryRealSecretValue9876543210';
      fs.writeFileSync(path.join(evDir, 'config.dump'), `token=${secretVal}\n`);
      fs.writeFileSync(path.join(dir, 'report.md'), '本次发版全仓清零，全部通过！');

      const report = runGateVerify({
        projectRoot: dir,
        reportFiles: ['report.md'],
        writeReportPath: 'out/gate-report.json',
      });

      assert.equal(report.verdict, 'BLOCK');
      assert.ok(report.blockingReasons.some((r) => r.includes('LR-05')));
      assert.ok(report.blockingReasons.some((r) => r.includes('LR-04/LR-08')));

      // 验证落盘报告存在且不含明文密钥
      const written = fs.readFileSync(path.join(dir, 'out/gate-report.json'), 'utf8');
      assert.equal(written.includes(secretVal), false);

      // 机械门禁未通过时禁止进入 Phase 3 语义终审
      const sem = buildSemanticReviewPrompt({ gateReport: report });
      assert.equal(sem.ready, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('机械门禁通过后允许生成无状态只读语义终审 Prompt', () => {
    const sem = buildSemanticReviewPrompt({
      projectName: 'demo-plugin',
      targetVersion: '1.0.0',
      gateReport: { verdict: 'PASS' },
      evidencePaths: ['README.md', 'gate-report.json'],
    });
    assert.equal(sem.ready, true);
    assert.ok(sem.prompt.includes('严格只读'));
    assert.ok(sem.prompt.includes('LR-02'));
    assert.ok(sem.prompt.includes('LR-03'));
  });

  it('独立 CLI init 与 verify 可正常退出并返回预期退出码', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cli-'));
    const cliPath = path.resolve('bin/dsh-hardgate.mjs');
    try {
      const initRun = spawnSync(process.execPath, [cliPath, 'init', '--root', dir], { encoding: 'utf8' });
      assert.equal(initRun.status, 0);
      assert.equal(fs.existsSync(path.join(dir, '.dsh-gates.json')), true);

      const verifyRun = spawnSync(process.execPath, [cliPath, 'verify', '--root', dir], { encoding: 'utf8' });
      assert.equal(verifyRun.status, 0);
      const parsed = JSON.parse(verifyRun.stdout);
      assert.ok(parsed.verdict === 'PASS' || parsed.verdict === 'WARN');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
