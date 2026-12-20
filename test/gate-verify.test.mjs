import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runGateVerify } from '../lib/tools/gate-verify.js';
import { buildSemanticReviewPrompt } from '../lib/reviewer/semantic-prompt.js';

function initTempGitRepo(dir) {
  const env = { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(dir) };
  spawnSync('git', ['init'], { cwd: dir, env, encoding: 'utf8' });
  fs.writeFileSync(path.join(dir, 'README.md'), '# temp repo\n', 'utf8');
  spawnSync('git', ['add', 'README.md'], { cwd: dir, env, encoding: 'utf8' });
  spawnSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init'], {
    cwd: dir,
    env,
    encoding: 'utf8',
  });
}

describe('gate-verify & semantic-prompt & CLI', () => {
  it('端到端运行 runGateVerify：发现泄密时 BLOCK、空口汇报默认 WARN，报告仅落盘 .dsh/ 并阻断进入语义终审', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-e2e-'));
    try {
      initTempGitRepo(dir);
      const evDir = path.join(dir, 'release-evidence-1.0');
      fs.mkdirSync(evDir, { recursive: true });
      const secretVal = 'sk-VeryRealSecretValue9876543210';
      fs.writeFileSync(path.join(evDir, 'config.dump'), `token=${secretVal}\n`);
      fs.writeFileSync(path.join(dir, 'report.md'), '本次发版全仓清零，全部通过！');

      const report = runGateVerify({
        projectRoot: dir,
        reportFiles: ['report.md'],
        writeReportPath: '.dsh/gate-report.json',
      });

      assert.equal(report.verdict, 'BLOCK');
      assert.ok(report.blockingReasons.some((r) => r.includes('LR-05')));
      assert.ok(report.warnings.some((w) => w.includes('LR-04/LR-08')));
      assert.ok(report.plainVerdict && report.plainVerdict.includes('还没做完'));
      assert.ok(Array.isArray(report.plainReasons) && report.plainReasons.length >= 2);

      // 验证落盘报告存在且不含明文密钥
      const written = fs.readFileSync(path.join(dir, '.dsh/gate-report.json'), 'utf8');
      assert.equal(written.includes(secretVal), false);

      // 机械门禁未通过时禁止进入 Phase 3 语义终审
      const sem = buildSemanticReviewPrompt({ gateReport: report });
      assert.equal(sem.ready, false);

      // P0-1：禁止将报告写入 .dsh/ 之外或覆盖受保护文件（如 .dsh-gates.json）
      const badWrite = runGateVerify({
        projectRoot: dir,
        writeReportPath: '.dsh-gates.json',
      });
      assert.equal(badWrite.verdict, 'BLOCK');
      assert.ok(badWrite.blockingReasons.some((r) => r.includes('FILE-GUARD')));
      assert.equal(fs.existsSync(path.join(dir, '.dsh-gates.json')), false);

      // P0-1：WARN 结论的 nextStep 不得宣称“机械门禁已通过”
      const warnOnly = runGateVerify({
        projectRoot: dir,
        scanDirs: ['non-existent-dir'],
        reportFiles: ['report.md'],
      });
      assert.equal(warnOnly.verdict, 'WARN');
      assert.equal(warnOnly.nextStep.includes('机械门禁已通过'), false);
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

  it('独立 CLI init 与 verify 在有效 git 仓返回 0，在非 git 仓 Fail-Closed 返回 2', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cli-'));
    const cliPath = path.resolve('bin/dsh-hardgate.mjs');
    try {
      const initRun = spawnSync(process.execPath, [cliPath, 'init', '--root', dir], { encoding: 'utf8' });
      assert.equal(initRun.status, 0);
      assert.equal(fs.existsSync(path.join(dir, '.dsh-gates.json')), true);

      // 非 git 目录按 P0-1 Fail-Closed 返回退出码 2（BLOCK）
      const nonGitVerify = spawnSync(process.execPath, [cliPath, 'verify', '--root', dir], { encoding: 'utf8' });
      assert.equal(nonGitVerify.status, 2);
      assert.equal(JSON.parse(nonGitVerify.stdout).verdict, 'BLOCK');

      // 初始化 git 仓并提交后，verify 正常返回 0（PASS）
      initTempGitRepo(dir);
      const verifyRun = spawnSync(process.execPath, [cliPath, 'verify', '--root', dir], { encoding: 'utf8' });
      assert.equal(verifyRun.status, 0);
      const parsed = JSON.parse(verifyRun.stdout);
      assert.equal(parsed.verdict, 'PASS');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
