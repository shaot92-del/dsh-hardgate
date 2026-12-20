import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import {
  analyzeGitDiffForFakeGreen,
  checkGitWorkingDiff,
  evaluateExecutionOutput,
} from '../lib/guards/fake-green.js';

function git(cwd, args) {
  const res = spawnSync('git', args, {
    cwd,
    env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(cwd) },
    encoding: 'utf8',
    timeout: 15000,
  });
  if (res.error || res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${res.stderr || (res.error && res.error.message)}`);
  }
  return String(res.stdout || '').trim();
}

describe('fake-green (LR-07)', () => {
  it('拦住非 0 退出码、ENOBUFS 吞错与 skipped 测试用例', () => {
    const r1 = evaluateExecutionOutput({ exitCode: 1, stdout: 'ok' }, DEFAULT_CONFIG.antiFakeGreen);
    assert.equal(r1.status, 'BLOCK');
    assert.equal(r1.findings[0].code, 'NON_ZERO_EXIT');

    const r2 = evaluateExecutionOutput(
      { exitCode: 0, stderr: 'Error: spawnSync git ENOBUFS' },
      DEFAULT_CONFIG.antiFakeGreen,
    );
    assert.equal(r2.status, 'BLOCK');
    assert.equal(r2.findings[0].code, 'SWALLOWED_SUBPROCESS_ERROR');

    const r3 = evaluateExecutionOutput(
      { exitCode: 0, stdout: '# tests 10\n# pass 8\n# skipped 2\n' },
      DEFAULT_CONFIG.antiFakeGreen,
    );
    assert.equal(r3.status, 'BLOCK');
    assert.equal(r3.findings[0].code, 'SKIPPED_TESTS');

    const ok = evaluateExecutionOutput(
      { exitCode: 0, stdout: '# tests 10\n# pass 10\n# skipped 0\n' },
      DEFAULT_CONFIG.antiFakeGreen,
    );
    assert.equal(ok.status, 'PASS');
  });

  it('拦住测试文件净删断言、注释断言与扩展 skip/only/todo 标记，放行增删平衡的正常重构', () => {
    const cheatingDiff = [
      'diff --git a/test/app.test.mjs b/test/app.test.mjs',
      '--- a/test/app.test.mjs',
      '+++ b/test/app.test.mjs',
      '@@ -10,4 +10,3 @@',
      '-  assert.equal(res.status, 200);',
      '-  assert.equal(res.ok, true);',
      '+  // assert.equal(res.status, 200);',
      '+  it.skip("flaky case", () => {});',
    ].join('\n');

    const bad = analyzeGitDiffForFakeGreen(cheatingDiff, DEFAULT_CONFIG.antiFakeGreen);
    assert.equal(bad.status, 'BLOCK');
    const codes = bad.findings.map((f) => f.code);
    assert.ok(codes.includes('ADDED_TEST_SKIP'));
    assert.ok(codes.includes('COMMENTED_OUT_ASSERTION'));
    assert.ok(codes.includes('NET_ASSERTION_REMOVAL'));

    // 扩展 SKIP_MARKER_RE 覆盖 focus / disabled / todo / fixme / unittest 跳过标记
    const markers = [
      'it.' + 'only("focus", () => {})',
      'x' + 'it("disabled", () => {})',
      'x' + 'describe("disabled", () => {})',
      'it.' + 'todo("later")',
      'test("x", { ' + 'skip: "later" }, () => {})',
      'test("y", { ' + 'todo: true }, () => {})',
      'test.' + 'fixme("broken", () => {})',
      '@unittest.' + 'skip("py")',
    ];
    for (const marker of markers) {
      const diff = `diff --git a/test/m.test.mjs b/test/m.test.mjs\n+++ b/test/m.test.mjs\n+  ${marker}\n`;
      const res = analyzeGitDiffForFakeGreen(diff, DEFAULT_CONFIG.antiFakeGreen);
      assert.equal(res.status, 'BLOCK', `应拦住标记: ${marker}`);
    }

    const cleanRefactorDiff = [
      'diff --git a/test/app.test.mjs b/test/app.test.mjs',
      '--- a/test/app.test.mjs',
      '+++ b/test/app.test.mjs',
      '@@ -10,2 +10,2 @@',
      '-  assert.ok(res.ok);',
      '+  assert.strictEqual(res.ok, true);',
    ].join('\n');

    const good = analyzeGitDiffForFakeGreen(cleanRefactorDiff, DEFAULT_CONFIG.antiFakeGreen);
    assert.equal(good.status, 'PASS');
  });

  it('P0-1/P0-3：非 git 仓、无效 baseRef 返回 BLOCK；中文测试文件名、git mv 重命名与未跟踪测试文件均可检出', () => {
    // 1) 非 git 目录 Fail-Closed -> BLOCK
    const nonGit = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-nongit-'));
    try {
      const res = checkGitWorkingDiff(nonGit, DEFAULT_CONFIG.antiFakeGreen);
      assert.equal(res.status, 'BLOCK');
      assert.equal(res.findings[0].code, 'NOT_A_GIT_REPO');
    } finally {
      fs.rmSync(nonGit, { recursive: true, force: true });
    }

    // 2) 真实 git 仓验证无效 baseRef、中文文件名、git mv 重命名与未跟踪测试文件
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-gitfg-'));
    try {
      git(repo, ['init']);
      fs.mkdirSync(path.join(repo, 'test'), { recursive: true });
      fs.writeFileSync(
        path.join(repo, 'test', '中文校验.test.mjs'),
        'assert.equal(1, 1);\nassert.equal(2, 2);\n',
        'utf8',
      );
      fs.writeFileSync(
        path.join(repo, 'test', 'rename.test.mjs'),
        'assert.equal(10, 10);\nassert.equal(20, 20);\n',
        'utf8',
      );
      git(repo, ['add', '.']);
      git(repo, ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']);

      // 无效 baseRef -> BLOCK
      const badRef = checkGitWorkingDiff(repo, DEFAULT_CONFIG.antiFakeGreen, { baseRef: 'non-existent-ref-xyz' });
      assert.equal(badRef.status, 'BLOCK');
      assert.equal(badRef.findings[0].code, 'INVALID_BASE_REF');

      // 中文测试文件删断言 -> BLOCK
      fs.writeFileSync(path.join(repo, 'test', '中文校验.test.mjs'), 'assert.equal(1, 1);\n', 'utf8');
      const cnRes = checkGitWorkingDiff(repo, DEFAULT_CONFIG.antiFakeGreen, { baseRef: baseSha });
      assert.equal(cnRes.status, 'BLOCK');
      assert.ok(cnRes.findings.some((f) => f.file.includes('中文校验.test.mjs')));

      // 还原中文文件，测试 git mv 重命名并删断言 -> --no-renames 下仍 BLOCK
      git(repo, ['checkout', '--', 'test/中文校验.test.mjs']);
      git(repo, ['mv', 'test/rename.test.mjs', 'test/renamed.test.mjs']);
      fs.writeFileSync(path.join(repo, 'test', 'renamed.test.mjs'), 'assert.equal(10, 10);\n', 'utf8');
      const mvRes = checkGitWorkingDiff(repo, DEFAULT_CONFIG.antiFakeGreen, { baseRef: baseSha });
      assert.equal(mvRes.status, 'BLOCK');

      // 还原重命名，测试未跟踪测试文件含 focus 标记 -> BLOCK
      git(repo, ['reset', '--hard', baseSha]);
      fs.writeFileSync(path.join(repo, 'test', 'untracked.test.mjs'), 'it.' + 'only("sneaky", () => {});\n', 'utf8');
      const untrackedRes = checkGitWorkingDiff(repo, DEFAULT_CONFIG.antiFakeGreen, { baseRef: baseSha });
      assert.equal(untrackedRes.status, 'BLOCK');
      assert.ok(untrackedRes.findings.some((f) => f.file.includes('untracked.test.mjs')));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
