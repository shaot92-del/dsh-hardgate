import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import {
  analyzeGitDiffForFakeGreen,
  evaluateExecutionOutput,
} from '../lib/guards/fake-green.js';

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

  it('拦住测试文件净删断言、注释断言与新增 .skip，放行增删平衡的正常重构', () => {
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
});
