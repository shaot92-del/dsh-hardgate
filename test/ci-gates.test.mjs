import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CRITICAL_JOBS,
  REQUIRED_CHECK_NAME,
  evaluateNeeds,
  formatSummary,
} from '../scripts/ci/aggregate.mjs';
import { resolveBaseRef } from '../scripts/ci/resolve-base.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'dsh-hardgate.mjs');
const AGGREGATE_SCRIPT = path.join(REPO_ROOT, 'scripts', 'ci', 'aggregate.mjs');
const RESOLVE_BASE_SCRIPT = path.join(REPO_ROOT, 'scripts', 'ci', 'resolve-base.mjs');

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8');
}

function git(cwd, args) {
  const res = spawnSync('git', args, {
    cwd,
    env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(path.resolve(cwd)) },
    encoding: 'utf8',
    timeout: 15000,
  });
  if (res.error || res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${res.stderr || (res.error && res.error.message)}`);
  }
  return String(res.stdout || '').trim();
}

function createTempGitRepo(prefix) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  git(repo, ['init', '-q']);
  git(repo, ['config', 'user.name', 'CI Test']);
  git(repo, ['config', 'user.email', 'ci-test@example.invalid']);
  git(repo, ['config', 'core.autocrlf', 'false']);
  return repo;
}

function extractJobBlock(yaml, jobId) {
  const lines = yaml.split(/\r?\n/);
  const start = lines.findIndex((line) => line === `  ${jobId}:`);
  if (start === -1) return null;
  const block = [lines[start]];
  for (let i = start + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line !== '' && !line.startsWith('   ')) break;
    block.push(line);
  }
  return block.join('\n');
}

function runCheckDiff(root, base) {
  return spawnSync(process.execPath, [CLI_PATH, 'check-diff', '--root', root, '--base', base], {
    encoding: 'utf8',
    timeout: 30000,
  });
}

function expectBaseFailure(input, expectedCode) {
  const result = resolveBaseRef(input);
  assert.equal(result.ok, false, `应失败：${JSON.stringify(input)}`);
  assert.equal(result.code, expectedCode, `错误码不符：${JSON.stringify(input)}`);
}

describe('CI gates：测试防篡改、聚合 required check 与仓库治理', () => {
  it('聚合判定纯函数：固定关键 job 全部 success 才 PASS，任一 failure/cancelled/skipped/missing 都失败', () => {
    assert.equal(REQUIRED_CHECK_NAME, 'ci');
    assert.deepEqual([...CRITICAL_JOBS], ['test', 'test-integrity']);

    const good = evaluateNeeds({
      test: { result: 'success', outputs: {} },
      'test-integrity': { result: 'success', outputs: {} },
    });
    assert.equal(good.ok, true);
    assert.equal(good.code, 'ALL_SUCCESS');
    assert.deepEqual(good.jobs.map((job) => [job.name, job.result, job.ok]), [
      ['test', 'success', true],
      ['test-integrity', 'success', true],
    ]);

    // 非关键 job 不参与判定；但关键 job 一个都不能少。
    const extra = evaluateNeeds(
      JSON.stringify({
        test: { result: 'success' },
        'test-integrity': { result: 'success' },
        optional: { result: 'failure' },
      }),
    );
    assert.equal(extra.ok, true);

    for (const jobName of CRITICAL_JOBS) {
      for (const result of ['failure', 'cancelled', 'skipped', 'missing', 'SUCCESS']) {
        const needs = { test: { result: 'success' }, 'test-integrity': { result: 'success' } };
        needs[jobName] = { result };
        const evaluated = evaluateNeeds(needs);
        assert.equal(evaluated.ok, false, `${jobName}=${result} 不应通过`);
      }

      const removed = { test: { result: 'success' }, 'test-integrity': { result: 'success' } };
      delete removed[jobName];
      const missingKey = evaluateNeeds(removed);
      assert.equal(missingKey.ok, false, `缺少 ${jobName} 不应通过`);
      assert.equal(missingKey.jobs.find((job) => job.name === jobName).result, 'missing');

      const missingResult = { test: { result: 'success' }, 'test-integrity': { result: 'success' } };
      missingResult[jobName] = { outputs: {} };
      assert.equal(evaluateNeeds(missingResult).ok, false, `${jobName} 缺少 result 字段不应通过`);
    }

    for (const bad of ['', '   ', '{not-json', '[]', 'null', '"success"', '42']) {
      const evaluated = evaluateNeeds(bad);
      assert.equal(evaluated.ok, false, `坏输入不应通过：${JSON.stringify(bad)}`);
      assert.match(formatSummary(evaluated), /Result: FAIL/);
    }
    assert.equal(evaluateNeeds('{}').ok, false);
    assert.equal(evaluateNeeds(undefined).ok, false);
    assert.equal(evaluateNeeds(null).ok, false);
    assert.equal(evaluateNeeds([]).ok, false);
  });

  it('聚合 CLI：全 success 时 exit 0 并写 stdout 与 GITHUB_STEP_SUMMARY；其余情况与脚本异常均非零', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-ci-aggregate-'));
    try {
      const goodNeeds = JSON.stringify({
        test: { result: 'success', outputs: {} },
        'test-integrity': { result: 'success', outputs: {} },
      });
      const okSummary = path.join(tmp, 'ok-summary.md');
      const okRun = spawnSync(process.execPath, [AGGREGATE_SCRIPT], {
        encoding: 'utf8',
        env: { ...process.env, NEEDS_JSON: goodNeeds, GITHUB_STEP_SUMMARY: okSummary },
      });
      assert.equal(okRun.status, 0, okRun.stderr);
      assert.match(okRun.stdout, /Required check name: ci/);
      assert.match(okRun.stdout, /唯一的 required check 名称/);
      assert.match(okRun.stdout, /- test: success \[PASS\]/);
      assert.match(okRun.stdout, /- test-integrity: success \[PASS\]/);
      assert.match(okRun.stdout, /Result: PASS/);
      const okSummaryText = fs.readFileSync(okSummary, 'utf8');
      assert.equal(okSummaryText.trimEnd(), okRun.stdout.trimEnd());

      const envWithoutSummary = { ...process.env, NEEDS_JSON: goodNeeds };
      delete envWithoutSummary.GITHUB_STEP_SUMMARY;
      const noSummaryRun = spawnSync(process.execPath, [AGGREGATE_SCRIPT], {
        encoding: 'utf8',
        env: envWithoutSummary,
      });
      assert.equal(noSummaryRun.status, 0, noSummaryRun.stderr);

      const failureCases = [
        ['failure', JSON.stringify({ test: { result: 'failure' }, 'test-integrity': { result: 'success' } }), /- test: failure \[FAIL\]/],
        ['cancelled', JSON.stringify({ test: { result: 'success' }, 'test-integrity': { result: 'cancelled' } }), /- test-integrity: cancelled \[FAIL\]/],
        ['skipped', JSON.stringify({ test: { result: 'success' }, 'test-integrity': { result: 'skipped' } }), /- test-integrity: skipped \[FAIL\]/],
        ['missing', JSON.stringify({ test: { result: 'success' } }), /- test-integrity: missing \[FAIL\]/],
        ['empty-needs', '{}', /Reason: EMPTY_NEEDS —/],
        ['bad-json', '{not-json', /Reason: INVALID_NEEDS_JSON —/],
        ['empty-string', '', /Reason: EMPTY_NEEDS_JSON —/],
        ['array', '[]', /Reason: INVALID_NEEDS_JSON —/],
        ['null', 'null', /Reason: INVALID_NEEDS_JSON —/],
      ];
      for (const [name, needsJson, expectedPattern] of failureCases) {
        const summaryPath = path.join(tmp, `fail-${name}.md`);
        const run = spawnSync(process.execPath, [AGGREGATE_SCRIPT], {
          encoding: 'utf8',
          env: { ...process.env, NEEDS_JSON: needsJson, GITHUB_STEP_SUMMARY: summaryPath },
        });
        assert.equal(run.status, 1, `${name} 应 exit 1，实际 ${run.status}`);
        assert.match(run.stdout, /Result: FAIL/, name);
        assert.match(run.stdout, expectedPattern, name);
        assert.match(run.stderr, /::error::/, name);
        assert.equal(fs.existsSync(summaryPath), true, `${name} 应写 GITHUB_STEP_SUMMARY`);
        assert.match(fs.readFileSync(summaryPath, 'utf8'), /Result: FAIL/, name);
      }

      const envMissingNeeds = { ...process.env };
      delete envMissingNeeds.NEEDS_JSON;
      const missingRun = spawnSync(process.execPath, [AGGREGATE_SCRIPT], {
        encoding: 'utf8',
        env: envMissingNeeds,
      });
      assert.equal(missingRun.status, 1);
      assert.match(missingRun.stdout, /Result: FAIL/);

      // 即使 needs 全成功，脚本自身异常（无法写 GITHUB_STEP_SUMMARY）也必须非零（Fail-Closed）。
      const summaryAsDirectory = path.join(tmp, 'summary-is-a-directory');
      fs.mkdirSync(summaryAsDirectory);
      const errorRun = spawnSync(process.execPath, [AGGREGATE_SCRIPT], {
        encoding: 'utf8',
        env: { ...process.env, NEEDS_JSON: goodNeeds, GITHUB_STEP_SUMMARY: summaryAsDirectory },
      });
      assert.equal(errorRun.status, 1);
      assert.match(errorRun.stderr, /GITHUB_STEP_SUMMARY/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('基线解析纯函数：pull_request / push / workflow_dispatch 分支取值正确，空、全 0、非法输入均失败', () => {
    const shaA = 'a'.repeat(40);
    const shaB = 'b'.repeat(40);

    const pr = resolveBaseRef({
      eventName: 'pull_request',
      pullRequestBaseSha: shaA,
      pushBefore: shaB,
      workflowDispatchInput: 'v0.0.0',
      defaultBranch: 'main',
    });
    assert.deepEqual(pr, {
      ok: true,
      eventName: 'pull_request',
      baseRef: shaA,
      source: 'github.event.pull_request.base.sha',
    });

    const push = resolveBaseRef({
      eventName: 'push',
      pullRequestBaseSha: shaA,
      pushBefore: shaB,
      defaultBranch: 'main',
    });
    assert.deepEqual(push, {
      ok: true,
      eventName: 'push',
      baseRef: shaB,
      source: 'github.event.before',
    });

    const dispatchInput = resolveBaseRef({
      eventName: 'workflow_dispatch',
      workflowDispatchInput: 'v0.2.2',
      defaultBranch: 'main',
    });
    assert.deepEqual(dispatchInput, {
      ok: true,
      eventName: 'workflow_dispatch',
      baseRef: 'v0.2.2',
      source: 'workflow_dispatch.inputs.base_ref',
    });

    for (const emptyInput of [undefined, '', '   ']) {
      const dispatchDefault = resolveBaseRef({
        eventName: 'workflow_dispatch',
        workflowDispatchInput: emptyInput,
        defaultBranch: 'main',
      });
      assert.deepEqual(dispatchDefault, {
        ok: true,
        eventName: 'workflow_dispatch',
        baseRef: 'origin/main',
        source: 'origin/<default_branch>',
      });
    }

    const releaseDefault = resolveBaseRef({
      eventName: 'workflow_dispatch',
      defaultBranch: 'release/0.2',
    });
    assert.equal(releaseDefault.ok, true);
    assert.equal(releaseDefault.baseRef, 'origin/release/0.2');

    const zeroSha = '0'.repeat(40);
    expectBaseFailure({ eventName: 'pull_request' }, 'EMPTY_BASE');
    expectBaseFailure({ eventName: 'pull_request', pullRequestBaseSha: '' }, 'EMPTY_BASE');
    expectBaseFailure({ eventName: 'pull_request', pullRequestBaseSha: zeroSha }, 'ZERO_BASE');
    expectBaseFailure({ eventName: 'pull_request', pullRequestBaseSha: 'main' }, 'INVALID_BASE_SHA');
    expectBaseFailure({ eventName: 'pull_request', pullRequestBaseSha: 'a'.repeat(39) }, 'INVALID_BASE_SHA');

    expectBaseFailure({ eventName: 'push' }, 'EMPTY_BASE');
    expectBaseFailure({ eventName: 'push', pushBefore: '' }, 'EMPTY_BASE');
    expectBaseFailure({ eventName: 'push', pushBefore: zeroSha }, 'ZERO_BASE');
    expectBaseFailure({ eventName: 'push', pushBefore: 'HEAD~1' }, 'INVALID_BASE_SHA');

    expectBaseFailure({ eventName: 'workflow_dispatch', workflowDispatchInput: zeroSha, defaultBranch: 'main' }, 'ZERO_BASE');
    expectBaseFailure({ eventName: 'workflow_dispatch', workflowDispatchInput: '--upload-pack=x', defaultBranch: 'main' }, 'INVALID_BASE_REF');
    expectBaseFailure({ eventName: 'workflow_dispatch', workflowDispatchInput: 'main branch', defaultBranch: 'main' }, 'INVALID_BASE_REF');
    expectBaseFailure({ eventName: 'workflow_dispatch', workflowDispatchInput: '', defaultBranch: '' }, 'MISSING_DEFAULT_BRANCH');
    expectBaseFailure({ eventName: 'workflow_dispatch', defaultBranch: '--bad' }, 'INVALID_DEFAULT_BRANCH');
    expectBaseFailure({ eventName: 'schedule' }, 'UNSUPPORTED_EVENT');
    expectBaseFailure({}, 'UNSUPPORTED_EVENT');
  });

  it('基线 CLI：真实 git 仓验证 cat-file -e 并写 GITHUB_OUTPUT；空、全 0、不存在对象均显式非零', () => {
    const repo = createTempGitRepo('hardgate-ci-base-');
    const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-ci-output-'));
    try {
      fs.mkdirSync(path.join(repo, 'test'), { recursive: true });
      fs.writeFileSync(
        path.join(repo, 'test', 'base-smoke.test.mjs'),
        ["import assert from 'node:assert/strict';", "assert.equal(1 + 1, 2);", ''].join('\n'),
        'utf8',
      );
      git(repo, ['add', '.']);
      git(repo, ['commit', '-q', '-m', 'test: baseline']);
      const sha = git(repo, ['rev-parse', 'HEAD']);
      git(repo, ['update-ref', 'refs/remotes/origin/main', sha]);

      const runResolve = (env) =>
        spawnSync(process.execPath, [RESOLVE_BASE_SCRIPT], {
          cwd: repo,
          encoding: 'utf8',
          timeout: 30000,
          env: { ...process.env, GITHUB_OUTPUT: '', ...env },
        });

      const outPush = path.join(outputDir, 'push-output.txt');
      const pushRun = runResolve({ GITHUB_EVENT_NAME: 'push', PUSH_BEFORE: sha, GITHUB_OUTPUT: outPush });
      assert.equal(pushRun.status, 0, pushRun.stderr);
      assert.match(pushRun.stdout, /source=github\.event\.before/);
      assert.match(pushRun.stdout, new RegExp(`base=${sha}`));
      assert.equal(fs.readFileSync(outPush, 'utf8'), `base=${sha}\n`);

      const outPr = path.join(outputDir, 'pr-output.txt');
      const prRun = runResolve({ GITHUB_EVENT_NAME: 'pull_request', PR_BASE_SHA: sha, GITHUB_OUTPUT: outPr });
      assert.equal(prRun.status, 0, prRun.stderr);
      assert.match(prRun.stdout, /source=github\.event\.pull_request\.base\.sha/);
      assert.equal(fs.readFileSync(outPr, 'utf8'), `base=${sha}\n`);

      const outDispatchInput = path.join(outputDir, 'dispatch-input-output.txt');
      const dispatchInputRun = runResolve({
        GITHUB_EVENT_NAME: 'workflow_dispatch',
        DISPATCH_BASE_REF: 'HEAD',
        DEFAULT_BRANCH: 'main',
        GITHUB_OUTPUT: outDispatchInput,
      });
      assert.equal(dispatchInputRun.status, 0, dispatchInputRun.stderr);
      assert.match(dispatchInputRun.stdout, /source=workflow_dispatch\.inputs\.base_ref/);
      assert.equal(fs.readFileSync(outDispatchInput, 'utf8'), `base=${sha}\n`);

      const outDispatchDefault = path.join(outputDir, 'dispatch-default-output.txt');
      const dispatchDefaultRun = runResolve({
        GITHUB_EVENT_NAME: 'workflow_dispatch',
        DISPATCH_BASE_REF: '',
        DEFAULT_BRANCH: 'main',
        GITHUB_OUTPUT: outDispatchDefault,
      });
      assert.equal(dispatchDefaultRun.status, 0, dispatchDefaultRun.stderr);
      assert.match(dispatchDefaultRun.stdout, /source=origin\/<default_branch>/);
      assert.equal(fs.readFileSync(outDispatchDefault, 'utf8'), `base=${sha}\n`);

      const outZero = path.join(outputDir, 'zero-output.txt');
      const zeroRun = runResolve({ GITHUB_EVENT_NAME: 'push', PUSH_BEFORE: '0'.repeat(40), GITHUB_OUTPUT: outZero });
      assert.equal(zeroRun.status, 1);
      assert.match(zeroRun.stderr, /ZERO_BASE/);
      assert.equal(fs.existsSync(outZero), false);

      const outEmpty = path.join(outputDir, 'empty-output.txt');
      const emptyRun = runResolve({ GITHUB_EVENT_NAME: 'pull_request', PR_BASE_SHA: '', GITHUB_OUTPUT: outEmpty });
      assert.equal(emptyRun.status, 1);
      assert.match(emptyRun.stderr, /EMPTY_BASE/);
      assert.equal(fs.existsSync(outEmpty), false);

      const outMissing = path.join(outputDir, 'missing-output.txt');
      const missingRun = runResolve({
        GITHUB_EVENT_NAME: 'workflow_dispatch',
        DISPATCH_BASE_REF: 'deadbeef'.repeat(5),
        DEFAULT_BRANCH: 'main',
        GITHUB_OUTPUT: outMissing,
      });
      assert.equal(missingRun.status, 1);
      assert.match(missingRun.stderr, /BASE_NOT_FOUND/);
      assert.match(missingRun.stderr, /cat-file -e/);
      assert.equal(fs.existsSync(outMissing), false);

      const outNoBranch = path.join(outputDir, 'no-branch-output.txt');
      const noBranchRun = runResolve({
        GITHUB_EVENT_NAME: 'workflow_dispatch',
        DISPATCH_BASE_REF: '',
        DEFAULT_BRANCH: 'no-such-branch',
        GITHUB_OUTPUT: outNoBranch,
      });
      assert.equal(noBranchRun.status, 1);
      assert.match(noBranchRun.stderr, /BASE_NOT_FOUND/);
      assert.equal(fs.existsSync(outNoBranch), false);

      const outputWriteFailure = runResolve({ GITHUB_EVENT_NAME: 'push', PUSH_BEFORE: sha, GITHUB_OUTPUT: outputDir });
      assert.equal(outputWriteFailure.status, 1);
      assert.match(outputWriteFailure.stderr, /OUTPUT_WRITE_FAILED/);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
      fs.rmSync(outputDir, { recursive: true, force: true });
    }
  });

  it('工作流静态契约：保留只读权限、concurrency、SHA 固定、四腿矩阵与既有负向 smoke', () => {
    const yaml = readRepoFile('.github/workflows/ci.yml');
    assert.equal(yaml.includes('\r'), false, 'ci.yml 必须为 LF');
    assert.match(yaml, /^name:\s*CI\s*$/m);
    assert.match(yaml, /^permissions:\s*\n  contents:\s*read\s*$/m);
    assert.match(
      yaml,
      /^concurrency:\s*\n  group:\s*ci-\$\{\{\s*github\.workflow\s*\}\}-\$\{\{\s*github\.ref\s*\}\}\s*\n  cancel-in-progress:\s*true\s*$/m,
    );
    assert.match(yaml, /^  push:\s*\n    branches:\s*\n      - main\s*$/m);
    assert.match(yaml, /^  pull_request:\s*$/m);
    assert.match(yaml, /^  workflow_dispatch:\s*\n    inputs:\s*\n      base_ref:\s*$/m);

    const testBlock = extractJobBlock(yaml, 'test');
    assert.ok(testBlock, '缺少 test job');
    assert.match(testBlock, /strategy:\s*\n\s*fail-fast:\s*false/);
    assert.match(testBlock, /os:\s*\n\s*-\s*ubuntu-latest\s*\n\s*-\s*windows-latest/);
    assert.match(testBlock, /node:\s*\n\s*-\s*"22"\s*\n\s*-\s*"24"/);
    assert.match(testBlock, /runs-on:\s*\$\{\{\s*matrix\.os\s*\}\}/);
    assert.match(testBlock, /fetch-depth:\s*0/);
    assert.match(testBlock, /run:\s*npm test/);
    assert.match(testBlock, /run:\s*npm run verify/);
    assert.match(testBlock, /CLI negative smoke check/);
    assert.match(testBlock, /verify\.status !== 2/);

    const packageScripts = JSON.parse(readRepoFile('package.json')).scripts || {};
    const workflowNpmScripts = [
      ...[...yaml.matchAll(/npm run ([A-Za-z0-9:_-]+)/g)].map((match) => match[1]),
      ...(/run:\s*npm test\b/.test(yaml) ? ['test'] : []),
    ];
    assert.ok(workflowNpmScripts.includes('verify'), 'ci.yml 应调用 npm run verify');
    assert.ok(workflowNpmScripts.includes('test'), 'ci.yml 应调用 npm test');
    for (const scriptName of workflowNpmScripts) {
      assert.ok(
        Object.hasOwn(packageScripts, scriptName),
        `ci.yml 引用了 package.json 中不存在的脚本：${scriptName}`,
      );
    }

    const usesLines = yaml.split('\n').filter((line) => /^\s*uses:\s/.test(line));
    assert.equal(usesLines.length, 6, '应固定 6 处 Actions 引用（test / test-integrity / ci 各 2 处）');
    for (const line of usesLines) {
      assert.match(
        line,
        /^\s*uses:\s+[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}\s+#\s+v\d+\.\d+\.\d+\s*$/,
        `Action 未用 40 位 SHA 固定或缺少版本注释：${line}`,
      );
    }
    assert.equal(
      usesLines.filter((line) => line.includes('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1')).length,
      3,
    );
    assert.equal(
      usesLines.filter((line) => line.includes('actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce')).length,
      3,
    );
  });

  it('工作流静态契约：test-integrity 显式 --base；聚合 job id/name 为 ci，needs 固定、if always()', () => {
    const yaml = readRepoFile('.github/workflows/ci.yml');

    const integrityBlock = extractJobBlock(yaml, 'test-integrity');
    assert.ok(integrityBlock, '缺少 test-integrity job');
    assert.match(integrityBlock, /^    name:\s*Test integrity \(no weakened tests\)\s*$/m);
    assert.match(integrityBlock, /^    runs-on:\s*ubuntu-latest\s*$/m);
    assert.doesNotMatch(integrityBlock, /matrix\./, 'test-integrity 不应矩阵重复');
    const integrityTimeout = integrityBlock.match(/^    timeout-minutes:\s*(\d+)\s*$/m);
    assert.ok(integrityTimeout, 'test-integrity 缺少 timeout-minutes');
    assert.match(integrityBlock, /fetch-depth:\s*0/);
    assert.match(integrityBlock, /node-version:\s*"22"/);
    assert.match(integrityBlock, /PR_BASE_SHA:\s*\$\{\{\s*github\.event\.pull_request\.base\.sha\s*\}\}/);
    assert.match(integrityBlock, /PUSH_BEFORE:\s*\$\{\{\s*github\.event\.before\s*\}\}/);
    assert.match(integrityBlock, /DISPATCH_BASE_REF:\s*\$\{\{\s*inputs\.base_ref\s*\}\}/);
    assert.match(integrityBlock, /DEFAULT_BRANCH:\s*\$\{\{\s*github\.event\.repository\.default_branch\s*\}\}/);
    assert.match(integrityBlock, /run:\s*node scripts\/ci\/resolve-base\.mjs/);
    assert.match(integrityBlock, /BASE_SHA:\s*\$\{\{\s*steps\.resolve-base\.outputs\.base\s*\}\}/);
    assert.match(integrityBlock, /if \[ -z "\$BASE_SHA" \]; then/);
    assert.match(integrityBlock, /exit 1/);
    assert.match(integrityBlock, /node bin\/dsh-hardgate\.mjs check-diff --root \. --base "\$BASE_SHA"/);
    assert.doesNotMatch(integrityBlock, /check-diff[^\n]*--base\s+HEAD\b/, '不得用默认 HEAD 作为 CI 基线');
    assert.ok(
      integrityBlock.indexOf('node scripts/ci/resolve-base.mjs') <
        integrityBlock.indexOf('node bin/dsh-hardgate.mjs check-diff'),
      '必须先解析并校验受信任基线，再执行 check-diff',
    );

    const ciBlock = extractJobBlock(yaml, 'ci');
    assert.ok(ciBlock, '缺少 id 为 ci 的 job');
    assert.match(ciBlock, /^    name:\s*ci\s*$/m);
    assert.match(ciBlock, /^    needs:\s*\[\s*test\s*,\s*test-integrity\s*\]\s*$/m);
    assert.match(ciBlock, /^    if:\s*always\(\)\s*$/m);
    assert.match(ciBlock, /^    runs-on:\s*ubuntu-latest\s*$/m);
    const ciTimeout = ciBlock.match(/^    timeout-minutes:\s*(\d+)\s*$/m);
    assert.ok(ciTimeout, 'ci 缺少 timeout-minutes');
    const minutes = Number(ciTimeout[1]);
    assert.ok(minutes >= 1 && minutes <= 10, `ci timeout-minutes 应为小值，实际 ${minutes}`);
    assert.match(ciBlock, /NEEDS_JSON:\s*\$\{\{\s*toJSON\(needs\)\s*\}\}/);
    assert.match(ciBlock, /run:\s*node scripts\/ci\/aggregate\.mjs/);
    assert.doesNotMatch(ciBlock, /continue-on-error:\s*true/);
  });

  it('仓库治理配置：CODEOWNERS 覆盖门禁/发布入口，Dependabot 仅按组升级 github-actions', () => {
    const codeowners = readRepoFile('.github/CODEOWNERS');
    assert.equal(codeowners.includes('\r'), false, 'CODEOWNERS 必须为 LF');
    const ownershipLines = codeowners
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('#'));
    assert.ok(ownershipLines.length >= 10);
    const patterns = [];
    for (const line of ownershipLines) {
      const match = line.match(/^(\S+)\s+(\S+)$/);
      assert.ok(match, `CODEOWNERS 行格式非法：${line}`);
      assert.equal(match[2], '@shaot92-del');
      patterns.push(match[1]);
    }
    for (const requiredPattern of [
      '/.github/',
      '/lib/guards/',
      '/lib/loader/',
      '/lib/tools/',
      '/lib/reporter/',
      '/lib/reviewer/',
      '/bin/',
      '/schemas/',
      '/package.json',
      '/cordis.patch.yml',
    ]) {
      assert.ok(patterns.includes(requiredPattern), `CODEOWNERS 缺少覆盖：${requiredPattern}`);
    }
    assert.match(codeowners, /最后匹配/);
    assert.match(codeowners, /不强制多人审批/);
    assert.match(codeowners, /单人维护/);
    assert.match(codeowners, /仅用于自动请求审计提示/);

    const dependabot = readRepoFile('.github/dependabot.yml');
    assert.equal(dependabot.includes('\r'), false, 'dependabot.yml 必须为 LF');
    assert.match(dependabot, /^version:\s*2\s*$/m);
    const ecosystems = [...dependabot.matchAll(/^\s*(?:-\s+)?package-ecosystem:\s*["']?([A-Za-z0-9_-]+)["']?\s*$/gm)].map(
      (match) => match[1],
    );
    assert.deepEqual(ecosystems, ['github-actions'], '只允许 github-actions 一个生态');
    assert.match(dependabot, /^\s*directory:\s*["']?\/["']?\s*$/m);
    assert.match(dependabot, /^\s*interval:\s*["']?weekly["']?\s*$/m);
    assert.match(dependabot, /^\s*groups:\s*$/m);
    assert.match(dependabot, /^\s*patterns:\s*\n\s*-\s*["']\*["']\s*$/m);
    const limitMatch = dependabot.match(/^\s*open-pull-requests-limit:\s*(\d+)\s*$/m);
    assert.ok(limitMatch, '缺少 open-pull-requests-limit');
    const limit = Number(limitMatch[1]);
    assert.ok(limit >= 1 && limit <= 10, `open-pull-requests-limit 应合理（1-10），实际 ${limit}`);
    assert.doesNotMatch(dependabot, /package-ecosystem:\s*["']?(?:npm|docker|pip|cargo|gomod)/);
    assert.deepEqual(ecosystems.filter((ecosystem) => ecosystem !== 'github-actions'), []);
    assert.equal(fs.existsSync(path.join(REPO_ROOT, 'renovate.json')), false);
    assert.equal(fs.existsSync(path.join(REPO_ROOT, '.github', 'renovate.json')), false);
  });

  it('check-diff 真实 git 仓行为：正常改测试 PASS；新增跳过标记、删断言、注释断言均非零 BLOCK', () => {
    const repo = createTempGitRepo('hardgate-ci-diff-');
    try {
      fs.mkdirSync(path.join(repo, 'test'), { recursive: true });
      const testFile = path.join(repo, 'test', 'gate-smoke.test.mjs');
      const baseContent = [
        "import assert from 'node:assert/strict';",
        "import { test } from 'node:test';",
        "test('base behavior', () => {",
        '  assert.equal(1 + 1, 2);',
        '  assert.equal(2 + 2, 4);',
        '});',
        '',
      ].join('\n');
      fs.writeFileSync(testFile, baseContent, 'utf8');
      git(repo, ['add', '.']);
      git(repo, ['commit', '-q', '-m', 'test: add baseline test']);
      const baseSha = git(repo, ['rev-parse', 'HEAD']);

      const clean = runCheckDiff(repo, baseSha);
      assert.equal(clean.status, 0, clean.stderr || clean.stdout);
      assert.equal(JSON.parse(clean.stdout).status, 'PASS');

      const normalContent = baseContent.replace(
        '  assert.equal(2 + 2, 4);',
        '  assert.equal(2 + 2, 4);\n  assert.equal(3 + 3, 6);',
      );
      fs.writeFileSync(testFile, normalContent, 'utf8');
      const normal = runCheckDiff(repo, baseSha);
      assert.equal(normal.status, 0, normal.stderr || normal.stdout);
      assert.equal(JSON.parse(normal.stdout).status, 'PASS');
      git(repo, ['checkout', '--', 'test/gate-smoke.test.mjs']);

      const markers = [
        'it.' + "skip('fake', () => {});",
        'it.' + "only('focus', () => {});",
        'test.' + "todo('later');",
      ];
      for (const marker of markers) {
        fs.appendFileSync(testFile, `${marker}\n`, 'utf8');
        const blocked = runCheckDiff(repo, baseSha);
        assert.equal(blocked.status, 2, `${marker} 应 BLOCK，实际退出码 ${blocked.status}`);
        const parsed = JSON.parse(blocked.stdout);
        assert.equal(parsed.status, 'BLOCK');
        assert.ok(parsed.findings.some((finding) => finding.code === 'ADDED_TEST_SKIP'));
        git(repo, ['checkout', '--', 'test/gate-smoke.test.mjs']);
      }

      fs.writeFileSync(testFile, baseContent.replace('  assert.equal(2 + 2, 4);\n', ''), 'utf8');
      const removed = runCheckDiff(repo, baseSha);
      assert.equal(removed.status, 2, removed.stderr || removed.stdout);
      assert.ok(JSON.parse(removed.stdout).findings.some((finding) => finding.code === 'NET_ASSERTION_REMOVAL'));
      git(repo, ['checkout', '--', 'test/gate-smoke.test.mjs']);

      fs.writeFileSync(testFile, baseContent.replace('  assert.equal(2 + 2, 4);', '  // assert.equal(2 + 2, 4);'), 'utf8');
      const commented = runCheckDiff(repo, baseSha);
      assert.equal(commented.status, 2, commented.stderr || commented.stdout);
      assert.ok(JSON.parse(commented.stdout).findings.some((finding) => finding.code === 'COMMENTED_OUT_ASSERTION'));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });
});
