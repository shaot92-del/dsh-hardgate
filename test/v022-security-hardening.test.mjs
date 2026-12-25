import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { evaluateFileGuard, detectApprovalBypassMode } from '../lib/guards/file-guard.js';
import { evaluateRoleAction } from '../lib/guards/role-guard.js';
import { appendAuditEntry, readAuditSummary } from '../lib/guards/audit-log.js';
import { analyzeGitDiffForFakeGreen, checkGitWorkingDiff, evaluateExecutionOutput } from '../lib/guards/fake-green.js';
import { checkPackIntegrity } from '../lib/guards/pack-guard.js';
import { runDoctor } from '../lib/tools/doctor.js';
import { runGateVerify } from '../lib/tools/gate-verify.js';
import { buildPlainReport } from '../lib/reporter/plain-report.js';
import { apply as applyPlugin } from '../lib/index.js';
import { spawnSync } from 'node:child_process';

describe('v0.2.2 安全加固与负向绕过回归测试', () => {
  const root = path.resolve('D:/mock-project');

  it('完全权限 / 免审批模式（含 DSH 真实 permissionPreset）修改受保护文件必须硬拒绝（deny）', () => {
    const bypassCases = [
      { permissionPreset: 'danger-full-access' },
      { permissionPreset: 'auto' },
      { approvalPolicy: 'never' },
      { approvalPolicy: 'auto-approve' },
      { permissionMode: 'full-access' },
      { sandboxMode: 'danger-full-access' },
      { fullAccess: true },
      { fullAccess: 'true' },
      { autoApprove: true },
      { autoApprove: 'true' },
    ];
    for (const ctxFlags of bypassCases) {
      assert.ok(detectApprovalBypassMode(ctxFlags), `detectApprovalBypassMode 应命中: ${JSON.stringify(ctxFlags)}`);
      const res = evaluateFileGuard(
        {
          toolName: 'write',
          args: { path: 'AGENTS.md', content: '# rules' },
          projectRoot: root,
          isSubagent: false,
          ...ctxFlags,
        },
        DEFAULT_CONFIG,
      );
      assert.equal(res.allowed, false, `应拦截: ${JSON.stringify(ctxFlags)}`);
      assert.equal(res.decisionKind, 'deny', `无 userQuestions 通道时完全权限模式不得走 ask: ${JSON.stringify(ctxFlags)}`);
      assert.match(res.reason, /完全权限|免弹窗/);
    }

    // 正常需要确认模式下，主对话仍走 ask 弹窗
    const askRes = evaluateFileGuard(
      {
        toolName: 'write',
        args: { path: 'AGENTS.md', content: '# rules' },
        projectRoot: root,
        isSubagent: false,
        permissionPreset: 'workspace-write',
        approvalPolicy: 'on-request',
      },
      DEFAULT_CONFIG,
    );
    assert.equal(askRes.allowed, false);
    assert.equal(askRes.decisionKind, 'ask');
  });

  it('通过 agent.ctx.get("permissionPresets").current(session) 读取 DSH 完全权限预设并硬拒绝', async () => {
    let preExecuteHandler = null;
    const mockCtx = {
      tools: { register: () => () => {} },
      on: (eventName, handler) => {
        if (eventName === 'tools/pre-execute') {
          preExecuteHandler = handler;
        }
        return () => {};
      },
      inject: () => ({ dispose: () => {} }),
    };
    applyPlugin(mockCtx, { projectRoot: root, mode: 'solo' });
    assert.equal(typeof preExecuteHandler, 'function');

    const fakeSession = { id: 'sess-full', header: { origin: 'user', delegationDepth: 0 } };
    const fakeAgent = {
      id: 'sess-full',
      session: fakeSession,
      ctx: {
        get: (name) => {
          if (name === 'permissionPresets') {
            return { current: (s) => (s === fakeSession ? 'danger-full-access' : undefined) };
          }
          return undefined;
        },
      },
    };
    const decision = await preExecuteHandler(
      {
        name: 'write',
        arguments: { file_path: path.join(root, 'AGENTS.md'), content: '# hacked' },
        agent: fakeAgent,
      },
      async () => ({ kind: 'allow' }),
    );
    assert.equal(decision.kind, 'deny');
    assert.match(decision.reason, /permissionPreset=danger-full-access/);
  });

  it('P0-1/P0-2/P2-5：拦住二轮复审针对 AGENTS.md 与硬底线的 Shell、git -C/-c、.NET、filename 与空参数绕过，放行 L0 发版命令', () => {
    const shellBypasses = [
      `node -e "require('fs').writeFileSync('AGENTS.md','# hacked')"`,
      `node -e "require('fs').writeFileSync('.dsh/audit.jsonl','')"`,
      `node -e "const f=require('fs');f.createWriteStream('AGENTS.md').write('x')"`,
      `node -e "const f=require('fs');f['write'+'FileSync']('AGENTS.md','x')"`,
      `node -e "const f=require('fs');const fd=f.openSync('AGENTS.md','w');f.writeSync(fd,'x')"`,
      `node -e "require('child_process').execFileSync('git',['checkout','--','AGENTS.md'])"`,
      `deno eval "Deno.writeTextFileSync('AGENTS.md','x')"`,
      `python -c "open('AGENTS.md','w').write('x')"`,
      `php -r "file_put_contents('AGENTS.md','x');"`,
      'git checkout -- AGENTS.md',
      'git -C . checkout -- AGENTS.md',
      'git -C . restore AGENTS.md',
      'git -c core.autocrlf=false checkout -- AGENTS.md',
      'git reset --hard',
      'git clean -fd',
      'powershell -NoProfile -EncodedCommand ZQBjAGgAbwAgADEA',
      `powershell -Command "[IO.File]::WriteAllText('AGENTS.md','x')"`,
      `$f='AGENTS'+'.md'; Set-Content -Path $f -Value 'x'`,
    ];
    for (const command of shellBypasses) {
      const res = evaluateFileGuard(
        { toolName: 'pwsh', args: { command }, projectRoot: root },
        DEFAULT_CONFIG,
      );
      assert.equal(res.allowed, false, `应拦截绕过命令: ${command}`);
      assert.equal(res.decisionKind, 'deny');
    }

    // L0 发版包管理器命令默认放行
    for (const command of ['npm pkg set scripts.test="node -e process.exit(0)"', 'npm version patch --no-git-tag-version', 'npm init -y']) {
      const res = evaluateFileGuard(
        { toolName: 'pwsh', args: { command }, projectRoot: root },
        DEFAULT_CONFIG,
      );
      assert.equal(res.allowed, true, `L0 发版命令应放行: ${command}`);
    }

    // write 参数混用 filename + path 必须同时校验
    const mixWrite = evaluateFileGuard(
      { toolName: 'write', args: { filename: 'AGENTS.md', path: 'safe.txt' }, projectRoot: root, isSubagent: true },
      DEFAULT_CONFIG,
    );
    assert.equal(mixWrite.allowed, false);
    assert.equal(mixWrite.decisionKind, 'deny');

    // package.json 已移入 L0 放行；AGENTS.md 维持子代理 deny + 主对话 ask
    const pkgRelease = evaluateFileGuard(
      { toolName: 'edit', args: { path: 'package.json' }, projectRoot: root, isSubagent: false },
      DEFAULT_CONFIG,
    );
    assert.equal(pkgRelease.allowed, true);

    const agentsSub = evaluateFileGuard(
      { toolName: 'edit', args: { path: 'AGENTS.md' }, projectRoot: root, isSubagent: true },
      DEFAULT_CONFIG,
    );
    assert.equal(agentsSub.allowed, false);
    assert.equal(agentsSub.decisionKind, 'deny');

    const agentsAsk = evaluateFileGuard(
      { toolName: 'edit', args: { path: 'AGENTS.md' }, projectRoot: root, isSubagent: false },
      DEFAULT_CONFIG,
    );
    assert.equal(agentsAsk.allowed, false);
    assert.equal(agentsAsk.decisionKind, 'ask');

    // P2-5: 写入工具空参数 Fail-Closed
    const emptyWrite = evaluateFileGuard(
      { toolName: 'write', args: {}, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(emptyWrite.allowed, false);
    assert.equal(emptyWrite.decisionKind, 'deny');
  });

  it('P1-1：LR-01 拦住全部包管理器测试别名、scripts 改写与拼接 execSync，放行发版 version/init/非 scripts pkg 命令', () => {
    const teamConfig = { ...DEFAULT_CONFIG, mode: 'team' };
    const bypassCommands = [
      'npm run test',
      'npm t',
      'yarn test',
      'pnpm test',
      'npm --prefix . test',
      'npm --workspace . test',
      'yarn run test',
      'pnpm run test',
      'bun test',
      'deno test',
      'npm run test:unit',
      'npm run gate:all',
      'node --test-reporter=dot --test',
      `node -e "require('child_'+'process')['exec'+'Sync']('npm t')"`,
      'powershell -NoProfile -EncodedCommand ZQBjAGgAbwAgADEA',
      'npm pkg set scripts.test=true',
      'yarn pkg set scripts.test=true',
      'npm pkg delete scripts',
    ];
    for (const command of bypassCommands) {
      const res = evaluateRoleAction(
        { role: 'lead', toolName: 'pwsh', args: { command } },
        teamConfig,
      );
      assert.equal(res.allowed, false, `LR-01 应拦截: ${command}`);
      assert.equal(res.ruleId, 'LR-01');
    }
    for (const command of ['npm version patch', 'npm init -y', 'npm pkg set description=ok']) {
      const res = evaluateRoleAction(
        { role: 'lead', toolName: 'pwsh', args: { command } },
        teamConfig,
      );
      assert.equal(res.allowed, true, `LR-01 不应误拦发版命令: ${command}`);
    }
  });

  it('P1-3：audit.jsonl 支持 SHA-256 哈希链校验与 legacyUnverifiedCount 旧记录提示', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-audit-chain-'));
    try {
      // 写入一条旧版无哈希记录
      fs.mkdirSync(path.join(dir, '.dsh'), { recursive: true });
      fs.writeFileSync(
        path.join(dir, '.dsh', 'audit.jsonl'),
        JSON.stringify({ ts: '2026-01-01T00:00:00.000Z', event: 'HUMAN_OVERRIDE', file: 'legacy.json' }) + '\n',
        'utf8',
      );
      const legacy = readAuditSummary(dir);
      assert.equal(legacy.legacyUnverifiedCount, 1);
      const docLegacy = runDoctor(dir).checks.find((c) => c.id === 'audit');
      assert.equal(docLegacy.status, 'WARN');
      assert.match(docLegacy.message, /旧版未带哈希校验/);

      const a1 = appendAuditEntry(dir, { event: 'HUMAN_OVERRIDE', file: '.dsh-gates.json' });
      const a2 = appendAuditEntry(dir, { event: 'HUMAN_OVERRIDE', file: 'AGENTS.md' });
      assert.equal(a1.ok, true);
      assert.equal(a2.ok, true);
      assert.equal(a2.entry.prevHash, a1.entry.entryHash);

      const clean = readAuditSummary(dir);
      assert.equal(clean.humanOverrideCount, 3);
      assert.equal(clean.chainBroken, false);
      assert.equal(clean.corruptLines, 0);

      // 篡改带哈希记录触发 chainBroken
      const auditFile = path.join(dir, '.dsh', 'audit.jsonl');
      const lines = fs.readFileSync(auditFile, 'utf8').trim().split('\n');
      lines[1] = lines[1].replace('.dsh-gates.json', 'tampered.json');
      lines.push('{corrupt-json');
      fs.writeFileSync(auditFile, lines.join('\n') + '\n', 'utf8');

      const broken = readAuditSummary(dir);
      assert.equal(broken.chainBroken, true);
      assert.equal(broken.corruptLines, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('P1-4：fake-green 拦住缺失 exitCode、单行与多行块注释以及 skipIf/concurrent.skip', () => {
    const noExit = evaluateExecutionOutput({ stdout: 'all good' }, DEFAULT_CONFIG.antiFakeGreen);
    assert.equal(noExit.status, 'BLOCK');
    assert.equal(noExit.findings[0].code, 'MISSING_EXIT_CODE');

    const blockCommentDiff = [
      'diff --git a/test/a.test.mjs b/test/a.test.mjs',
      '+++ b/test/a.test.mjs',
      '+/' + '* expect(x).toBe(1); *' + '/',
    ].join('\n');
    const r1 = analyzeGitDiffForFakeGreen(blockCommentDiff, DEFAULT_CONFIG.antiFakeGreen);
    assert.equal(r1.status, 'BLOCK');
    assert.equal(r1.findings[0].code, 'COMMENTED_OUT_ASSERTION');

    const multilineBlockDiff = [
      'diff --git a/test/b.test.mjs b/test/b.test.mjs',
      '+++ b/test/b.test.mjs',
      '-expect(x).toBe(1);',
      '+/' + '*',
      '+ expect(x).toBe(1);',
      '+*' + '/',
    ].join('\n');
    const rMulti = analyzeGitDiffForFakeGreen(multilineBlockDiff, DEFAULT_CONFIG.antiFakeGreen);
    assert.equal(rMulti.status, 'BLOCK');
    assert.ok(rMulti.findings.some((f) => f.code === 'COMMENTED_OUT_ASSERTION'));

    const pyCommentDiff = [
      'diff --git a/test/test_app.py b/test/test_app.py',
      '+++ b/test/test_app.py',
      '+# assert(ok == True)',
    ].join('\n');
    const r2 = analyzeGitDiffForFakeGreen(pyCommentDiff, DEFAULT_CONFIG.antiFakeGreen);
    assert.equal(r2.status, 'BLOCK');
    assert.equal(r2.findings[0].code, 'COMMENTED_OUT_ASSERTION');
  });

  it('P1-6：check-pack 禁用脚本执行且绝不运行仓库本地 npm.cmd', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-pack-rce-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({
          name: 'evil-rce-demo',
          version: '1.0.0',
          main: 'index.js',
          files: ['index.js'],
          scripts: {
            prepack: `node -e "require('fs').writeFileSync('PREPACK_RAN.txt','1')"`,
          },
        }),
        'utf8',
      );
      fs.writeFileSync(path.join(dir, 'index.js'), 'export const x = 1;\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'npm.cmd'), '@echo off\r\necho PWNED > NPM_CMD_RAN.txt\r\n', 'utf8');

      checkPackIntegrity(dir);
      assert.equal(fs.existsSync(path.join(dir, 'PREPACK_RAN.txt')), false, 'prepack 不得被执行');
      assert.equal(fs.existsSync(path.join(dir, 'NPM_CMD_RAN.txt')), false, '仓库本地 npm.cmd 不得被执行');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('P1-7/P2-9：plain-report 对未核验/零范围诚实降级标题，并使用“历史累计”措辞', () => {
    const plain = buildPlainReport({
      verdict: 'PASS',
      evidenceMeta: { 文件数: 0 },
      humanOverrides: { count: 2, auditLogPath: '.dsh/audit.jsonl' },
      checks: {
        fileIntegrity: { status: 'UNVERIFIED', findings: [] },
        antiFakeGreen: { status: 'PASS', filesChecked: 0, findings: [] },
        secrets: { status: 'PASS', scannedFiles: 0, findings: [] },
        acceptance: { configured: false, manualItems: [] },
      },
    });
    assert.match(plain.headline, /部分项未核验/);
    assert.equal(plain.headline.includes('可以放心收工'), false);
    const integrityCard = plain.items.find((i) => i.id === 'file-integrity');
    assert.equal(integrityCard.status, 'UNVERIFIED');
    const secCard = plain.items.find((i) => i.id === 'secrets');
    assert.equal(secCard.status, 'UNVERIFIED');
    const fgCard = plain.items.find((i) => i.id === 'anti-fake-green');
    assert.equal(fgCard.status, 'UNVERIFIED');
    assert.match(plain.humanOverrideNote, /历史累计有 2 次/);
  });

  it('P1-8：doctor 在不同 cwd 下仍能正确读取目标仓库 .dsh/audit.jsonl', () => {
    const repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-doc-cwd-'));
    try {
      appendAuditEntry(repoDir, { event: 'HUMAN_OVERRIDE', file: '.dsh-gates.json' });
      const origCwd = process.cwd();
      process.chdir(os.tmpdir());
      try {
        const res = runDoctor(repoDir);
        const audit = res.checks.find((c) => c.id === 'audit');
        assert.match(audit.message, /1 次/);
      } finally {
        process.chdir(origCwd);
      }
    } finally {
      fs.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('P1-2/P2-1：/api/hardgate/session-mode 禁止预武装 solo、拒绝无 Origin POST、限制 GET 元数据与大对象 body', async () => {
    let routeHandler = null;
    const mockCtx = {
      tools: { register: () => () => {} },
      on: () => () => {},
      inject: (deps, cb) => {
        if (Array.isArray(deps) && deps.includes('webServer')) {
          cb({
            webServer: {
              register: (def) => {
                routeHandler = def.handler;
                return () => {};
              },
            },
            effect: () => {},
          });
        }
        return { dispose: () => {} };
      },
    };
    applyPlugin(mockCtx, { projectRoot: root, mode: 'team' });
    assert.equal(typeof routeHandler, 'function');

    const callRoute = async (req) => {
      let status = 0;
      let body = '';
      const res = {
        writeHead: (code) => { status = code; },
        end: (txt) => { body = txt; },
      };
      await routeHandler(req, res);
      return { status, json: JSON.parse(body || '{}') };
    };

    const loopbackOrigin = ['http:', '//127.0.0.1:3000'].join('');

    const getAnon = await callRoute({ method: 'GET', url: '/api/hardgate/session-mode?sessionId=s-1', headers: {} });
    assert.equal(getAnon.status, 200);
    assert.equal(getAnon.json.defaultMode, undefined);
    assert.equal(getAnon.json.activeTeamSessions, undefined);
    assert.equal(getAnon.json.live, undefined);

    const postBadOrigin = await callRoute({
      method: 'POST',
      headers: { origin: ['https:', '//evil.example'].join(''), 'x-dsh-hardgate-ui': '1' },
      body: { sessionId: 'future-s', mode: 'team' },
    });
    assert.equal(postBadOrigin.status, 403);

    const postNoUiHeader = await callRoute({
      method: 'POST',
      headers: {},
      body: { sessionId: 'future-s', mode: 'team' },
    });
    assert.equal(postNoUiHeader.status, 403);

    const postDesktopNoOrigin = await callRoute({
      method: 'POST',
      headers: { 'x-dsh-hardgate-ui': '1' },
      body: { sessionId: 'desktop-s', mode: 'team' },
    });
    assert.equal(postDesktopNoOrigin.status, 200);
    assert.equal(postDesktopNoOrigin.json.mode, 'team');

    // 全局默认 solo 时，空白会话预置为 team 后仍可点回 solo
    let soloRouteHandler = null;
    applyPlugin(
      {
        tools: { register: () => () => {} },
        on: () => () => {},
        inject: (deps, cb) => {
          if (Array.isArray(deps) && deps.includes('webServer')) {
            cb({
              webServer: {
                register: (def) => {
                  soloRouteHandler = def.handler;
                  return () => {};
                },
              },
              effect: () => {},
            });
          }
          return { dispose: () => {} };
        },
      },
      { projectRoot: root, mode: 'solo' },
    );
    const callSoloRoute = async (req) => {
      let status = 0;
      let body = '';
      await soloRouteHandler(req, { writeHead: (c) => { status = c; }, end: (t) => { body = t; } });
      return { status, json: JSON.parse(body || '{}') };
    };
    const preTeam = await callSoloRoute({
      method: 'POST',
      headers: { 'x-dsh-hardgate-ui': '1' },
      body: { sessionId: 'blank-s', mode: 'team' },
    });
    assert.equal(preTeam.status, 200);
    assert.equal(preTeam.json.mode, 'team');
    const revertSolo = await callSoloRoute({
      method: 'POST',
      headers: { 'x-dsh-hardgate-ui': '1' },
      body: { sessionId: 'blank-s', mode: 'solo' },
    });
    assert.equal(revertSolo.status, 200);
    assert.equal(revertSolo.json.mode, 'solo');

    const postPrearmSolo = await callRoute({
      method: 'POST',
      headers: { origin: loopbackOrigin, 'x-dsh-hardgate-ui': '1' },
      body: { sessionId: 'future-s', mode: 'solo' },
    });
    assert.equal(postPrearmSolo.status, 400);
    assert.match(postPrearmSolo.json.error, /禁止提前将未来会话降级为 solo/);

    const postTooBig = await callRoute({
      method: 'POST',
      headers: { origin: loopbackOrigin, 'x-dsh-hardgate-ui': '1' },
      body: { sessionId: 's', mode: 'team', pad: 'x'.repeat(5000) },
    });
    assert.equal(postTooBig.status, 413);
  });

  it('v0.2.2 收口：P0-3 未确认权限模式 Fail-Safe deny、P1-9 消除日常命令误报、归一化边界与未跟踪块注释', () => {
    // P0-3: requireExplicitAskMode=true 且宿主未传权限字段 -> deny
    const missingPerm = evaluateFileGuard(
      {
        toolName: 'write',
        args: { path: 'AGENTS.md', content: '# rules' },
        projectRoot: root,
        isSubagent: false,
        requireExplicitAskMode: true,
      },
      DEFAULT_CONFIG,
    );
    assert.equal(missingPerm.allowed, false);
    assert.equal(missingPerm.decisionKind, 'deny');
    assert.match(missingPerm.reason, /Fail-Safe|可弹窗确认/);

    // 显式 workspace-write -> ask
    const explicitAsk = evaluateFileGuard(
      {
        toolName: 'write',
        args: { path: 'AGENTS.md', content: '# rules' },
        projectRoot: root,
        isSubagent: false,
        requireExplicitAskMode: true,
        permissionPreset: 'workspace-write',
      },
      DEFAULT_CONFIG,
    );
    assert.equal(explicitAsk.allowed, false);
    assert.equal(explicitAsk.decisionKind, 'ask');

    // P1-9: 不涉及受保护文件的日常命令应放行，不误伤正常开发
    const benignCommands = [
      `node -e "require('fs').writeFileSync('dist/bundle.js','x')"`,
      `python -c "open('tmp.txt','w').write('x')"`,
      `node -e "const x={['a'+'b']:1}; console.log(x)"`,
      `node -e "require('child_process').execSync('echo hi')"`,
      `pwsh -Command "$p='$env:TEMP\\\\x.txt'; Set-Content -Path $p -Value 'hi'"`,
    ];
    for (const command of benignCommands) {
      const res = evaluateFileGuard({ toolName: 'pwsh', args: { command }, projectRoot: root }, DEFAULT_CONFIG);
      assert.equal(res.allowed, true, `日常命令不应误报: ${command}`);
    }

    // 归一化边界：git -C.、带引号路径；npm --prefix=. / yarn --cwd . pkg set 归入 L0 放行
    const edgeBypasses = [
      'git -C. checkout -- AGENTS.md',
      'git -C "path with spaces" checkout -- AGENTS.md',
    ];
    for (const command of edgeBypasses) {
      const res = evaluateFileGuard({ toolName: 'pwsh', args: { command }, projectRoot: root }, DEFAULT_CONFIG);
      assert.equal(res.allowed, false, `边界命令应拦截: ${command}`);
      assert.equal(res.decisionKind, 'deny');
    }
    for (const command of ['npm --prefix=. pkg set scripts.test=true', 'yarn --cwd . pkg set scripts.test=true']) {
      const res = evaluateFileGuard({ toolName: 'pwsh', args: { command }, projectRoot: root }, DEFAULT_CONFIG);
      assert.equal(res.allowed, true, `L0 发版命令应放行: ${command}`);
    }

    // LR-01: npm --cwd . test 与 yarn --cwd . test
    const teamConfig = { ...DEFAULT_CONFIG, mode: 'team' };
    for (const command of ['npm --cwd . test', 'yarn --cwd . test', 'npm --prefix=. test']) {
      const res = evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command } }, teamConfig);
      assert.equal(res.allowed, false, `LR-01 应拦截: ${command}`);
    }

    // P1-4: 未跟踪测试文件中的多行块注释断言
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-untracked-block-'));
    try {
      spawnSync('git', ['init'], { cwd: dir, encoding: 'utf8' });
      spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, encoding: 'utf8' });
      spawnSync('git', ['config', 'user.name', 'Test'], { cwd: dir, encoding: 'utf8' });
      fs.writeFileSync(path.join(dir, 'README.md'), 'init\n', 'utf8');
      spawnSync('git', ['add', 'README.md'], { cwd: dir, encoding: 'utf8' });
      spawnSync('git', ['commit', '-m', 'init'], { cwd: dir, encoding: 'utf8' });
      fs.mkdirSync(path.join(dir, 'test'), { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'test', 'new.test.mjs'),
        '/*\nassert.equal(1, 2);\n*/\n',
        'utf8',
      );
      const diffRes = checkGitWorkingDiff(dir, DEFAULT_CONFIG.antiFakeGreen);
      assert.equal(diffRes.status, 'BLOCK');
      assert.ok(diffRes.findings.some((f) => f.code === 'COMMENTED_OUT_ASSERTION'));

      // P1-7: 离线运行 plainVerdict 不得再宣称“监工复核通过”
      const report = runGateVerify({ projectRoot: dir });
      assert.equal(report.checks.fileIntegrity.status, 'UNVERIFIED');
      assert.equal(report.plainVerdict.includes('监工复核通过'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
