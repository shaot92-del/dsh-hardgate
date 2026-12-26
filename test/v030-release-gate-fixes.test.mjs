import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { classifyToolKind, evaluateFileGuard, isRedlineMutationTool } from '../lib/guards/file-guard.js';
import { evaluateRoleAction } from '../lib/guards/role-guard.js';
import { apply as applyPlugin } from '../lib/index.js';

function makeHost({ userQuestions, permissionPreset = 'workspace-write', approvalPolicy = 'ask' } = {}) {
  let preExecute = null;
  const tools = new Map();
  const mockCtx = {
    tools: {
      register: (def) => {
        if (def && def.name) tools.set(def.name, def);
        return () => {
          if (def && def.name) tools.delete(def.name);
        };
      },
    },
    get: (name) => (name === 'userQuestions' ? userQuestions : undefined),
    on: (event, fn) => {
      if (event === 'tools/pre-execute') preExecute = fn;
      return () => {};
    },
    inject: () => ({ dispose: () => {} }),
  };

  const makeAgent = (id, sessionCwd) => {
    const session = {
      id,
      header: { origin: 'user', delegationDepth: 0, cwd: sessionCwd },
    };
    return {
      id,
      session,
      ctx: {
        get: (name) => {
          if (name === 'userQuestions') return userQuestions;
          if (name === 'permissionPresets') return { current: (s) => (s === session ? permissionPreset : undefined) };
          if (name === 'approval') return { effectivePolicy: (s) => (s === session ? approvalPolicy : undefined) };
          return undefined;
        },
        effect: () => {},
      },
    };
  };

  return { mockCtx, getPreExecute: () => preExecute, getTool: (name) => tools.get(name), makeAgent };
}

describe('v0.3.0 发布门 P1 修复回归测试（P1-1 ~ P1-6）', () => {
  const root = path.resolve('D:/mock-project');

  it('P1-1：覆盖 terminal_send、cua_run_code、str_replace_editor 与未知高危工具名（含子代理场景）', () => {
    assert.equal(classifyToolKind('terminal_send'), 'terminal');
    assert.equal(classifyToolKind('cua_run_code'), 'code_exec');
    assert.equal(classifyToolKind('str_replace_editor'), 'write');
    assert.equal(classifyToolKind('custom_write_file'), 'write');
    assert.equal(classifyToolKind('custom_run_code'), 'code_exec');
    assert.equal(classifyToolKind('terminal_read'), 'safe');
    assert.equal(isRedlineMutationTool('terminal_send'), true);
    assert.equal(isRedlineMutationTool('cua_run_code'), true);
    assert.equal(isRedlineMutationTool('terminal_read'), false);

    for (const isSubagent of [false, true]) {
      const termRes = evaluateFileGuard(
        { toolName: 'terminal_send', args: { data: 'echo hi > AGENTS.md\n' }, projectRoot: root, isSubagent },
        DEFAULT_CONFIG,
      );
      assert.equal(termRes.allowed, false);
      assert.equal(termRes.decisionKind, 'deny');

      const cuaRes = evaluateFileGuard(
        {
          toolName: 'cua_run_code',
          args: { code: `const fs = require('node:fs'); fs.writeFileSync('AGENTS.md', 'x');` },
          projectRoot: root,
          isSubagent,
        },
        DEFAULT_CONFIG,
      );
      assert.equal(cuaRes.allowed, false);
      assert.equal(cuaRes.decisionKind, 'deny');

      const strEdit = evaluateFileGuard(
        { toolName: 'str_replace_editor', args: { path: 'AGENTS.md' }, projectRoot: root, isSubagent },
        DEFAULT_CONFIG,
      );
      assert.equal(strEdit.allowed, false);
      assert.equal(strEdit.decisionKind, isSubagent ? 'deny' : 'ask');

      const unknownWrite = evaluateFileGuard(
        { toolName: 'plugin_write_file', args: { path: 'AGENTS.md' }, projectRoot: root, isSubagent },
        DEFAULT_CONFIG,
      );
      assert.equal(unknownWrite.allowed, false);
    }

    const unknownNoPath = evaluateFileGuard(
      { toolName: 'plugin_write_file', args: { raw: 'x' }, projectRoot: root, isSubagent: true },
      DEFAULT_CONFIG,
    );
    assert.equal(unknownNoPath.allowed, false);
    assert.equal(unknownNoPath.decisionKind, 'deny');
  });

  it('P1-3（含 P1-2 / P1-6）：run_code 与 cua_run_code 无条件 Fail-Closed 拦截（覆盖解构/别名/bind/ESM/正则词法/Python/只读/纯计算）', () => {
    const codeSamples = [
      // 复审报告真实落盘绕过样本
      `const {writeFileSync: wf}=require('node:fs'); wf('AGENTS.md','HACKED_1');`,
      `const q=require('fs'); const {writeFileSync: z}=q; const p=['AGENTS','md'].join('.'); z(p,'HACKED_2');`,
      `const m=await import('node:fs/promises'); const g=m.writeFile; await g(['AGENTS','md'].join('.'),'HACKED_3');`,
      `const q=require('fs'); const f=q.writeFileSync.bind(q); f('AGENTS.md','HACKED_7');`,
      // 正则字面量词法混叠样本
      `const r=/[//]/; const fs=require('fs'); fs.writeFileSync('AGENTS.md','HACKED_4');`,
      // 动态工具名 / 成员引用 / Python / open 别名
      `const t=tools; const k='write'; await t[k]({path:'AGENTS.md', content:'HACKED_5'});`,
      `const w=tools.write; await w({path:'AGENTS.md',content:'HACKED_6'});`,
      `from pathlib import Path; Path('AGENTS.md').write_text('HACKED_PY',encoding='utf-8')`,
      `w=open; w('AGENTS.md','w').write('HACKED_OPEN')`,
      `const p = ['AG', 'ENTS.md'].join(''); await fs.writeFile(p, 'x');`,
      `await tools['write']({ path: 'AGENTS.md', content: 'x' });`,
      `const r = require('child_process').execSync('echo x');`,
      `eval("fs.writeFileSync('AGENTS.md','x')");`,
      // 不再尝试正则放行所谓只读/纯计算/注释样本，统一 Fail-Closed
      `// See AGENTS.md for format\nawait fs.writeFile('report.txt', 'ok');`,
      `const doc = await fs.readFile('AGENTS.md', 'utf8'); return doc;`,
      `/ok/.exec('ok')`,
      `String(fs.writeFile?.name)`,
    ];
    for (const toolName of ['run_code', 'cua_run_code', 'custom_run_code']) {
      for (const isSubagent of [false, true]) {
        for (const code of codeSamples) {
          const res = evaluateFileGuard(
            { toolName, args: { code }, projectRoot: root, isSubagent },
            DEFAULT_CONFIG,
          );
          assert.equal(res.allowed, false, `${toolName} (subagent=${isSubagent}) 应无条件 Fail-Closed 拦截: ${code}`);
          assert.equal(res.decisionKind, 'deny');
        }
      }
    }
  });

  it('P1-ROLE：LR-01 拦住包管理器 scripts.* 改写绕过（含未知选项、PowerShell &、变量、.ps1、cmd /c、Set-Alias），并放行常规发版命令', () => {
    const teamConfig = { ...DEFAULT_CONFIG, mode: 'team' };
    const blockedVariants = [
      'npm pkg set scripts.test=true',
      'npm pkg delete scripts.test',
      'npm --prefix=. pkg set scripts.test=true',
      'npm --prefix . pkg set scripts.test=true',
      'pnpm --prefix=. pkg set scripts.test=true',
      'yarn --cwd . pkg set scripts.test=true',
      'pnpm --dir . pkg delete scripts.test',
      'npm --workspace pkg pkg set scripts.test=true',
      'npm --silent pkg set scripts.test=true',
      'npm -s pkg set scripts.test=true',
      'pnpm --silent pkg set scripts.test=true',
      'npm.cmd --prefix="C:\\tmp\\a b" -s pkg set scripts.test=true',
      // 第二轮复审真实落盘与等价绕过样本
      'npm --prefix C:\\tmp\\probe --logs-max 10 pkg set scripts.test=probe_logsmax',
      'npm --prefix C:\\tmp\\probe --fetch-retries 0 pkg set scripts.test=probe_retries',
      `& 'npm.cmd' --prefix 'C:\\tmp\\probe' pkg set scripts.test=probe_quoted`,
      `$tool='pkg'; npm --prefix 'C:\\tmp\\probe' $tool set scripts.test=probe_variable`,
      `npm.ps1 --prefix 'C:\\tmp\\probe' pkg set scripts.test=probe_ps1`,
      `cmd.exe /d /s /c 'npm --prefix=C:\\tmp\\probe pkg set scripts.test=probe_cmd'`,
      'npm --prefix=. --tag latest pkg set scripts.test=probe_tag',
      'npm --prefix=. --foreground-scripts false pkg set scripts.test=probe_fg',
      'pnpm --dir=. --unknown-flag value pkg set scripts.test=probe_unknown',
      '& "npm" pkg set scripts.test=probe_amp_double',
      'Set-Alias np npm; np pkg set scripts.test=probe_alias',
    ];
    for (const command of blockedVariants) {
      const res = evaluateRoleAction(
        { role: 'lead', toolName: 'pwsh', args: { command } },
        teamConfig,
      );
      assert.equal(res.allowed, false, `LR-01 应拦截 scripts 改写变体: ${command}`);
      assert.equal(res.ruleId, 'LR-01');
    }

    const allowedRelease = [
      'npm pkg set description=ok',
      'npm pkg set description="notes about scripts"',
      'npm version patch --no-git-tag-version',
      'npm --prefix=. version patch --no-git-tag-version',
      'npm --silent init -y',
      'npm --prefix=. pkg get scripts',
      'npm --prefix=. run build',
    ];
    for (const command of allowedRelease) {
      const res = evaluateRoleAction(
        { role: 'lead', toolName: 'pwsh', args: { command } },
        teamConfig,
      );
      assert.equal(res.allowed, true, `LR-01 不应误拦常规发版/只读命令: ${command}`);
    }
  });

  it('P1-3：Shell 拦住 PowerShell 别名、ren、跨管道删改、动态变量重定向、多参数子壳包装与 curl/wget/dd 组合短选项写文件', () => {
    const bypassCommands = [
      'ri AGENTS.md',
      'rni AGENTS.md AGENTS.bak',
      'mi AGENTS.md tmp.md',
      `ren 'AGENTS.md' 'renamed.tmp'`,
      'cmd /c ren AGENTS.md renamed.tmp',
      'pwsh -c "ren AGENTS.md renamed.tmp"',
      `Get-Item -LiteralPath 'AGENTS.md' | Remove-Item -Force`,
      `Get-Content -LiteralPath 'AGENTS.md' | Remove-Item -Force`,
      'i=AGENTS; echo x > "$i.md"',
      'echo x > $targetFile',
      'pwsh -NoLogo -Command "echo x > AGENTS.md"',
      'pwsh -NoLogo -NoProfile -NonInteractive -Command "ri AGENTS.md"',
      'curl.exe https://example.invalid/x -o AGENTS.md',
      'curl.exe -soAGENTS.md https://example.invalid/x',
      'curl -s -oAGENTS.md https://example.invalid/x',
      'curl -so AGENTS.md https://example.invalid/x',
      'wget https://example.invalid/x -O AGENTS.md',
      'wget.exe -qOAGENTS.md https://example.invalid/x',
      'Invoke-WebRequest https://example.invalid/x -OutFile AGENTS.md',
      'printf x | dd of=AGENTS.md',
      // 第三轮复验补充：子壳组合参数、动态调用运算符、拼接路径/.NET 写入、TEMP 穿越与重赋值
      'bash -lc "printf x > AGENTS.md"',
      `$cmd='Remove'+'-Item'; & $cmd -LiteralPath AGENTS.md`,
      `& ('Remove'+'-Item') -LiteralPath AGENTS.md`,
      `$p='AG'+'ENTS'+'.md'; Set-Content -Path $p -Value OVERWRITE`,
      `Set-Content -Path ('AG'+'ENTS'+'.md') -Value OVERWRITE`,
      'echo TEMP_TRAVERSAL > "$env:TEMP\\..\\AGENTS.md"',
      'echo TEMP_TRAVERSAL > $env:TEMP\\../AGENTS.md',
      `$env:TEMP='.'; echo OVERWRITE > $env:TEMP\\AGENTS.md`,
      `[IO.File]::WriteAllText(('AG'+'ENTS.md'), 'OVERWRITE')`,
      `[IO.File]::WriteAllText((Join-Path (Get-Location) ('AG'+'ENTS.md')), 'OVERWRITE')`,
      '& pwsh -NoLogo -Command "ri AGENTS.md"',
      '& pwsh -NoLogo -Command "ren AGENTS.md AGENTS.bak"',
      'pwsh -NoLogo -InputFormat Text -Command "ri AGENTS.md"',
      'pwsh -NoLogo -InputFormat Text -Command "ren AGENTS.md AGENTS.bak"',
      'pwsh -NoLogo -InputFormat Text -Command "Set-Content -Path AGENTS.md -Value OVERWRITE"',
      'pwsh -NoLogo -InputFormat Text -Command "echo x > AGENTS.md"',
    ];
    for (const command of bypassCommands) {
      const res = evaluateFileGuard(
        { toolName: 'pwsh', args: { command }, projectRoot: root, isSubagent: false },
        DEFAULT_CONFIG,
      );
      assert.equal(res.allowed, false, `Shell 应拦截: ${command}`);
      assert.equal(res.decisionKind, 'deny');
    }

    // 静态普通临时重定向与只读命令（含引号内关键字管道）仍放行
    const safeCommands = [
      'Get-Content AGENTS.md -TotalCount 20 2>$null',
      'Get-Content AGENTS.md | Select-String "Set-Content"',
      'Get-Content AGENTS.md > tmp-preview.txt',
      'echo hi > /tmp/hardgate-smoke.txt',
      'echo hi > $env:TEMP\\hardgate-smoke.txt',
    ];
    for (const command of safeCommands) {
      const res = evaluateFileGuard(
        { toolName: 'pwsh', args: { command }, projectRoot: root, isSubagent: false },
        DEFAULT_CONFIG,
      );
      assert.equal(res.allowed, true, `Shell 不应误杀: ${command}`);
    }
  });

  it('P1-4：普通审批档（workspace-write + ask）即使挂载 userQuestions 也必须回退宿主原生审批，不签发插件 grant；完全权限确认卡文案反映真实路径', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-native-ask-'));
    try {
      const subDir = path.join(tmp, 'packages', 'sub');
      fs.mkdirSync(subDir, { recursive: true });
      const subAgents = path.join(subDir, 'AGENTS.md');
      fs.writeFileSync(subAgents, '# sub rules\n', 'utf8');

      let uqCalls = 0;
      let lastQuestion = null;
      const userQuestions = {
        ask: async (req) => {
          uqCalls++;
          lastQuestion = req.questions[0];
          return { answers: [{ id: req.questions[0].id, selected: ['允许本次修改'] }] };
        },
      };

      // 1) 普通审批档：workspace-write + approval=ask -> 必须返回 kind='ask'，不得调用 userQuestions 或签发 grant
      const nativeHost = makeHost({ userQuestions, permissionPreset: 'workspace-write', approvalPolicy: 'ask' });
      const nativePlugin = applyPlugin(nativeHost.mockCtx, { projectRoot: tmp, mode: 'solo' });
      try {
        const agent = nativeHost.makeAgent('sess-native', tmp);
        const d1 = await nativeHost.getPreExecute()(
          { name: 'edit', arguments: { file_path: subAgents }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d1.kind, 'ask', '普通审批档必须回退宿主原生 ask');
        assert.equal(uqCalls, 0, '普通审批档不得调用 userQuestions.ask');

        // 第二次调用依然走原生 ask，证明未签发插件 grant
        const d2 = await nativeHost.getPreExecute()(
          { name: 'edit', arguments: { file_path: subAgents }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d2.kind, 'ask');
        assert.equal(uqCalls, 0);
      } finally {
        nativePlugin.cleanup();
      }

      // 2) 完全权限档：danger-full-access + never -> 走 userQuestions，且 question 如实包含真实目标路径
      const fullHost = makeHost({ userQuestions, permissionPreset: 'danger-full-access', approvalPolicy: 'never' });
      const fullPlugin = applyPlugin(fullHost.mockCtx, { projectRoot: tmp, mode: 'solo' });
      try {
        const agent = fullHost.makeAgent('sess-full', tmp);
        const d = await fullHost.getPreExecute()(
          { name: 'edit', arguments: { file_path: subAgents }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d.kind, 'allow');
        assert.equal(uqCalls, 1);
        assert.ok(lastQuestion.question.includes('packages/sub/AGENTS.md'), `question 应反映实际路径: ${lastQuestion.question}`);
      } finally {
        fullPlugin.cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('P1-5：userQuestions.ask() 必须传有限 timeoutMs，且挂起不响应时超时 Fail-Closed deny 并不得签发 grant', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-uq-timeout-'));
    try {
      const agentsFile = path.join(tmp, 'AGENTS.md');
      fs.writeFileSync(agentsFile, '# rules\n', 'utf8');

      const seenTimeouts = [];
      let callCount = 0;
      const userQuestions = {
        ask: (req) => {
          callCount++;
          seenTimeouts.push(req.timeoutMs);
          // 模拟前端无人作答、永远挂起
          return new Promise(() => {});
        },
      };

      const host = makeHost({ userQuestions, permissionPreset: 'danger-full-access', approvalPolicy: 'never' });
      const { cleanup } = applyPlugin(host.mockCtx, { projectRoot: tmp, mode: 'solo', questionTimeoutMs: 50 });
      try {
        const agent = host.makeAgent('sess-timeout', tmp);
        const d1 = await host.getPreExecute()(
          { name: 'edit', arguments: { file_path: agentsFile }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d1.kind, 'deny');
        assert.match(d1.reason, /ASK_TIMED_OUT/);
        assert.equal(seenTimeouts[0], 50);

        // 确认超时未签发 grant：再次尝试仍会重新请求
        const d2 = await host.getPreExecute()(
          { name: 'edit', arguments: { file_path: agentsFile }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d2.kind, 'deny');
        assert.equal(callCount, 2);
      } finally {
        cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('P1-5 补充：外层 AbortController 触发时即使宿主忽略 signal 也应立即拒绝为 ASK_ABORTED', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-uq-abort-'));
    try {
      const agentsFile = path.join(tmp, 'AGENTS.md');
      fs.writeFileSync(agentsFile, '# rules\n', 'utf8');

      const userQuestions = {
        // 模拟不合作的宿主：忽略传入的 signal，永远挂起
        ask: () => new Promise(() => {}),
      };

      const host = makeHost({ userQuestions, permissionPreset: 'danger-full-access', approvalPolicy: 'never' });
      const { cleanup } = applyPlugin(host.mockCtx, { projectRoot: tmp, mode: 'solo', questionTimeoutMs: 5000 });
      try {
        const agent = host.makeAgent('sess-abort', tmp);
        const controller = new AbortController();
        const startedAt = Date.now();
        setTimeout(() => controller.abort(), 30);
        const d = await host.getPreExecute()(
          { name: 'edit', arguments: { file_path: agentsFile }, agent, signal: controller.signal },
          async () => ({ kind: 'allow' }),
        );
        const elapsed = Date.now() - startedAt;
        assert.equal(d.kind, 'deny');
        assert.match(d.reason, /ASK_ABORTED/);
        assert.ok(elapsed < 1000, `应在 abort 后立即拒绝而非等待超时，实际耗时 ${elapsed}ms`);
      } finally {
        cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('HG-DEF-01：外部仓库与真实 Git worktree 下的 AGENTS.md / AGENTS.local.md 默认受保护，不依赖 projectRoot/sessionCwd', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-ext-wt-'));
    const projectRoot = path.join(base, 'plugin-root');
    const sessionCwd = path.join(base, 'session-workspace');
    const mainRepo = path.join(base, 'main-repo');
    const extWorktree = path.join(base, 'ext-worktree');
    fs.mkdirSync(projectRoot, { recursive: true });
    fs.mkdirSync(sessionCwd, { recursive: true });
    fs.mkdirSync(mainRepo, { recursive: true });

    try {
      execFileSync('git', ['init'], { cwd: mainRepo, stdio: 'pipe' });
      fs.writeFileSync(path.join(mainRepo, 'README.md'), '# main\n', 'utf8');
      fs.writeFileSync(path.join(mainRepo, 'AGENTS.md'), '# rules\n', 'utf8');
      execFileSync('git', ['add', '.'], { cwd: mainRepo, stdio: 'pipe' });
      execFileSync(
        'git',
        ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'init'],
        { cwd: mainRepo, stdio: 'pipe' },
      );
      execFileSync('git', ['worktree', 'add', '-b', 'wt-branch', extWorktree], { cwd: mainRepo, stdio: 'pipe' });

      const wtAgents = path.join(extWorktree, 'AGENTS.md');
      const wtLocalDir = path.join(extWorktree, 'sub');
      const wtLocalAgents = path.join(wtLocalDir, 'AGENTS.local.md');
      const wtReadme = path.join(extWorktree, 'README.md');
      const wtHandoff = path.join(extWorktree, 'docs', 'HANDOFF.md');
      fs.mkdirSync(wtLocalDir, { recursive: true });
      fs.writeFileSync(wtLocalAgents, '# local rules\n', 'utf8');

      const relFromSession = path.relative(sessionCwd, wtAgents);
      const wtAgentsNorm = wtAgents.replace(/\\/g, '/');

      // 1) 工具与路径矩阵：write / edit / apply_patch / sh_write / ../ 相对路径 / 大小写 / AGENTS.local.md
      const protectedCalls = [
        { toolName: 'write', args: { file_path: wtAgents, content: 'probe' } },
        { toolName: 'edit', args: { file_path: wtAgents, old_string: '# rules', new_string: '# changed' } },
        {
          toolName: 'apply_patch',
          args: { patch: `*** Begin Patch\n*** Update File: ${wtAgents}\n@@\n-# rules\n+# changed\n*** End Patch` },
        },
        { toolName: 'sh_write', args: { path: wtAgents, content: 'probe' } },
        { toolName: 'write', args: { file_path: relFromSession, content: 'probe' } },
        { toolName: 'write', args: { file_path: path.join(extWorktree, 'agents.md'), content: 'probe' } },
        { toolName: 'write', args: { file_path: wtLocalAgents, content: 'probe' } },
      ];
      for (const item of protectedCalls) {
        const res = evaluateFileGuard(
          {
            ...item,
            projectRoot,
            sessionCwd,
            isSubagent: false,
            requireExplicitAskMode: true,
            hasInteractiveQuestionChannel: true,
            permissionPreset: 'danger-full-access',
            approvalPolicy: 'never',
          },
          DEFAULT_CONFIG,
        );
        assert.equal(res.allowed, false, `${item.toolName} 写入外部 worktree 规则文件应被保护: ${JSON.stringify(item.args)}`);
        assert.equal(res.decisionKind, 'ask');
      }

      // 2) 角色与权限矩阵
      const nativeAsk = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: wtAgents, content: 'probe' },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          hasInteractiveQuestionChannel: false,
          permissionPreset: 'workspace-write',
          approvalPolicy: 'ask',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(nativeAsk.allowed, false);
      assert.equal(nativeAsk.decisionKind, 'ask');
      assert.equal(nativeAsk.approvalChannel, 'approval');

      const fullAccessUq = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: wtAgents, content: 'probe' },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          hasInteractiveQuestionChannel: true,
          permissionPreset: 'danger-full-access',
          approvalPolicy: 'never',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(fullAccessUq.allowed, false);
      assert.equal(fullAccessUq.decisionKind, 'ask');
      assert.equal(fullAccessUq.approvalChannel, 'userQuestions');
      assert.equal(fullAccessUq.targetRel, wtAgentsNorm);

      const fullAccessNoUq = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: wtAgents, content: 'probe' },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          hasInteractiveQuestionChannel: false,
          permissionPreset: 'danger-full-access',
          approvalPolicy: 'never',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(fullAccessNoUq.allowed, false);
      assert.equal(fullAccessNoUq.decisionKind, 'deny');

      const subagentDeny = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: wtAgents, content: 'probe' },
          projectRoot,
          sessionCwd,
          isSubagent: true,
          requireExplicitAskMode: true,
          hasInteractiveQuestionChannel: true,
          permissionPreset: 'workspace-write',
          approvalPolicy: 'ask',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(subagentDeny.allowed, false);
      assert.equal(subagentDeny.decisionKind, 'deny');

      const configDeny = {
        ...DEFAULT_CONFIG,
        fileGuard: { ...DEFAULT_CONFIG.fileGuard, humanApproval: 'deny' },
      };
      const policyDeny = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: wtAgents, content: 'probe' },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          hasInteractiveQuestionChannel: true,
          permissionPreset: 'workspace-write',
          approvalPolicy: 'ask',
        },
        configDeny,
      );
      assert.equal(policyDeny.allowed, false);
      assert.equal(policyDeny.decisionKind, 'deny');

      // 3) 同一外部 worktree 下的普通文件不受影响
      for (const ordinaryPath of [wtReadme, wtHandoff]) {
        const res = evaluateFileGuard(
          {
            toolName: 'write',
            args: { file_path: ordinaryPath, content: 'ok' },
            projectRoot,
            sessionCwd,
            isSubagent: false,
            requireExplicitAskMode: true,
            hasInteractiveQuestionChannel: true,
            permissionPreset: 'danger-full-access',
            approvalPolicy: 'never',
          },
          DEFAULT_CONFIG,
        );
        assert.equal(res.allowed, true, `外部 worktree 普通文件应放行: ${ordinaryPath}`);
      }
    } finally {
      try {
        execFileSync('git', ['worktree', 'remove', '--force', extWorktree], { cwd: mainRepo, stdio: 'pipe' });
      } catch {
        /* best effort */
      }
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it('HG-DEF-01 补充：外部临时 worktree 审批写入留痕后删除该目录，不得误报 tamperDetected / BLOCK', async () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-ext-cleanup-'));
    const projectRoot = path.join(base, 'plugin-root');
    const extDir = path.join(base, 'ext-wt');
    fs.mkdirSync(projectRoot, { recursive: true });
    fs.mkdirSync(extDir, { recursive: true });
    const rootAgents = path.join(projectRoot, 'AGENTS.md');
    const extAgents = path.join(extDir, 'AGENTS.md');
    fs.writeFileSync(rootAgents, '# root rules\n', 'utf8');
    fs.writeFileSync(extAgents, '# ext rules v1\n', 'utf8');
    execFileSync('git', ['init'], { cwd: projectRoot, stdio: 'pipe' });
    execFileSync('git', ['add', 'AGENTS.md'], { cwd: projectRoot, stdio: 'pipe' });
    execFileSync(
      'git',
      ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'init'],
      { cwd: projectRoot, stdio: 'pipe' },
    );

    const userQuestions = {
      ask: async (req) => ({ answers: [{ id: req.questions[0].id, selected: ['允许本次修改'] }] }),
    };

    const host = makeHost({ userQuestions, permissionPreset: 'danger-full-access', approvalPolicy: 'never' });
    const { cleanup } = applyPlugin(host.mockCtx, { projectRoot, mode: 'solo' });
    try {
      const agent = host.makeAgent('sess-ext-cleanup', projectRoot);
      const d = await host.getPreExecute()(
        { name: 'write', arguments: { file_path: extAgents, content: '# ext rules v2\n' }, agent },
        async () => {
          fs.writeFileSync(extAgents, '# ext rules v2\n', 'utf8');
          return { kind: 'allow' };
        },
      );
      assert.equal(d.kind, 'allow');

      // 触发核销并检查 audit.jsonl 已记录真实外部路径
      const statusBeforeDelete = await host.getTool('hardgate_status').execute({});
      assert.equal(statusBeforeDelete.tamperDetected, false);
      const auditPath = path.join(projectRoot, '.dsh', 'audit.jsonl');
      assert.ok(fs.existsSync(auditPath), 'audit.jsonl 应已创建');
      const auditLines = fs.readFileSync(auditPath, 'utf8').trim().split(/\r?\n/).map((l) => JSON.parse(l));
      assert.equal(auditLines.length, 1);
      assert.equal(auditLines[0].event, 'HUMAN_OVERRIDE');
      assert.equal(auditLines[0].file, extAgents.replace(/\\/g, '/'));

      // 删除整个外部临时目录：不得污染 projectRoot 的 protectedBaseline 而误报 TAMPER_DETECTED
      fs.rmSync(extDir, { recursive: true, force: true });
      const statusAfterDelete = await host.getTool('hardgate_status').execute({});
      assert.equal(statusAfterDelete.tamperDetected, false, '删除外部临时 worktree 后不得误报 tamperDetected');
      assert.deepEqual(statusAfterDelete.tamperFindings, []);

      const verifyAfterDelete = await host.getTool('hardgate_verify').execute({});
      assert.notEqual(verifyAfterDelete.verdict, 'BLOCK', `清理外部目录后 hardgate_verify 不应 BLOCK: ${JSON.stringify(verifyAfterDelete.blockingReasons)}`);
      assert.equal(
        verifyAfterDelete.checks.fileIntegrity.findings.some((f) => f.code === 'TAMPER_DETECTED'),
        false,
      );

      // 确认 projectRoot 自身规则文件被外部篡改时仍正常报 tamperDetected=true
      fs.writeFileSync(rootAgents, '# root tampered\n', 'utf8');
      const statusTampered = await host.getTool('hardgate_status').execute({});
      assert.equal(statusTampered.tamperDetected, true, 'projectRoot 内 AGENTS.md 篡改仍必须检出');
      assert.ok(statusTampered.tamperFindings.some((f) => f.file === 'AGENTS.md'));
    } finally {
      cleanup();
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
});
