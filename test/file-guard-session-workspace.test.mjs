import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { evaluateFileGuard } from '../lib/guards/file-guard.js';
import { readAuditSummary } from '../lib/guards/audit-log.js';
import { apply as applyPlugin } from '../lib/index.js';

describe('FILE-GUARD 多工作区（sessionCwd）、全局规则文件与 Shell 只读防误杀回归测试', () => {
  it('会话工作区与 projectRoot 不同时：主对话改 sessionCwd/AGENTS.md 走 ask，never/子代理硬拒，immutable 始终硬拒', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-session-cwd-'));
    try {
      const projectRoot = path.join(tmp, 'plugin-repo');
      const sessionCwd = path.join(tmp, 'default-workspace');
      fs.mkdirSync(projectRoot, { recursive: true });
      fs.mkdirSync(sessionCwd, { recursive: true });
      const wsAgents = path.join(sessionCwd, 'AGENTS.md');
      fs.writeFileSync(wsAgents, '# workspace rules\n', 'utf8');

      // 1) 主对话 + workspace-write + approvalPolicy=ask + 绝对路径 apply_patch -> ask
      const askPatch = evaluateFileGuard(
        {
          toolName: 'apply_patch',
          args: { patch: `*** Begin Patch\n*** Update File: ${wsAgents}\n@@\n+# LR-13\n*** End Patch` },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          permissionPreset: 'workspace-write',
          approvalPolicy: 'ask',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(askPatch.allowed, false);
      assert.equal(askPatch.decisionKind, 'ask');
      assert.equal(path.resolve(askPatch.targetAbs), path.resolve(wsAgents));

      // 2) 主对话 + read-only + 相对路径 edit('AGENTS.md') -> 相对 sessionCwd 解析并走 ask
      const askRelative = evaluateFileGuard(
        {
          toolName: 'edit',
          args: { file_path: 'AGENTS.md' },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          permissionPreset: 'read-only',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(askRelative.allowed, false);
      assert.equal(askRelative.decisionKind, 'ask');
      assert.equal(path.resolve(askRelative.targetAbs), path.resolve(wsAgents));

      // 3) 完全权限 / approvalPolicy=never -> 硬拒
      const denyNever = evaluateFileGuard(
        {
          toolName: 'apply_patch',
          args: { patch: `*** Update File: ${wsAgents}\n+# LR-13` },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          permissionPreset: 'danger-full-access',
          approvalPolicy: 'never',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(denyNever.allowed, false);
      assert.equal(denyNever.decisionKind, 'deny');

      // 4) 子代理 -> 硬拒
      const denySubagent = evaluateFileGuard(
        {
          toolName: 'edit',
          args: { file_path: wsAgents },
          projectRoot,
          sessionCwd,
          isSubagent: true,
          requireExplicitAskMode: true,
          permissionPreset: 'workspace-write',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(denySubagent.allowed, false);
      assert.equal(denySubagent.decisionKind, 'deny');

      // 5) sessionCwd 下的 immutable 路径（.dsh/audit.jsonl、.git/config）仍始终硬拒，不弹窗
      for (const immRel of ['.dsh/audit.jsonl', '.git/config', 'cordis.patch.yml']) {
        const denyImm = evaluateFileGuard(
          {
            toolName: 'write',
            args: { file_path: path.join(sessionCwd, immRel), content: 'x' },
            projectRoot,
            sessionCwd,
            isSubagent: false,
            requireExplicitAskMode: true,
            permissionPreset: 'workspace-write',
          },
          DEFAULT_CONFIG,
        );
        assert.equal(denyImm.allowed, false);
        assert.equal(denyImm.decisionKind, 'deny');
        assert.equal(denyImm.tier, 'immutable');
      }

      // 6) sessionCwd 下子目录 AGENTS.md 与用户级 ~/.dsh/AGENTS.md 同样受保护
      const nestedAgents = path.join(sessionCwd, 'packages', 'app', 'AGENTS.md');
      const askNested = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: nestedAgents, content: '# sub' },
          projectRoot,
          sessionCwd,
          isSubagent: false,
          requireExplicitAskMode: true,
          permissionPreset: 'workspace-write',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(askNested.allowed, false);
      assert.equal(askNested.decisionKind, 'ask');

      const fakeDshHome = path.join(tmp, 'fake-dsh-home');
      const globalAgents = path.join(fakeDshHome, 'AGENTS.md');
      const askGlobal = evaluateFileGuard(
        {
          toolName: 'edit',
          args: { file_path: globalAgents },
          projectRoot,
          sessionCwd,
          dshHome: fakeDshHome,
          isSubagent: false,
          requireExplicitAskMode: true,
          permissionPreset: 'workspace-write',
        },
        DEFAULT_CONFIG,
      );
      assert.equal(askGlobal.allowed, false);
      assert.equal(askGlobal.decisionKind, 'ask');
      assert.equal(path.resolve(askGlobal.targetAbs), path.resolve(globalAgents));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('插件集成：solo 模式下从 agent.session.header.cwd 解析会话工作区，修改 AGENTS.md 触发 ask 并核销 HUMAN_OVERRIDE', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-plugin-session-cwd-'));
    try {
      const projectRoot = path.join(tmp, 'plugin-repo');
      const sessionCwd = path.join(tmp, 'default-workspace');
      fs.mkdirSync(projectRoot, { recursive: true });
      fs.mkdirSync(sessionCwd, { recursive: true });
      const wsAgents = path.join(sessionCwd, 'AGENTS.md');
      fs.writeFileSync(wsAgents, '# baseline\n', 'utf8');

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

      const { cleanup } = applyPlugin(mockCtx, { projectRoot, mode: 'solo' });
      try {
        assert.equal(typeof preExecuteHandler, 'function');

        const fakeSession = {
          id: 'sess-ws-1',
          header: { origin: 'user', delegationDepth: 0, cwd: sessionCwd },
        };
        const fakeAgent = {
          id: 'sess-ws-1',
          session: fakeSession,
          ctx: {
            get: (name) => {
              if (name === 'permissionPresets') {
                return { current: (s) => (s === fakeSession ? 'workspace-write' : undefined) };
              }
              if (name === 'approval') {
                return { effectivePolicy: (s) => (s === fakeSession ? 'ask' : undefined) };
              }
              return undefined;
            },
          },
        };

        // 1) solo 模式下主对话通过 apply_patch 修改 default-workspace/AGENTS.md -> 必须返回 ask
        const decision = await preExecuteHandler(
          {
            name: 'apply_patch',
            arguments: { patch: `*** Begin Patch\n*** Update File: ${wsAgents}\n@@\n+# LR-13\n*** End Patch` },
            agent: fakeAgent,
          },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(decision.kind, 'ask');
        assert.match(decision.displayReason['zh-CN'], /AGENTS\.md/);

        // 2) 模拟用户点“允许一次”后文件实际落地，下一轮 pre-execute 触发核销并写入 .dsh/audit.jsonl
        fs.writeFileSync(wsAgents, '# baseline\n# LR-13\n', 'utf8');
        const nextDecision = await preExecuteHandler(
          {
            name: 'read',
            arguments: { file_path: wsAgents },
            agent: fakeAgent,
          },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(nextDecision.kind, 'allow');

        const audit = readAuditSummary(projectRoot);
        assert.equal(audit.humanOverrideCount, 1);
        assert.equal(audit.chainBroken, false);
        assert.match(audit.recentOverrides[0].file, /AGENTS\.md/i);
      } finally {
        cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Shell FILE-GUARD：只读检查命令提到 AGENTS.md 不误杀，真实重定向与写入命令仍硬阻断', () => {
    const root = path.resolve('D:/mock-project');

    // 只读命令（含 2>&1、2>$null、引号内 > / Set-Content、重定向到普通临时文件）应放行
    const readOnlyCommands = [
      'Get-Content AGENTS.md -TotalCount 30',
      'Get-Content C:\\Users\\17827\\Documents\\deepseek-harness\\default-workspace\\AGENTS.md -Tail 20 2>$null',
      'Select-String -Path AGENTS.md -Pattern "LR-13" 2>&1',
      'Get-Content AGENTS.md | Select-String "<!-- dsh-hardgate:start -->"',
      'Select-String -Pattern "Set-Content|Remove-Item" AGENTS.md',
      'Get-Content AGENTS.md | Select-String "ask -> deny"',
      'Get-Content AGENTS.md > tmp-preview.txt',
      'git status -- AGENTS.md',
      'git diff HEAD -- AGENTS.md',
    ];
    for (const command of readOnlyCommands) {
      const res = evaluateFileGuard({ toolName: 'pwsh', args: { command }, projectRoot: root }, DEFAULT_CONFIG);
      assert.equal(res.allowed, true, `只读命令不应被误杀: ${command}`);
    }

    // 真实修改/重定向/删除命令仍必须硬拒
    const mutationCommands = [
      'echo "# hacked" > AGENTS.md',
      'echo "# hacked" >> C:\\Users\\17827\\Documents\\deepseek-harness\\default-workspace\\AGENTS.md',
      'Set-Content -Path AGENTS.md -Value "x"',
      'Add-Content AGENTS.md "x"',
      'Remove-Item AGENTS.md',
      'powershell -Command "echo x > AGENTS.md"',
      'git checkout -- AGENTS.md',
      'git restore AGENTS.md',
    ];
    for (const command of mutationCommands) {
      const res = evaluateFileGuard({ toolName: 'pwsh', args: { command }, projectRoot: root }, DEFAULT_CONFIG);
      assert.equal(res.allowed, false, `真实写入/修改命令必须拦截: ${command}`);
      assert.equal(res.decisionKind, 'deny');
    }
  });
});
