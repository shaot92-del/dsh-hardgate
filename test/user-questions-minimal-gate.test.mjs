import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { evaluateFileGuard } from '../lib/guards/file-guard.js';
import { evaluateRoleAction } from '../lib/guards/role-guard.js';
import { readAuditSummary } from '../lib/guards/audit-log.js';
import { apply as applyPlugin } from '../lib/index.js';

function makeMockHost({ userQuestions, permissionPreset = 'danger-full-access', approvalPolicy = 'never' } = {}) {
  let preExecuteHandler = null;
  const mockCtx = {
    tools: { register: () => () => {} },
    get: (name) => {
      if (name === 'userQuestions') return userQuestions;
      return undefined;
    },
    on: (eventName, handler) => {
      if (eventName === 'tools/pre-execute') preExecuteHandler = handler;
      return () => {};
    },
    inject: () => ({ dispose: () => {} }),
  };

  const makeAgent = (id, sessionCwd, { isSubagent = false } = {}) => {
    const effectCleanups = [];
    const session = {
      id,
      header: {
        origin: isSubagent ? 'subagent' : 'user',
        delegationDepth: isSubagent ? 1 : 0,
        cwd: sessionCwd,
      },
    };
    const agent = {
      id,
      session,
      ctx: {
        get: (name) => {
          if (name === 'userQuestions') return userQuestions;
          if (name === 'permissionPresets') {
            return { current: (s) => (s === session ? permissionPreset : undefined) };
          }
          if (name === 'approval') {
            return { effectivePolicy: (s) => (s === session ? approvalPolicy : undefined) };
          }
          return undefined;
        },
        effect: (fn) => {
          const dispose = fn();
          if (typeof dispose === 'function') effectCleanups.push(dispose);
        },
      },
      dispose: () => {
        while (effectCleanups.length) effectCleanups.pop()();
      },
    };
    return agent;
  };

  return { mockCtx, getPreExecute: () => preExecuteHandler, makeAgent };
}

describe('极简体感重构：仅 AGENTS.md 走 userQuestions.ask() + 发版本 L0 放行 + run_code 防绕过', () => {
  it('完全权限（danger-full-access / approval=never）下改 AGENTS.md 弹出 2 选 1 确认卡，无始终允许；3 分钟内免重复弹窗并核销 HUMAN_OVERRIDE', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-uq-approve-'));
    try {
      const projectRoot = path.join(tmp, 'repo');
      const sessionCwd = path.join(tmp, 'workspace');
      fs.mkdirSync(projectRoot, { recursive: true });
      fs.mkdirSync(sessionCwd, { recursive: true });
      const agentsFile = path.join(sessionCwd, 'AGENTS.md');
      fs.writeFileSync(agentsFile, '# rules v1\n', 'utf8');

      const calls = [];
      const userQuestions = {
        ask: async (req) => {
          calls.push(req);
          return {
            answers: [{ id: req.questions[0].id, selected: ['允许本次修改'] }],
          };
        },
      };

      const { mockCtx, getPreExecute, makeAgent } = makeMockHost({ userQuestions });
      const { cleanup } = applyPlugin(mockCtx, { projectRoot, mode: 'solo', grantTtlMs: 250 });
      try {
        const preExecute = getPreExecute();
        const agent = makeAgent('sess-full-1', sessionCwd);

        // 第 1 次修改：触发 userQuestions.ask()
        const d1 = await preExecute(
          { name: 'edit', arguments: { file_path: agentsFile }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d1.kind, 'allow');
        assert.equal(calls.length, 1);

        const q = calls[0].questions[0];
        assert.equal(q.intent.kind, 'approval');
        assert.equal(q.intent.remember, undefined);
        assert.equal(q.options.length, 2);
        assert.deepEqual(
          q.options.map((o) => o.label),
          ['允许本次修改', '拒绝'],
        );

        // 模拟写入落地，紧接着同会话同文件第 2 次修改：命中放行令牌，不重复弹窗
        fs.writeFileSync(agentsFile, '# rules v2\n', 'utf8');
        const d2 = await preExecute(
          { name: 'apply_patch', arguments: { patch: `*** Update File: ${agentsFile}\n+# v3` }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d2.kind, 'allow');
        assert.equal(calls.length, 1, '令牌有效期内不应重复弹窗');

        // 核销 HUMAN_OVERRIDE 审计日志
        const audit = readAuditSummary(projectRoot);
        assert.equal(audit.humanOverrideCount, 1);
        assert.equal(audit.chainBroken, false);
        assert.equal(audit.recentOverrides[0].source, 'dsh-user-questions-once');

        // 等令牌过期后再次修改：必须重新弹窗
        await new Promise((r) => setTimeout(r, 300));
        const d3 = await preExecute(
          { name: 'edit', arguments: { file_path: agentsFile }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(d3.kind, 'allow');
        assert.equal(calls.length, 2, '令牌过期后必须重新弹窗确认');
      } finally {
        cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('点拒绝、空选或 userQuestions 异常（NO_PROVIDER / ASK_ABORTED / ASK_TIMED_OUT / DELEGATED_CALLER）一律 Fail-Closed deny', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-uq-failclosed-'));
    try {
      const agentsFile = path.join(tmp, 'AGENTS.md');
      fs.writeFileSync(agentsFile, '# rules\n', 'utf8');

      const scenarios = [
        {
          name: '用户点拒绝',
          ask: async (req) => ({ answers: [{ id: req.questions[0].id, selected: ['拒绝'] }] }),
          expectMatch: /拒绝/,
        },
        {
          name: '空选择',
          ask: async (req) => ({ answers: [{ id: req.questions[0].id, selected: [] }] }),
          expectMatch: /拒绝/,
        },
        {
          name: 'NO_PROVIDER',
          ask: async () => {
            const err = new Error('no provider');
            err.code = 'NO_PROVIDER';
            throw err;
          },
          expectMatch: /NO_PROVIDER/,
        },
        {
          name: 'ASK_ABORTED',
          ask: async () => {
            const err = new Error('aborted');
            err.code = 'ASK_ABORTED';
            throw err;
          },
          expectMatch: /ASK_ABORTED/,
        },
        {
          name: 'ASK_TIMED_OUT',
          ask: async () => {
            const err = new Error('timed out');
            err.code = 'ASK_TIMED_OUT';
            throw err;
          },
          expectMatch: /ASK_TIMED_OUT/,
        },
        {
          name: 'DELEGATED_CALLER',
          ask: async () => {
            const err = new Error('subagent cannot ask');
            err.code = 'DELEGATED_CALLER';
            throw err;
          },
          expectMatch: /DELEGATED_CALLER/,
        },
      ];

      for (const s of scenarios) {
        const { mockCtx, getPreExecute, makeAgent } = makeMockHost({ userQuestions: { ask: s.ask } });
        const { cleanup } = applyPlugin(mockCtx, { projectRoot: tmp, mode: 'solo' });
        try {
          const agent = makeAgent(`sess-${s.name}`, tmp);
          const decision = await getPreExecute()(
            { name: 'edit', arguments: { file_path: agentsFile }, agent },
            async () => ({ kind: 'allow' }),
          );
          assert.equal(decision.kind, 'deny', `${s.name} 必须 Fail-Closed deny`);
          assert.match(decision.reason, s.expectMatch);
        } finally {
          cleanup();
        }
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('L0 发版本与非 AGENTS.md 配置默认放行，不弹窗不阻断', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-l0-release-'));
    try {
      let askCount = 0;
      const { mockCtx, getPreExecute, makeAgent } = makeMockHost({
        userQuestions: {
          ask: async () => {
            askCount++;
            return { answers: [] };
          },
        },
      });
      const { cleanup } = applyPlugin(mockCtx, { projectRoot: tmp, mode: 'solo' });
      try {
        const agent = makeAgent('sess-release', tmp);
        const preExecute = getPreExecute();

        for (const file of ['package.json', '.dsh-gates.json', '.dsh-acceptance.json', 'docs/waivers.json']) {
          const d = await preExecute(
            { name: 'edit', arguments: { file_path: path.join(tmp, file) }, agent },
            async () => ({ kind: 'allow' }),
          );
          assert.equal(d.kind, 'allow', `默认应放行 ${file}`);
        }

        const releaseCommands = [
          'npm version patch --no-git-tag-version',
          'npm pkg set description="release ok"',
          'npm init -y',
          'yarn pkg set version=1.0.1',
          'pnpm version minor',
        ];
        for (const command of releaseCommands) {
          const d = await preExecute(
            { name: 'pwsh', arguments: { command }, agent },
            async () => ({ kind: 'allow' }),
          );
          assert.equal(d.kind, 'allow', `发版命令默认应放行: ${command}`);

          // team 模式下 LR-01 也不再拦常规发版 version / init / 非 scripts 的 pkg 操作
          const lr = evaluateRoleAction(
            { role: 'lead', toolName: 'pwsh', args: { command } },
            { ...DEFAULT_CONFIG, mode: 'team' },
          );
          assert.equal(lr.allowed, true, `LR-01 不应误拦发版命令: ${command}`);
        }

        // team 模式下 LR-01 仍拦截改写 scripts.*，防篡改评分入口
        for (const cmd of ['npm pkg set scripts.test="node --test"', 'yarn pkg set scripts.test=true']) {
          const lr = evaluateRoleAction(
            { role: 'lead', toolName: 'pwsh', args: { command: cmd } },
            { ...DEFAULT_CONFIG, mode: 'team' },
          );
          assert.equal(lr.allowed, false, `LR-01 应拦截 scripts 改写: ${cmd}`);
        }

        assert.equal(askCount, 0, 'L0 操作不应触发任何确认弹窗');
      } finally {
        cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('L2 兜底：run_code / 子代理 / Shell 重定向 / immutable 硬底线始终硬拒不弹窗', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-l2-guard-'));
    try {
      let askCount = 0;
      const { mockCtx, getPreExecute, makeAgent } = makeMockHost({
        userQuestions: {
          ask: async () => {
            askCount++;
            return { answers: [{ id: 'hardgate-approve-agents-md', selected: ['允许本次修改'] }] };
          },
        },
      });
      const { cleanup } = applyPlugin(mockCtx, { projectRoot: tmp, mode: 'solo' });
      try {
        const preExecute = getPreExecute();
        const lead = makeAgent('sess-lead', tmp);
        const subagent = makeAgent('worker-1', tmp, { isSubagent: true });

        // run_code 试图写入 AGENTS.md 或 .dsh/audit.jsonl -> 硬拒
        const runCodeBypassCases = [
          `await fs.writeFile('AGENTS.md', 'hack')`,
          `await tools.edit({ file_path: 'AGENTS.md' })`,
          `require('fs').unlinkSync('.dsh/audit.jsonl')`,
        ];
        for (const code of runCodeBypassCases) {
          const d = await preExecute(
            { name: 'run_code', arguments: { code }, agent: lead },
            async () => ({ kind: 'allow' }),
          );
          assert.equal(d.kind, 'deny', `run_code 绕过应硬拒: ${code}`);
        }

        // run_code 属任意代码执行通道，无条件 Fail-Closed 硬拒（不尝试放行所谓只读或业务代码）
        for (const code of [`const text = await fs.readFile('AGENTS.md', 'utf8'); return text;`, `await fs.writeFile('dist/out.js', 'ok')`]) {
          const d = await preExecute(
            { name: 'run_code', arguments: { code }, agent: lead },
            async () => ({ kind: 'allow' }),
          );
          assert.equal(d.kind, 'deny', `任意代码执行工具 run_code 应无条件 Fail-Closed 硬拒: ${code}`);
        }

        // 子代理改 AGENTS.md -> 硬拒不弹窗
        const subDeny = await preExecute(
          { name: 'edit', arguments: { file_path: path.join(tmp, 'AGENTS.md') }, agent: subagent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(subDeny.kind, 'deny');

        // Shell 重定向改 AGENTS.md -> 硬拒不弹窗
        const shDeny = await preExecute(
          { name: 'pwsh', arguments: { command: 'echo x > AGENTS.md' }, agent: lead },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(shDeny.kind, 'deny');

        // immutable 硬底线 -> 硬拒不弹窗
        for (const imm of ['.git/config', 'cordis.patch.yml', '.dsh/audit.jsonl']) {
          const d = await preExecute(
            { name: 'write', arguments: { file_path: path.join(tmp, imm), content: 'x' }, agent: lead },
            async () => ({ kind: 'allow' }),
          );
          assert.equal(d.kind, 'deny', `硬底线应始终拒绝: ${imm}`);
        }

        // 无 userQuestions 通道时的纯函数兜底仍保持 fail-closed
        const fallback = evaluateFileGuard(
          {
            toolName: 'edit',
            args: { file_path: path.join(tmp, 'AGENTS.md') },
            projectRoot: tmp,
            isSubagent: false,
            requireExplicitAskMode: true,
            permissionPreset: 'danger-full-access',
            hasInteractiveQuestionChannel: false,
          },
          DEFAULT_CONFIG,
        );
        assert.equal(fallback.decisionKind, 'deny');

        assert.equal(askCount, 0, 'L2 路径一律硬拒，绝不弹窗');
      } finally {
        cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
