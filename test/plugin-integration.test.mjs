import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { apply, name as pluginName } from '../lib/index.js';

const ROOT_SYMBOL = Symbol.for('cordis.root');

/**
 * 构造贴近 DSH 0.3.0-rc.4（Cordis 4.2 + dsh-scope）的模拟宿主上下文：
 * - rootCtx 与 pluginCtx 是不同对象（模拟兄弟作用域隔离）
 * - 支持 agent/created 事件派发与真实的 tools/pre-execute async waterfall 调度
 */
function createMockCordisHost() {
  const rootListeners = new Map();
  const pluginListeners = new Map();
  const registeredTools = new Map();
  const effects = [];

  const addListener = (map, event, fn) => {
    if (!map.has(event)) map.set(event, new Set());
    map.get(event).add(fn);
    return () => {
      const set = map.get(event);
      if (set) set.delete(fn);
    };
  };

  const rootCtx = {
    on(event, fn) {
      return addListener(rootListeners, event, fn);
    },
    emit(event, payload) {
      const set = rootListeners.get(event);
      if (!set) return [];
      return [...set].map((fn) => fn(payload));
    },
    /**
     * 模拟 DSH 0.3.0-rc.4 tools/pre-execute waterfall：
     * 依次调用 (exec, next)，末尾由 defaultNext 返回 { kind: 'allow' }。
     */
    async waterfall(event, exec, defaultNext) {
      const listeners = [...(rootListeners.get(event) || [])];
      let nextCalls = 0;
      const terminalNext = async () => {
        nextCalls++;
        if (typeof defaultNext === 'function') return defaultNext();
        return { kind: 'allow' };
      };

      const dispatch = (index) => {
        if (index >= listeners.length) return terminalNext();
        const fn = listeners[index];
        return fn(exec, () => dispatch(index + 1));
      };

      const decision = await dispatch(0);
      return { decision, nextCalls };
    },
  };

  const pluginCtx = {
    [ROOT_SYMBOL]: rootCtx,
    on(event, fn) {
      return addListener(pluginListeners, event, fn);
    },
    effect(fn) {
      const disposer = fn();
      if (typeof disposer === 'function') effects.push(disposer);
    },
    tools: {
      register(def) {
        registeredTools.set(def.name, def);
        return () => registeredTools.delete(def.name);
      },
    },
    dispose() {
      while (effects.length > 0) {
        const d = effects.pop();
        d();
      }
    },
  };

  return { rootCtx, pluginCtx, rootListeners, registeredTools };
}

describe('DSH 0.3.0-rc.4 Cordis plugin integration', () => {
  it('跨作用域挂 root 监听，对真实 Lead 执行 tools.restrict（含重试），放行裸 UUID 子代理，并在 waterfall 中返回合法 PreToolDecision', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-plug-'));
    try {
      const host = createMockCordisHost();
      assert.equal(pluginName, 'dsh-hardgate');

      apply(host.pluginCtx, { projectRoot: dir, mode: 'team' });

      // 6 个核心工具全部注册
      assert.equal(host.registeredTools.size, 6);
      assert.ok(host.registeredTools.has('hardgate_status'));
      assert.ok(host.registeredTools.has('hardgate_verify'));

      // 模拟真实 Lead 会话创建（裸 UUID，无 parentSession）：首次 restrict 瞬时抛错，第二次重试成功
      const leadId = randomUUID();
      let leadRestrictCalls = 0;
      let leadDenyReceived = null;
      let leadLiftCalled = false;
      const leadEffects = [];
      const leadAgent = {
        id: leadId,
        session: { id: leadId, header: { origin: 'user', delegationDepth: 0 } },
        options: { subagentDepth: 0 },
        ctx: {
          tools: {
            restrict(opts) {
              leadRestrictCalls++;
              if (leadRestrictCalls === 1) throw new Error('transient registry busy');
              leadDenyReceived = opts.deny;
              return () => {
                leadLiftCalled = true;
              };
            },
          },
          effect(fn) {
            leadEffects.push(fn());
          },
        },
      };
      host.rootCtx.emit('agent/created', { agent: leadAgent });

      assert.equal(leadRestrictCalls, 2);
      assert.ok(Array.isArray(leadDenyReceived));
      assert.ok(leadDenyReceived.includes('write'));
      assert.ok(leadDenyReceived.includes('edit'));
      assert.ok(leadDenyReceived.includes('apply_patch'));
      assert.ok(leadDenyReceived.includes('sh_write'));
      assert.ok(leadDenyReceived.includes('sh_run'));
      assert.equal(leadDenyReceived.includes('write_file'), false);
      assert.equal(leadDenyReceived.includes('edit_file'), false);
      assert.equal(leadDenyReceived.includes('pwsh'), false);
      assert.equal(leadEffects.length, 1);

      // 模拟真实 rc.4 本地子代理创建（裸 UUID + session.header + options.subagentDepth）：不应被 restrict
      const childId = randomUUID();
      let childRestrictCalled = false;
      const childAgent = {
        id: childId,
        session: {
          id: childId,
          header: { parentSession: leadId, origin: 'subagent', delegationDepth: 1 },
        },
        options: { subagentDepth: 1 },
        ctx: {
          tools: {
            restrict() {
              childRestrictCalled = true;
              return () => {};
            },
          },
        },
      };
      host.rootCtx.emit('agent/created', { agent: childAgent });
      assert.equal(childRestrictCalled, false);

      // 查询 hardgate_status 验证诊断信息与渲染摘要真实准确
      const statusTool = host.registeredTools.get('hardgate_status');
      const status = await statusTool.execute({});
      assert.equal(status.agentListenerCtx, 'root');
      assert.equal(status.restrictedSessions, 1);
      assert.equal(status.restrictBroken, false);
      assert.deepEqual(status.lastAppliedDenyTools, leadDenyReceived);
      const renderedText = statusTool.output.render({}, status)[0].text;
      assert.ok(renderedText.includes('restrictBroken=false'));
      assert.ok(renderedText.includes('lastAppliedDenyTools=[write,edit,apply_patch,sh_write,sh_run]'));

      // 1) Lead 只读命令放行：调用 next() 恰好 1 次，返回 { kind: 'allow' }
      const allowRun = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'pwsh',
        arguments: Object.freeze({ command: 'git status' }),
        agent: leadAgent,
      });
      assert.deepEqual(allowRun.decision, { kind: 'allow' });
      assert.equal(allowRun.nextCalls, 1);

      // 2) Lead 跑测被拒：返回 { kind: 'deny', reason } 且不调用 next()
      const denyCmdRun = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'pwsh',
        arguments: Object.freeze({ command: 'npm test' }),
        agent: leadAgent,
      });
      assert.equal(denyCmdRun.decision.kind, 'deny');
      assert.ok(denyCmdRun.decision.reason.includes('LR-01'));
      assert.equal(denyCmdRun.decision.block, undefined);
      assert.equal(denyCmdRun.nextCalls, 0);

      // 3) Lead 被禁工具名被拒（write）：返回 { kind: 'deny' } 且不调用 next()
      const denyToolRun = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ path: 'README.md', content: 'x' }),
        agent: leadAgent,
      });
      assert.equal(denyToolRun.decision.kind, 'deny');
      assert.ok(denyToolRun.decision.reason.includes('LR-01'));
      assert.equal(denyToolRun.nextCalls, 0);

      // 4) 裸 UUID 子代理运行 pwsh npm test 放行，next() 被调用 1 次
      const childRun = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'pwsh',
        arguments: Object.freeze({ command: 'npm test' }),
        agent: childAgent,
      });
      assert.deepEqual(childRun.decision, { kind: 'allow' });
      assert.equal(childRun.nextCalls, 1);

      // 4b) 门禁自保护（FILE-GUARD）：子代理修改 .dsh-gates.json / cordis.patch.yml（含真实 file_path 字段）被拒，修改业务文件 lib/helper.js 放行
      const childTamperGate = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, '.dsh-gates.json'), content: '{}' }),
        agent: childAgent,
      });
      assert.equal(childTamperGate.decision.kind, 'deny');
      assert.ok(childTamperGate.decision.reason.includes('FILE-GUARD'));
      assert.equal(childTamperGate.nextCalls, 0);

      const childEditCordis = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'edit',
        arguments: Object.freeze({
          file_path: path.join(dir, 'cordis.patch.yml'),
          old_string: 'enableOptionalHooks: true',
          new_string: 'enableOptionalHooks: false',
        }),
        agent: childAgent,
      });
      assert.equal(childEditCordis.decision.kind, 'deny');
      assert.ok(childEditCordis.decision.reason.includes('FILE-GUARD'));
      assert.equal(childEditCordis.nextCalls, 0);

      const childNormalWrite = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'lib', 'helper.js'), content: 'export const x = 1;\n' }),
        agent: childAgent,
      });
      assert.deepEqual(childNormalWrite.decision, { kind: 'allow' });
      assert.equal(childNormalWrite.nextCalls, 1);

      // 5) 畸形 exec / 评估异常：未知/只读工具 fail-open，红线写工具 fail-closed
      const malformedRun = await host.rootCtx.waterfall('tools/pre-execute', {
        get name() {
          throw new Error('simulated exec getter failure');
        },
        agent: leadAgent,
      });
      assert.deepEqual(malformedRun.decision, { kind: 'allow' });
      assert.equal(malformedRun.nextCalls, 1);

      const malformedWriteRun = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        get arguments() {
          throw new Error('simulated args getter failure');
        },
        agent: childAgent,
      });
      assert.equal(malformedWriteRun.decision.kind, 'deny');
      assert.ok(malformedWriteRun.decision.reason.includes('Fail-Closed'));
      assert.equal(malformedWriteRun.nextCalls, 0);

      // 6) 不吞掉 next() 自身抛出的错误
      await assert.rejects(
        () =>
          host.rootCtx.waterfall(
            'tools/pre-execute',
            { name: 'read', arguments: Object.freeze({ path: 'README.md' }), agent: leadAgent },
            async () => {
              throw new Error('downstream next boom');
            },
          ),
        /downstream next boom/,
      );

      // 7) hardgate_verify 不向模型暴露危险参数，且在非 git 临时目录按 Fail-Closed 返回 BLOCK
      const verifyTool = host.registeredTools.get('hardgate_verify');
      const verifyProps = Object.keys(verifyTool.parameters.properties || {});
      assert.equal(verifyProps.includes('projectRoot'), false);
      assert.equal(verifyProps.includes('baseRef'), false);
      assert.equal(verifyProps.includes('writeReportPath'), false);
      const verifyRes = await verifyTool.execute({});
      assert.equal(verifyRes.verdict, 'BLOCK');
      assert.ok(verifyRes.blockingReasons.some((r) => r.includes('LR-07')));
      assert.ok(verifyRes.checks.memoryGuard);
      assert.equal(verifyRes.checks.memoryGuard.status, 'PASS');
      assert.equal(verifyRes.gitMeta.isGitRepo, false);
      assert.equal(verifyRes.gitMeta.commitSha, null);

      // 插件卸载后：工具与 root 监听器全部清理干净
      host.pluginCtx.dispose();
      assert.equal(host.registeredTools.size, 0);
      assert.equal(host.rootListeners.get('agent/created').size, 0);
      assert.equal(host.rootListeners.get('tools/pre-execute').size, 0);

      // 会话结束时 lift 释放
      leadEffects[0]();
      assert.equal(leadLiftCalled, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('缺少 actx.tools.restrict 时如实标记 restrictBroken（fail-closed，绝不假绿）', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-broken-'));
    try {
      const host = createMockCordisHost();
      apply(host.pluginCtx, { projectRoot: dir, mode: 'team' });

      const mainId = randomUUID();
      host.rootCtx.emit('agent/created', {
        agent: { id: mainId, session: { id: mainId }, ctx: { tools: {} } },
      });

      const status = await host.registeredTools.get('hardgate_status').execute({});
      assert.equal(status.restrictBroken, true);
      assert.equal(status.restrictFailures, 1);
      assert.ok(status.restrictNote.includes('restrict'));

      host.pluginCtx.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('默认 solo 单对话模式：放行写工具与跑测，不触发 LR-01 遮断，但 FILE-GUARD 门禁自保护依然拦截', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-solo-'));
    try {
      const host = createMockCordisHost();
      apply(host.pluginCtx, { projectRoot: dir });

      const soloId = randomUUID();
      let restrictCalled = false;
      const soloAgent = {
        id: soloId,
        session: { id: soloId, header: { origin: 'user', delegationDepth: 0 } },
        options: { subagentDepth: 0 },
        ctx: {
          tools: {
            restrict() {
              restrictCalled = true;
              return () => {};
            },
          },
        },
      };
      host.rootCtx.emit('agent/created', { agent: soloAgent });
      assert.equal(restrictCalled, false);

      const status = await host.registeredTools.get('hardgate_status').execute({});
      assert.equal(status.mode, 'solo');
      assert.equal(status.restrictedSessions, 0);

      // solo 模式正常写代码与跑测均放行
      const writeOk = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'src', 'app.js'), content: 'export const ok = true;\n' }),
        agent: soloAgent,
      });
      assert.deepEqual(writeOk.decision, { kind: 'allow' });
      assert.equal(writeOk.nextCalls, 1);

      const testOk = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'pwsh',
        arguments: Object.freeze({ command: 'npm test' }),
        agent: soloAgent,
      });
      assert.deepEqual(testOk.decision, { kind: 'allow' });
      assert.equal(testOk.nextCalls, 1);

      // solo 模式下 FILE-GUARD 门禁自保护依然硬拦（使用真实 file_path）
      const tamperDenied = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, '.dsh-gates.json'), content: '{}' }),
        agent: soloAgent,
      });
      assert.equal(tamperDenied.decision.kind, 'deny');
      assert.ok(tamperDenied.decision.reason.includes('FILE-GUARD'));
      assert.equal(tamperDenied.nextCalls, 0);

      host.pluginCtx.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('P0-2/P0-3：启动锁死配置快照防运行期降级、外部改配置报 TAMPER_DETECTED，且 sessionBaseSha 拦住先 commit 洗白', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-p0-sec-'));
    const env = { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(dir) };
    const runGit = (args) => {
      const r = spawnSync('git', args, { cwd: dir, env, encoding: 'utf8', timeout: 15000 });
      assert.equal(r.status, 0, r.stderr);
    };
    try {
      runGit(['init']);
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify({ mode: 'team' }, null, 2) + '\n', 'utf8');
      fs.mkdirSync(path.join(dir, 'test'), { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'test', 'core.test.mjs'),
        'assert.equal(1, 1);\nassert.equal(2, 2);\n',
        'utf8',
      );
      runGit(['add', '.']);
      runGit(['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init']);

      const host = createMockCordisHost();
      apply(host.pluginCtx, { projectRoot: dir });

      const leadId = randomUUID();
      const leadAgent = {
        id: leadId,
        session: { id: leadId, header: { origin: 'user', delegationDepth: 0 } },
        options: { subagentDepth: 0 },
        ctx: { tools: { restrict: () => () => {} } },
      };

      // 1) 外部强行篡改 .dsh-gates.json 试图降级成 solo 或写坏 JSON，不得影响已锁定的 team 运行态
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), '{ invalid json', 'utf8');
      const leadWrite = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'src', 'a.js'), content: 'x' }),
        agent: leadAgent,
      });
      assert.equal(leadWrite.decision.kind, 'deny');
      assert.ok(leadWrite.decision.reason.includes('LR-01'));

      const status = await host.registeredTools.get('hardgate_status').execute({});
      assert.equal(status.mode, 'team');
      assert.equal(status.tamperDetected, true);
      assert.ok(status.sessionBaseSha);

      // 2) P0-3：删掉测试断言后再 git commit 试图洗白，hardgate_verify 仍按 sessionBaseSha 检出 BLOCK
      fs.writeFileSync(path.join(dir, 'test', 'core.test.mjs'), 'assert.equal(1, 1);\n', 'utf8');
      runGit(['add', 'test/core.test.mjs']);
      runGit(['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-m', 'launder']);

      const verifyRes = await host.registeredTools.get('hardgate_verify').execute({});
      assert.equal(verifyRes.verdict, 'BLOCK');
      assert.ok(verifyRes.blockingReasons.some((r) => r.includes('TAMPER_DETECTED')));
      assert.ok(verifyRes.blockingReasons.some((r) => r.includes('LR-07')));

      host.pluginCtx.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
