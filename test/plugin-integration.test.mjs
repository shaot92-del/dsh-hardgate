import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as pluginModule from '../lib/index.js';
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
  const registeredCommands = new Map();
  const registeredWebRoutes = new Map();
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
    commands: {
      register(def) {
        registeredCommands.set(def.name, def);
        return () => registeredCommands.delete(def.name);
      },
    },
    webServer: {
      register(def) {
        registeredWebRoutes.set(def.path, def);
        return () => registeredWebRoutes.delete(def.path);
      },
    },
    dispose() {
      while (effects.length > 0) {
        const d = effects.pop();
        d();
      }
    },
  };

  return { rootCtx, pluginCtx, rootListeners, registeredTools, registeredCommands, registeredWebRoutes };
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
      assert.ok(renderedText.includes('sessionBaseSha='));
      assert.ok(renderedText.includes('humanOverrides=0'));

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

      // 4b) 门禁自保护（FILE-GUARD）：子代理修改 AGENTS.md / cordis.patch.yml（含真实 file_path 字段）被拒，修改业务文件 lib/helper.js 放行
      const childTamperGate = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'AGENTS.md'), content: '# hacked' }),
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
          get: (name) => (name === 'permissionPresets' ? { current: () => 'workspace-write' } : undefined),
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

      // solo 模式下两档 FILE-GUARD：
      // 1) 修改可审批规则文件（AGENTS.md）触发 DSH 原生 ask 一次性弹窗（未挂载 userQuestions 时的兼容路径）；
      const askRuleEdit = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'AGENTS.md'), content: '# rules' }),
        agent: soloAgent,
      });
      assert.equal(askRuleEdit.decision.kind, 'ask');
      assert.ok(askRuleEdit.decision.reason.includes('FILE-GUARD'));
      assert.ok(askRuleEdit.decision.displayReason && askRuleEdit.decision.displayReason['zh-CN'].includes('AGENTS.md'));
      assert.equal(askRuleEdit.nextCalls, 0);

      // 2) 修改不可审批硬底线（cordis.patch.yml、.dsh/audit.jsonl）始终硬 deny
      const tamperImmutable = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'cordis.patch.yml'), content: 'x' }),
        agent: soloAgent,
      });
      assert.equal(tamperImmutable.decision.kind, 'deny');
      assert.ok(tamperImmutable.decision.reason.includes('FILE-GUARD'));
      assert.equal(tamperImmutable.nextCalls, 0);

      const tamperAuditLog = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, '.dsh', 'audit.jsonl'), content: '' }),
        agent: soloAgent,
      });
      assert.equal(tamperAuditLog.decision.kind, 'deny');
      assert.equal(tamperAuditLog.nextCalls, 0);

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
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# baseline rules\n', 'utf8');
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

      // 1) 外部强行篡改 .dsh-gates.json 试图降级成 solo 或写坏 JSON，不得影响已锁定的 team 运行态；同时篡改 AGENTS.md 报 TAMPER_DETECTED
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), '{ invalid json', 'utf8');
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# externally tampered\n', 'utf8');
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

  it('Part 2 人类弹窗审批闭环：批准后写 .dsh/audit.jsonl、标 HUMAN_OVERRIDE ×1 且刷新基线；拒绝后外部篡改仍报 TAMPER_DETECTED', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-ask-flow-'));
    const env = { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(dir) };
    const runGit = (args) => {
      const r = spawnSync('git', args, { cwd: dir, env, encoding: 'utf8', timeout: 15000 });
      assert.equal(r.status, 0, r.stderr);
    };
    try {
      runGit(['init']);
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Rules v1\n', 'utf8');
      runGit(['add', '.']);
      runGit(['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-m', 'init']);

      const host = createMockCordisHost();
      apply(host.pluginCtx, { projectRoot: dir });

      const mainId = randomUUID();
      const mainAgent = {
        id: mainId,
        session: { id: mainId, header: { origin: 'user', delegationDepth: 0 } },
        options: { subagentDepth: 0 },
        ctx: {
          get: (name) => (name === 'permissionPresets' ? { current: () => 'workspace-write' } : undefined),
          tools: { restrict: () => () => {} },
        },
      };
      const subId = randomUUID();
      const subAgent = {
        id: subId,
        session: { id: subId, header: { parentSession: mainId, origin: 'subagent', delegationDepth: 1 } },
        options: { subagentDepth: 1 },
        ctx: { tools: { restrict: () => () => {} } },
      };

      // 1) 本地子代理改 AGENTS.md 直接 deny（不走 ask，避免 DSH approvalPolicy='never' 误报）
      const subDenied = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'edit',
        arguments: Object.freeze({ file_path: path.join(dir, 'AGENTS.md'), old_string: 'v1', new_string: 'v2' }),
        agent: subAgent,
      });
      assert.equal(subDenied.decision.kind, 'deny');
      assert.ok(subDenied.decision.reason.includes('子代理'));

      // 2) 主对话改 AGENTS.md 返回原生 ask；模拟用户点“允许一次”后文件写入落地
      const ask1 = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'AGENTS.md'), content: '# Rules v2\n' }),
        agent: mainAgent,
      });
      assert.equal(ask1.decision.kind, 'ask');
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Rules v2\n', 'utf8');

      // 3) 体检与状态查询：核销本次人工审批，记入 .dsh/audit.jsonl，标注 HUMAN_OVERRIDE ×1 且不误报 TAMPER_DETECTED
      const verifyTool = host.registeredTools.get('hardgate_verify');
      const v1 = await verifyTool.execute({});
      assert.equal(v1.verdict, 'PASS');
      assert.equal(v1.humanOverrides.count, 1);
      assert.equal(v1.humanOverrides.badge, 'HUMAN_OVERRIDE ×1');
      const rendered = verifyTool.output.render({}, v1)[0].text;
      assert.ok(rendered.includes('HUMAN_OVERRIDE ×1'));
      assert.ok(rendered.includes('baseRef='));
      assert.ok(rendered.includes('大白话结论：监工复核通过'));
      assert.equal(fs.existsSync(path.join(dir, '.dsh', 'audit.jsonl')), true);

      // 4) 再次发起 ask 但用户点“拒绝”（文件未变化），下一次普通工具调用清掉过期待核销项；随后外部篡改仍报 TAMPER_DETECTED
      const ask2 = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'AGENTS.md'), content: '# Rules v3\n' }),
        agent: mainAgent,
      });
      assert.equal(ask2.decision.kind, 'ask');
      await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'read',
        arguments: Object.freeze({ file_path: path.join(dir, 'AGENTS.md') }),
        agent: mainAgent,
      });
      // 模拟外部进程绕过门禁偷改 AGENTS.md
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Tampered\n', 'utf8');
      const v2 = await verifyTool.execute({});
      assert.equal(v2.verdict, 'BLOCK');
      assert.ok(v2.blockingReasons.some((r) => r.includes('TAMPER_DETECTED')));
      assert.equal(v2.humanOverrides.count, 1);

      host.pluginCtx.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('per-session /hardgate command: default solo, /hardgate team only locks target session and /hardgate solo cleanly releases it', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cmd-'));
    try {
      const host = createMockCordisHost();
      apply(host.pluginCtx, { projectRoot: dir });

      const cmd = host.registeredCommands.get('hardgate');
      assert.ok(cmd, '应注册 /hardgate 斜杠命令');

      const makeAgent = (id) => {
        const restricted = [];
        let disposed = 0;
        const agent = {
          id,
          session: { id },
          ctx: {
            get: (name) => (name === 'permissionPresets' ? { current: () => 'workspace-write' } : undefined),
            tools: {
              restrict(filter) {
                restricted.push(filter);
                return () => {
                  disposed++;
                };
              },
            },
          },
        };
        return { agent, restricted, getDisposed: () => disposed };
      };

      const a = makeAgent('session-alpha');
      const b = makeAgent('session-beta');
      host.rootCtx.emit('agent/created', { agent: a.agent });
      host.rootCtx.emit('agent/created', { agent: b.agent });

      // 默认 solo：两个会话都不应被 restrict
      assert.equal(a.restricted.length, 0);
      assert.equal(b.restricted.length, 0);

      // 仅对 session-alpha 敲 /hardgate team
      const toTeam = await cmd.handler({ agent: a.agent, rawInput: 'team' });
      assert.equal(toTeam.kind, 'success');
      assert.equal(a.restricted.length, 1);
      assert.ok(a.restricted[0].deny.includes('write'));
      assert.equal(b.restricted.length, 0);

      // pre-execute 在 session-alpha 拦 LR-01，但在 session-beta 放行
      const blockedA = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'pwsh',
        arguments: Object.freeze({ command: 'npm test' }),
        agent: a.agent,
      });
      assert.equal(blockedA.decision.kind, 'deny');
      assert.match(blockedA.decision.reason, /LR-01/);

      const allowedB = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'pwsh',
        arguments: Object.freeze({ command: 'npm test' }),
        agent: b.agent,
      });
      assert.equal(allowedB.decision.kind, 'allow');

      // hardgate_status 反映 activeTeamSessions=1 与 /hardgate 已注册
      const statusTool = host.registeredTools.get('hardgate_status');
      const st1 = await statusTool.execute({});
      assert.equal(st1.mode, 'solo');
      assert.equal(st1.activeTeamSessions, 1);
      assert.equal(st1.commandRegistered, '/hardgate');

      // 对 session-alpha 敲 /hardgate solo：立即解除 restrict，且 FILE-GUARD 依然生效
      const toSolo = await cmd.handler({ agent: a.agent, rawInput: 'solo' });
      assert.equal(toSolo.kind, 'success');
      assert.equal(a.getDisposed(), 1);

      const allowedAAgain = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'pwsh',
        arguments: Object.freeze({ command: 'npm test' }),
        agent: a.agent,
      });
      assert.equal(allowedAAgain.decision.kind, 'allow');

      const askOnRule = await host.rootCtx.waterfall('tools/pre-execute', {
        name: 'write',
        arguments: Object.freeze({ file_path: path.join(dir, 'AGENTS.md'), content: '# test' }),
        agent: a.agent,
      });
      assert.equal(askOnRule.decision.kind, 'ask');

      // 状态查询与非法参数提示
      const stCmd = await cmd.handler({ agent: a.agent, rawInput: 'status' });
      assert.equal(stCmd.kind, 'success');
      assert.match(stCmd.text, /当前对话模式：solo/);

      const badCmd = await cmd.handler({ agent: a.agent, rawInput: 'unknown' });
      assert.equal(badCmd.kind, 'error');

      host.pluginCtx.dispose();
      assert.equal(host.registeredCommands.has('hardgate'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Cordis 4.2 strict inject regression: does not export top-level inject and registers optional services via ctx.inject child fibers', async () => {
    assert.equal(pluginModule.inject, undefined, '不应顶层导出 inject，避免覆盖 cordis.patch.yml 中的 inject: ["tools"]');

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-inject-'));
    try {
      const host = createMockCordisHost();
      const injectedDeps = [];
      let disposedFibers = 0;
      Object.defineProperty(host.pluginCtx, 'commands', {
        get() {
          throw new Error('cannot get property "commands" without inject');
        },
      });
      Object.defineProperty(host.pluginCtx, 'webServer', {
        get() {
          throw new Error('cannot get property "webServer" without inject');
        },
      });
      host.pluginCtx.inject = (deps, cb) => {
        injectedDeps.push([...deps]);
        const childEffects = [];
        const childCtx = {
          effect(fn) {
            const d = fn();
            if (typeof d === 'function') childEffects.push(d);
          },
        };
        if (deps.includes('commands')) {
          childCtx.commands = {
            register(def) {
              host.registeredCommands.set(def.name, def);
              return () => host.registeredCommands.delete(def.name);
            },
          };
        }
        if (deps.includes('webServer')) {
          childCtx.webServer = {
            register(def) {
              host.registeredWebRoutes.set(def.path, def);
              return () => host.registeredWebRoutes.delete(def.path);
            },
          };
        }
        cb(childCtx);
        return {
          dispose() {
            disposedFibers++;
            while (childEffects.length > 0) childEffects.pop()();
          },
        };
      };

      apply(host.pluginCtx, { projectRoot: dir });
      assert.equal(host.registeredTools.size, 6);
      assert.deepEqual(injectedDeps, [['commands'], ['webServer']]);
      assert.ok(host.registeredCommands.has('hardgate'));
      assert.ok(host.registeredWebRoutes.has('/api/hardgate/session-mode'));
      const st = await host.registeredTools.get('hardgate_status').execute({});
      assert.equal(st.commandRegistered, '/hardgate');
      assert.equal(st.webRoutesRegistered, '/api/hardgate/session-mode');

      host.pluginCtx.dispose();
      assert.equal(disposedFibers, 2);
      assert.equal(host.registeredCommands.has('hardgate'), false);
      assert.equal(host.registeredWebRoutes.has('/api/hardgate/session-mode'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('webServer 路由 /api/hardgate/session-mode 支持单会话一键切换、预置延迟生效与来源/CSRF/体长校验', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-webroute-'));
    try {
      const host = createMockCordisHost();
      apply(host.pluginCtx, { projectRoot: dir });

      const route = host.registeredWebRoutes.get('/api/hardgate/session-mode');
      assert.ok(route, '应注册 /api/hardgate/session-mode 路由');
      assert.equal(route.kind, 'exact');

      const invokeRoute = async ({ method = 'GET', url = '/api/hardgate/session-mode', headers = {}, body } = {}) => {
        let statusCode = 200;
        let rawBody = '';
        const req = {
          method,
          url,
          headers,
          async *[Symbol.asyncIterator]() {
            if (body !== undefined) {
              yield Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
            }
          },
        };
        const res = {
          writeHead(code) {
            statusCode = code;
          },
          end(chunk) {
            rawBody += String(chunk || '');
          },
        };
        await route.handler(req, res);
        return { statusCode, json: JSON.parse(rawBody) };
      };

      const makeSessionAgent = (id) => {
        let restrictCalls = 0;
        let disposed = 0;
        const agent = {
          id,
          ctx: {
            tools: {
              restrict() {
                restrictCalls++;
                return () => {
                  disposed++;
                };
              },
            },
          },
        };
        return { agent, getRestrictCalls: () => restrictCalls, getDisposed: () => disposed };
      };

      const liveA = makeSessionAgent('session-ui-a');
      const liveB = makeSessionAgent('session-ui-b');
      host.rootCtx.emit('agent/created', { agent: liveA.agent });
      host.rootCtx.emit('agent/created', { agent: liveB.agent });

      const desktopOrigin = 'dsh-app://app';
      const externalOrigin = ['https:', '', 'untrusted-origin.invalid'].join('/');
      const loopbackOrigin = ['http:', '', '127.0.0.1:3000'].join('/');
      const localhostOrigin = ['http:', '', 'localhost:5173'].join('/');

      // 1. GET 查询默认 solo
      const g0 = await invokeRoute({
        method: 'GET',
        url: '/api/hardgate/session-mode?sessionId=session-ui-a',
        headers: { origin: desktopOrigin, 'x-dsh-hardgate-ui': '1' },
      });
      assert.equal(g0.statusCode, 200);
      assert.equal(g0.json.mode, 'solo');
      assert.equal(g0.json.live, true);

      // 2. 来源校验与 CSRF 头校验
      const badOrigin = await invokeRoute({
        method: 'POST',
        headers: { origin: externalOrigin, 'x-dsh-hardgate-ui': '1' },
        body: { sessionId: 'session-ui-a', mode: 'team' },
      });
      assert.equal(badOrigin.statusCode, 403);

      const nullOrigin = await invokeRoute({
        method: 'POST',
        headers: { origin: 'null', 'x-dsh-hardgate-ui': '1' },
        body: { sessionId: 'session-ui-a', mode: 'team' },
      });
      assert.equal(nullOrigin.statusCode, 403);

      const noHeader = await invokeRoute({
        method: 'POST',
        headers: { origin: loopbackOrigin },
        body: { sessionId: 'session-ui-a', mode: 'team' },
      });
      assert.equal(noHeader.statusCode, 403);

      const tooLarge = await invokeRoute({
        method: 'POST',
        headers: { origin: desktopOrigin, 'x-dsh-hardgate-ui': '1' },
        body: 'x'.repeat(5000),
      });
      assert.equal(tooLarge.statusCode, 413);

      const badMethod = await invokeRoute({
        method: 'DELETE',
        headers: { origin: desktopOrigin },
      });
      assert.equal(badMethod.statusCode, 405);

      // 3. 合法 POST 切换 session-ui-a 为 team，不影响 session-ui-b
      const toTeam = await invokeRoute({
        method: 'POST',
        headers: { origin: desktopOrigin, 'x-dsh-hardgate-ui': '1' },
        body: { sessionId: 'session-ui-a', mode: 'team' },
      });
      assert.equal(toTeam.statusCode, 200);
      assert.equal(toTeam.json.mode, 'team');
      assert.equal(toTeam.json.deferred, false);
      assert.equal(liveA.getRestrictCalls(), 1);
      assert.equal(liveB.getRestrictCalls(), 0);

      // 切回 solo 立即解除 restrict
      const toSolo = await invokeRoute({
        method: 'POST',
        headers: { origin: desktopOrigin, 'x-dsh-hardgate-ui': '1' },
        body: { sessionId: 'session-ui-a', mode: 'solo' },
      });
      assert.equal(toSolo.statusCode, 200);
      assert.equal(toSolo.json.mode, 'solo');
      assert.equal(liveA.getDisposed(), 1);

      // 4. 空白会话预置 team（deferred=true），后续 agent/created 自动落锁
      const preArm = await invokeRoute({
        method: 'POST',
        headers: { origin: localhostOrigin, 'x-dsh-hardgate-ui': '1' },
        body: { sessionId: 'session-pre-armed', mode: 'team' },
      });
      assert.equal(preArm.statusCode, 200);
      assert.equal(preArm.json.deferred, true);

      const preAgent = makeSessionAgent('session-pre-armed');
      host.rootCtx.emit('agent/created', { agent: preAgent.agent });
      assert.equal(preAgent.getRestrictCalls(), 1);

      // 5. hardgate_semantic_prompt 支持 audience: 'plain'（在有效 git 仓通过机械门禁后产出大白话第三方监工指令）
      spawnSync('git', ['init'], { cwd: dir, encoding: 'utf8' });
      spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, encoding: 'utf8' });
      spawnSync('git', ['config', 'user.name', 'Test'], { cwd: dir, encoding: 'utf8' });
      fs.writeFileSync(path.join(dir, 'README.md'), '# Demo\n', 'utf8');
      spawnSync('git', ['add', '.'], { cwd: dir, encoding: 'utf8' });
      spawnSync('git', ['commit', '-m', 'init'], { cwd: dir, encoding: 'utf8' });

      const semTool = host.registeredTools.get('hardgate_semantic_prompt');
      const semRes = await semTool.execute({ audience: 'plain' });
      assert.equal(semRes.ready, true);
      assert.match(semRes.plainPrompt, /独立第三方监工/);
      assert.equal(semRes.prompt, semRes.plainPrompt);

      host.pluginCtx.dispose();
      assert.equal(host.registeredWebRoutes.has('/api/hardgate/session-mode'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
