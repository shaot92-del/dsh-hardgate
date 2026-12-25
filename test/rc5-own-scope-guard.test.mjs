import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { apply } from '../lib/index.js';

const ROOT_SYMBOL = Symbol.for('cordis.root');

// 模拟 DSH 0.3.0-rc.5 的工具作用域语义：
// - tools.restrict 只遮断「继承」工具（write/edit/apply_patch/pwsh 等）
// - 作业板等插件在 agent.ctx 自有作用域注册的 sh_write/sh_run 不受 restrict 影响
// - tools.guard 注册在 agent scope，沿 scope chain 被后代继承；pre-execute 仍走 waterfall
const INHERITED_TOOLS = ['read', 'grep', 'glob', 'write', 'edit', 'apply_patch', 'pwsh'];
const HARDGATE_TOOLS = [
  'hardgate_status',
  'hardgate_verify',
  'hardgate_check_text',
  'hardgate_check_waivers',
  'hardgate_scan_secrets',
  'hardgate_semantic_prompt',
];
const AGENT_OWN_TOOLS = ['sh_write', 'sh_run', 'board_list', 'board_say', 'board_beat'];

function createRc5Host({ guardFailure = '' } = {}) {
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
    async waterfall(event, exec) {
      const listeners = [...(rootListeners.get(event) || [])];
      let nextCalls = 0;
      const terminalNext = async () => {
        nextCalls++;
        return { kind: 'allow' };
      };
      const dispatch = (index) => {
        if (index >= listeners.length) return terminalNext();
        return listeners[index](exec, () => dispatch(index + 1));
      };
      const decision = await dispatch(0);
      return { decision, nextCalls };
    },
  };

  const createAgent = ({ id = randomUUID(), parent = null, header, options } = {}) => {
    const rec = {
      id,
      parent,
      ownTools: [...AGENT_OWN_TOOLS],
      denySet: new Set(),
      guards: [],
      restrictCalls: [],
      restrictLifts: 0,
      guardCalls: [],
      guardLifts: 0,
      effects: [],
      disposed: false,
      agent: null,
    };

    const agentHeader = header || (parent
      ? { parentSession: parent.id, origin: 'subagent', delegationDepth: 1 }
      : { origin: 'user', delegationDepth: 0 });
    const agentOptions = options || (parent ? { subagentDepth: 1 } : { subagentDepth: 0 });

    const agent = {
      id,
      session: { id, header: agentHeader },
      options: agentOptions,
      ctx: {
        get(name) {
          if (name === 'permissionPresets') return { current: () => 'workspace-write' };
          return undefined;
        },
        tools: {
          restrict(filter) {
            const deny = Array.isArray(filter && filter.deny) ? [...filter.deny] : [];
            rec.restrictCalls.push(deny);
            for (const n of deny) rec.denySet.add(n);
            let lifted = false;
            return () => {
              if (lifted) return;
              lifted = true;
              rec.restrictLifts++;
              for (const n of deny) rec.denySet.delete(n);
            };
          },
          guard(fn) {
            rec.guardCalls.push(fn);
            if (guardFailure === 'throw') throw new Error('guard registry unavailable');
            if (guardFailure === 'bad-return') return 'not-a-disposer';
            const entry = { fn, active: true };
            rec.guards.push(entry);
            return () => {
              if (!entry.active) return;
              entry.active = false;
              rec.guardLifts++;
            };
          },
          getAll() {
            const names = new Set();
            for (const n of INHERITED_TOOLS) {
              if (!rec.denySet.has(n)) names.add(n);
            }
            for (const n of HARDGATE_TOOLS) names.add(n);
            for (const n of rec.ownTools) names.add(n);
            return [...names].map((name) => ({ name }));
          },
        },
        effect(fn) {
          const d = fn();
          if (typeof d === 'function') rec.effects.push(d);
        },
      },
    };
    rec.agent = agent;
    return rec;
  };

  const visibleNames = (rec) => {
    const names = new Set();
    for (const n of INHERITED_TOOLS) {
      if (!rec.denySet.has(n)) names.add(n);
    }
    for (const n of HARDGATE_TOOLS) names.add(n);
    for (const n of rec.ownTools) names.add(n);
    return names;
  };

  // 收集该调用者 scope chain 上的 guard（父 lead 的 guard 会被子代理继承）
  const collectGuards = (rec) => {
    const out = [];
    for (let cur = rec; cur; cur = cur.parent) {
      for (const entry of cur.guards) {
        if (entry.active) out.push({ owner: cur, fn: entry.fn });
      }
    }
    return out;
  };

  const runTool = async (rec, name, args, { skipPreExecute = false } = {}) => {
    if (!visibleNames(rec).has(name)) {
      return { kind: 'deny', stage: 'not-visible', reason: `tool ${name} is not visible` };
    }
    const exec = Object.freeze({
      name,
      arguments: Object.freeze(args && typeof args === 'object' ? { ...args } : args),
      agent: rec.agent,
      signal: new AbortController().signal,
    });
    if (!skipPreExecute) {
      const { decision } = await rootCtx.waterfall('tools/pre-execute', exec);
      if (decision && decision.kind !== 'allow') {
        return { kind: 'deny', stage: 'pre-execute', reason: decision.reason || '' };
      }
    }
    for (const { fn } of collectGuards(rec)) {
      const verdict = fn(exec);
      if (verdict === undefined || verdict === null) continue;
      const reason = typeof verdict === 'string' ? verdict : verdict.reason || '';
      if (reason) return { kind: 'deny', stage: 'guard', reason };
    }
    return { kind: 'allow', stage: 'executed' };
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

  return {
    rootCtx,
    pluginCtx,
    registeredTools,
    registeredCommands,
    registeredWebRoutes,
    createAgent,
    visibleNames,
    runTool,
  };
}

describe('DSH 0.3.0-rc.5 own-scope tools + monotonic runtime guard', () => {
  it('restrict 仅遮断继承工具时，guard 单调拦截 lead 的 sh_write/sh_run，放行子代理，status 如实列出残留', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-rc5-guard-'));
    const host = createRc5Host();
    try {
      apply(host.pluginCtx, { projectRoot: dir, mode: 'team' });

      const lead = host.createAgent();
      host.rootCtx.emit('agent/created', { agent: lead.agent });

      assert.equal(lead.restrictCalls.length, 1);
      assert.equal(lead.guardCalls.length, 1);
      const visible = host.visibleNames(lead);
      assert.equal(visible.has('write'), false, 'restrict 应遮断继承的 write');
      assert.ok(visible.has('sh_write'), 'own-scope 的 sh_write 仍可见（rc.5 真实行为）');
      assert.ok(visible.has('sh_run'), 'own-scope 的 sh_run 仍可见（rc.5 真实行为）');

      // 绕过 pre-execute 直接进入 guard：证明单调 guard 自己就能拦住（不依赖 hook 可被改写的 allow 决策）
      for (const [name, args] of [
        ['sh_write', { path: path.join(dir, 'lead.txt'), content: 'x' }],
        ['sh_run', { command: 'echo hi' }],
      ]) {
        const res = await host.runTool(lead, name, args, { skipPreExecute: true });
        assert.equal(res.kind, 'deny', `${name} 应被 guard 拒绝`);
        assert.equal(res.stage, 'guard', `${name} 应由 guard 阶段拒绝`);
        assert.match(res.reason, /LR-01/);
        assert.match(res.reason, /运行时 guard/);
      }

      // 非禁用工具（只读命令）即使绕过 pre-execute 也不被 guard 误拦
      const allowed = await host.runTool(lead, 'pwsh', { command: 'git status' }, { skipPreExecute: true });
      assert.equal(allowed.kind, 'allow');

      // 正常路径（pre-execute + guard）同样拒绝
      const normalDeny = await host.runTool(lead, 'sh_run', { command: 'echo hi' });
      assert.equal(normalDeny.kind, 'deny');

      // 子代理继承父 scope 的 guard，但 guard 按 exec.agent 判定：不能拦到子代理
      const child = host.createAgent({ parent: lead });
      host.rootCtx.emit('agent/created', { agent: child.agent });
      assert.equal(child.restrictCalls.length, 0);
      assert.equal(child.guardCalls.length, 0);

      const childWrite = await host.runTool(child, 'sh_write', {
        path: path.join(dir, 'child.txt'),
        content: 'ok',
      });
      assert.equal(childWrite.kind, 'allow', `子代理 sh_write 应放行：${childWrite.reason || ''}`);
      const childRun = await host.runTool(child, 'sh_run', { command: 'echo child' });
      assert.equal(childRun.kind, 'allow', `子代理 sh_run 应放行：${childRun.reason || ''}`);

      // status 如实报告 guard 生效与 restrict 残留工具
      const statusTool = host.registeredTools.get('hardgate_status');
      const st = await statusTool.execute({});
      assert.equal(st.runtimeGuardSupported, true);
      assert.equal(st.runtimeGuardedSessions, 1);
      assert.equal(st.runtimeGuardFailures, 0);
      assert.equal(st.runtimeGuardBroken, false);
      assert.deepEqual(st.restrictResidualVisibleTools, ['sh_run', 'sh_write']);
      assert.equal(st.restrictResidualProbeNote, '');
      const text = statusTool.output.render({}, st)[0].text;
      assert.ok(text.includes('运行时 guard：supported=true'));
      assert.ok(text.includes('restrict 残留可见禁用工具=[sh_run,sh_write]'));

      // 参数读取异常时红线工具 Fail-Closed（sh_run 属于写/执行红线工具）
      const guardFn = lead.guardCalls[0];
      const poisonExec = {
        name: 'sh_run',
        agent: lead.agent,
        get arguments() {
          throw new Error('poisoned arguments');
        },
      };
      const verdict = guardFn(poisonExec);
      const reason = typeof verdict === 'string' ? verdict : verdict && verdict.reason;
      assert.match(String(reason || ''), /Fail-Closed/);
      assert.match(String(reason || ''), /poisoned arguments/);
    } finally {
      host.pluginCtx.dispose();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('单会话切换：guard 按会话绑定/释放，不误伤其他会话，solo 后恢复，重复 team 不叠加，cleanup 全部解除', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-rc5-sessions-'));
    const host = createRc5Host();
    try {
      apply(host.pluginCtx, { projectRoot: dir });
      const cmd = host.registeredCommands.get('hardgate');
      const statusTool = host.registeredTools.get('hardgate_status');

      const lead1 = host.createAgent();
      const lead2 = host.createAgent();
      host.rootCtx.emit('agent/created', { agent: lead1.agent });
      host.rootCtx.emit('agent/created', { agent: lead2.agent });

      // 默认 solo：两个会话都不 restrict / 不注册 guard
      assert.equal(lead1.restrictCalls.length, 0);
      assert.equal(lead1.guardCalls.length, 0);
      assert.equal(lead2.guardCalls.length, 0);
      const soloAllow = await host.runTool(lead1, 'sh_write', {
        path: path.join(dir, 'solo.txt'),
        content: 'ok',
      });
      assert.equal(soloAllow.kind, 'allow', `solo 模式的 sh_write 应放行：${soloAllow.reason || ''}`);

      // 仅锁 lead1
      const team1 = await cmd.handler({ agent: lead1.agent, rawInput: 'team' });
      assert.equal(team1.kind, 'success');
      assert.equal(lead1.restrictCalls.length, 1);
      assert.equal(lead1.guardCalls.length, 1);
      const lead1Deny = await host.runTool(lead1, 'sh_run', { command: 'echo hi' }, { skipPreExecute: true });
      assert.equal(lead1Deny.kind, 'deny');
      assert.equal(lead1Deny.stage, 'guard');
      const lead2Allow = await host.runTool(lead2, 'sh_run', { command: 'echo hi' }, { skipPreExecute: true });
      assert.equal(lead2Allow.kind, 'allow', '未锁定的其他会话不应被 guard 拦截');

      // 再锁 lead2
      const team2 = await cmd.handler({ agent: lead2.agent, rawInput: 'team' });
      assert.equal(team2.kind, 'success');
      const lead2Deny = await host.runTool(lead2, 'sh_write', {
        path: path.join(dir, 'lead2.txt'),
        content: 'x',
      }, { skipPreExecute: true });
      assert.equal(lead2Deny.kind, 'deny');
      assert.equal(lead2Deny.stage, 'guard');

      // 重复 team 幂等：不重复注册 guard / restrict
      const teamAgain = await cmd.handler({ agent: lead1.agent, rawInput: 'team' });
      assert.equal(teamAgain.kind, 'success');
      assert.equal(lead1.restrictCalls.length, 1);
      assert.equal(lead1.guardCalls.length, 1);

      // lead1 切回 solo：restrict 与 guard 同时解除，正常路径放行；lead2 仍被锁
      const solo1 = await cmd.handler({ agent: lead1.agent, rawInput: 'solo' });
      assert.equal(solo1.kind, 'success');
      assert.equal(lead1.restrictLifts, 1);
      assert.equal(lead1.guardLifts, 1);
      const lead1Free = await host.runTool(lead1, 'sh_write', {
        path: path.join(dir, 'lead1-free.txt'),
        content: 'ok',
      });
      assert.equal(lead1Free.kind, 'allow', `solo 后 lead1 sh_write 应放行：${lead1Free.reason || ''}`);
      const lead2StillDeny = await host.runTool(lead2, 'sh_run', { command: 'echo hi' }, { skipPreExecute: true });
      assert.equal(lead2StillDeny.kind, 'deny');
      let st = await statusTool.execute({});
      assert.equal(st.activeTeamSessions, 1);
      assert.equal(st.runtimeGuardedSessions, 1);
      assert.deepEqual(st.restrictResidualVisibleTools, ['sh_run', 'sh_write']);

      // lead2 也切回 solo：guard / restrict 全部解除
      const solo2 = await cmd.handler({ agent: lead2.agent, rawInput: 'solo' });
      assert.equal(solo2.kind, 'success');
      assert.equal(lead2.restrictLifts, 1);
      assert.equal(lead2.guardLifts, 1);
      st = await statusTool.execute({});
      assert.equal(st.activeTeamSessions, 0);
      assert.equal(st.runtimeGuardedSessions, 0);
      assert.deepEqual(st.restrictResidualVisibleTools, []);

      // lead1 再次 team：重新注册一套 restrict + guard，且立即生效
      const team1Again = await cmd.handler({ agent: lead1.agent, rawInput: 'team' });
      assert.equal(team1Again.kind, 'success');
      assert.equal(lead1.restrictCalls.length, 2);
      assert.equal(lead1.guardCalls.length, 2);
      const lead1DenyAgain = await host.runTool(lead1, 'sh_write', {
        path: path.join(dir, 'lead1-again.txt'),
        content: 'x',
      }, { skipPreExecute: true });
      assert.equal(lead1DenyAgain.kind, 'deny');
      assert.equal(lead1DenyAgain.stage, 'guard');

      // 插件 cleanup：所有仍有 guard 的会话都被解除
      host.pluginCtx.dispose();
      assert.equal(lead1.guardLifts, 2);
      assert.equal(lead1.restrictLifts, 2);
      assert.equal(lead2.guardLifts, 1);
      assert.equal(lead2.restrictLifts, 1);
      assert.equal(host.registeredTools.has('hardgate_status'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  for (const [guardFailure, expectedPattern] of [
    ['throw', /guard registry unavailable/],
    ['bad-return', /guard 返回非函数/],
  ]) {
    it(`guard 注册失败（${guardFailure}）：回滚 restrict、不进入 team 模式，status 如实报告 broken，不假绿`, async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-rc5-fail-'));
      const host = createRc5Host({ guardFailure });
      try {
        apply(host.pluginCtx, { projectRoot: dir });
        const cmd = host.registeredCommands.get('hardgate');
        const statusTool = host.registeredTools.get('hardgate_status');
        const lead = host.createAgent();
        host.rootCtx.emit('agent/created', { agent: lead.agent });

        const res = await cmd.handler({ agent: lead.agent, rawInput: 'team' });
        assert.equal(res.kind, 'error');
        assert.match(res.text, /已回滚 restrict/);
        assert.equal(lead.restrictCalls.length, 1);
        assert.equal(lead.restrictLifts, 1, 'restrict 必须被回滚');
        assert.equal(lead.guardCalls.length, 1);
        assert.equal(lead.denySet.size, 0);
        assert.ok(host.visibleNames(lead).has('write'), '回滚后继承工具可见性恢复');

        // guard 注册失败后 restrict 已回滚，且会话未进入 team（保持 solo）：两条路径都不应处于「半套限制」状态
        const bypass = await host.runTool(lead, 'sh_write', {
          path: path.join(dir, 'bypass.txt'),
          content: 'x',
        }, { skipPreExecute: true });
        assert.equal(bypass.kind, 'allow');
        const normal = await host.runTool(lead, 'sh_run', { command: 'echo hi' });
        assert.equal(normal.kind, 'allow');
        assert.equal(normal.stage, 'executed');
        const statusCmd = await cmd.handler({ agent: lead.agent, rawInput: 'status' });
        assert.match(statusCmd.text, /当前对话模式：solo/);

        const st = await statusTool.execute({});
        assert.equal(st.runtimeGuardSupported, true);
        assert.equal(st.runtimeGuardedSessions, 0);
        assert.equal(st.runtimeGuardFailures, 1);
        assert.equal(st.runtimeGuardBroken, true);
        assert.match(st.runtimeGuardNote, expectedPattern);
        assert.equal(st.activeTeamSessions, 0);
        assert.equal(st.restrictedSessions, 0);
        assert.deepEqual(st.restrictResidualVisibleTools, []);
        const text = statusTool.output.render({}, st)[0].text;
        assert.ok(text.includes('broken=true'));
      } finally {
        host.pluginCtx.dispose();
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  }

  it('缺少 getAll 或 getAll 抛错时，status 不把「没探到」当成「没有残留」，note 如实说明未完整枚举', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-rc5-probe-'));
    const host = createRc5Host();
    try {
      apply(host.pluginCtx, { projectRoot: dir, mode: 'team' });
      const lead = host.createAgent();
      host.rootCtx.emit('agent/created', { agent: lead.agent });
      const statusTool = host.registeredTools.get('hardgate_status');

      delete lead.agent.ctx.tools.getAll;
      let st = await statusTool.execute({});
      assert.equal(st.runtimeGuardedSessions, 1);
      assert.deepEqual(st.restrictResidualVisibleTools, []);
      assert.match(st.restrictResidualProbeNote, /缺少可用的工具清单探测/);
      assert.match(st.restrictResidualProbeNote, /未完整枚举/);
      let text = statusTool.output.render({}, st)[0].text;
      assert.ok(text.includes('探测说明：'));

      lead.agent.ctx.tools.getAll = () => {
        throw new Error('scope unavailable');
      };
      st = await statusTool.execute({});
      assert.deepEqual(st.restrictResidualVisibleTools, []);
      assert.match(st.restrictResidualProbeNote, /getAll 探测失败：scope unavailable/);
      assert.match(st.restrictResidualProbeNote, /未完整枚举/);
      text = statusTool.output.render({}, st)[0].text;
      assert.ok(text.includes('scope unavailable'));
    } finally {
      host.pluginCtx.dispose();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
