import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { apply, name as pluginName } from '../lib/index.js';

const ROOT_SYMBOL = Symbol.for('cordis.root');

/**
 * 构造贴近 DSH 0.3.0-rc.4（Cordis 4.2 + dsh-scope）的模拟宿主上下文：
 * - rootCtx 与 pluginCtx 是不同对象（模拟兄弟作用域隔离）
 * - 事件只在 rootCtx 上派发，验证插件是否真的通过 Symbol.for('cordis.root') 挂载成功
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
  it('跨作用域挂 root 监听，对 Lead 执行 tools.restrict（含瞬时失败重试），放行 worker-*，并在 dispose 时彻底清理', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-plug-'));
    try {
      const host = createMockCordisHost();
      assert.equal(pluginName, 'dsh-hardgate');

      apply(host.pluginCtx, { projectRoot: dir, mode: 'team' });

      // 6 个核心工具全部注册
      assert.equal(host.registeredTools.size, 6);
      assert.ok(host.registeredTools.has('hardgate_status'));
      assert.ok(host.registeredTools.has('hardgate_verify'));

      // 模拟 Lead 会话创建：首次 restrict 瞬时抛错，第二次重试成功
      let leadRestrictCalls = 0;
      let leadDenyReceived = null;
      let leadLiftCalled = false;
      const leadEffects = [];
      host.rootCtx.emit('agent/created', {
        agent: {
          id: 'session-main-lead-01',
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
        },
      });

      assert.equal(leadRestrictCalls, 2);
      assert.ok(Array.isArray(leadDenyReceived) && leadDenyReceived.includes('write_file'));
      assert.equal(leadEffects.length, 1);

      // 模拟 worker-* 子代理会话创建：不应被 restrict
      let workerRestrictCalled = false;
      host.rootCtx.emit('agent/created', {
        agent: {
          id: 'worker-coder-99aabb',
          ctx: {
            tools: {
              restrict() {
                workerRestrictCalled = true;
                return () => {};
              },
            },
          },
        },
      });
      assert.equal(workerRestrictCalled, false);

      // 查询 hardgate_status 验证诊断信息真实准确
      const status = await host.registeredTools.get('hardgate_status').execute({});
      assert.equal(status.agentListenerCtx, 'root');
      assert.equal(status.restrictedSessions, 1);
      assert.equal(status.restrictBroken, false);

      // 可选 pre-execute 钩子拦截 Lead 越权命令
      const preRes = host.rootCtx.emit('tools/pre-execute', {
        sessionId: 'session-main-lead-01',
        toolName: 'bash',
        args: { command: 'npm test' },
      });
      assert.equal(preRes[0].block, true);
      assert.equal(preRes[0].ruleId, 'LR-01');

      // 插件卸载后：工具与 root 监听器全部清理干净
      host.pluginCtx.dispose();
      assert.equal(host.registeredTools.size, 0);
      assert.equal(host.rootListeners.get('agent/created').size, 0);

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

      host.rootCtx.emit('agent/created', {
        agent: { id: 'session-main-no-restrict', ctx: { tools: {} } },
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
});
