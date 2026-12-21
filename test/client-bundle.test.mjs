import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function createMockReact() {
  let states = [];
  let refs = [];
  let effects = [];
  let stateCursor = 0;
  let refCursor = 0;

  const React = {
    createElement(type, props, ...children) {
      return { type, props: props || {}, children };
    },
    useState(initial) {
      const idx = stateCursor++;
      if (states.length <= idx) {
        states.push(typeof initial === 'function' ? initial() : initial);
      }
      const setState = (next) => {
        states[idx] = typeof next === 'function' ? next(states[idx]) : next;
      };
      return [states[idx], setState];
    },
    useRef(initial) {
      const idx = refCursor++;
      if (refs.length <= idx) {
        refs.push({ current: initial });
      }
      return refs[idx];
    },
    useEffect(fn, deps) {
      effects.push({ fn, deps });
    },
    useCallback(fn) {
      return fn;
    },
  };

  function render(Component, props) {
    stateCursor = 0;
    refCursor = 0;
    effects = [];
    const tree = Component(props);
    return {
      tree,
      runEffects() {
        for (const eff of effects) {
          eff.fn();
        }
      },
    };
  }

  function reset() {
    states = [];
    refs = [];
    effects = [];
    stateCursor = 0;
    refCursor = 0;
  }

  return { React, render, reset };
}

describe('DSH 单会话一键开关前端包（lib/client.js）契约与渲染冒烟', () => {
  it('package.json 声明 ./client 导出与 dsh.client.platform=web', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.exports['./client'], './lib/client.js');
    assert.equal(pkg.dsh && pkg.dsh.client && pkg.dsh.client.platform, 'web');
    assert.ok(pkg.dsh.client.inject.includes('@deepseek-ai/dsh-client-runtime'));
    assert.ok(pkg.dsh.client.inject.includes('@deepseek-ai/dsh-client-ui-conversation'));
  });

  it('纯净性守卫：lib/client.js 不导入任何 @deepseek-ai/* 值模块且使用 __ModuleLoader__.load 包装', () => {
    const code = fs.readFileSync(path.join(REPO_ROOT, 'lib', 'client.js'), 'utf8');
    assert.match(code, /window\.__ModuleLoader__\.load\(/);
    assert.doesNotMatch(code, /require\(\s*['"]@deepseek-ai\//);
    assert.doesNotMatch(code, /from\s+['"]@deepseek-ai\//);
  });

  it('在模拟 React + DSH slots 环境中挂载 conversation.input.left 并完成 solo <-> team 点击切换与异常降级', async () => {
    const code = fs.readFileSync(path.join(REPO_ROOT, 'lib', 'client.js'), 'utf8');
    const mockReact = createMockReact();
    const fetchCalls = [];
    let currentServerMode = 'solo';
    let failNextFetch = false;

    const mockFetch = async (url, init = {}) => {
      fetchCalls.push({ url, init });
      if (failNextFetch) {
        failNextFetch = false;
        throw new Error('network down');
      }
      const method = String(init.method || 'GET').toUpperCase();
      if (method === 'GET') {
        return {
          ok: true,
          status: 200,
          async json() {
            return { ok: true, mode: currentServerMode };
          },
        };
      }
      const parsed = JSON.parse(init.body || '{}');
      currentServerMode = parsed.mode;
      return {
        ok: true,
        status: 200,
        async json() {
          return { ok: true, mode: currentServerMode, sessionId: parsed.sessionId };
        },
      };
    };

    let loadedDef = null;
    const sandbox = {
      window: {
        __ModuleLoader__: {
          load(def) {
            loadedDef = def;
          },
        },
      },
      globalThis: {
        __DSH_TRANSPORT__: { fetch: mockFetch },
      },
      encodeURIComponent,
      Promise,
    };
    vm.runInNewContext(code, sandbox);

    assert.ok(loadedDef, '应调用 window.__ModuleLoader__.load');
    assert.equal(loadedDef.id, 'dsh-hardgate');

    const clientExports = loadedDef.factory((mod) => {
      if (mod === 'react') return mockReact.React;
      throw new Error(`unexpected require: ${mod}`);
    });
    assert.equal(clientExports.name, 'dsh-hardgate-client');
    assert.deepEqual([...clientExports.inject], ['slots']);

    let registeredSlot = null;
    clientExports.apply({
      slots: {
        inject(slotName, factory) {
          assert.equal(slotName, 'conversation.input.left');
          factory();
        },
        register(meta, Component) {
          registeredSlot = { meta, Component };
          return () => {};
        },
      },
    });

    assert.ok(registeredSlot);
    assert.equal(registeredSlot.meta.id, 'dsh-hardgate-mode-toggle');

    // 1. 首次挂载触发 GET 查询
    const first = mockReact.render(registeredSlot.Component, { sessionId: 'sess-ui-1' });
    assert.equal(first.tree.type, 'button');
    assert.equal(first.tree.props['data-hardgate-mode'], 'solo');
    first.runEffects();
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, '/api/hardgate/session-mode?sessionId=sess-ui-1');
    assert.equal(fetchCalls[0].init.headers['x-dsh-hardgate-ui'], '1');

    // 2. 点击切换为 team
    const second = mockReact.render(registeredSlot.Component, { sessionId: 'sess-ui-1' });
    second.tree.props.onClick();
    await new Promise((r) => setTimeout(r, 10));

    assert.equal(fetchCalls.length, 2);
    assert.equal(fetchCalls[1].init.method, 'POST');
    assert.equal(fetchCalls[1].init.headers['x-dsh-hardgate-ui'], '1');
    assert.deepEqual(JSON.parse(fetchCalls[1].init.body), { sessionId: 'sess-ui-1', mode: 'team' });

    const third = mockReact.render(registeredSlot.Component, { sessionId: 'sess-ui-1' });
    assert.equal(third.tree.props['data-hardgate-mode'], 'team');
    assert.equal(third.tree.props['aria-pressed'], true);

    // 3. 再次点击切回 solo
    third.tree.props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    const fourth = mockReact.render(registeredSlot.Component, { sessionId: 'sess-ui-1' });
    assert.equal(fourth.tree.props['data-hardgate-mode'], 'solo');

    // 4. 网络异常时安全降级不抛异常
    failNextFetch = true;
    fourth.tree.props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    const fifth = mockReact.render(registeredSlot.Component, { sessionId: 'sess-ui-1' });
    assert.equal(fifth.tree.type, 'button');
    assert.match(fifth.tree.props.title, /\/hardgate team\|solo/);
  });
});
