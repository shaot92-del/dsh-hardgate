import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { classifyToolKind, evaluateFileGuard, isRedlineMutationTool } from '../lib/guards/file-guard.js';
import { apply as applyPlugin } from '../lib/index.js';

describe('DSH 0.4.0-rc.1 预防性兼容回归测试', () => {
  const root = path.resolve('D:/mock-project');

  it('PTC scoped-repl / repl / execute_code 工具名均按 code_exec 无条件 Fail-Closed 拦截，且不误伤只读工具', () => {
    const codeExecTools = [
      'scoped_repl',
      'repl',
      'ptc_repl',
      'python_repl',
      'execute_code',
      'custom_scoped_repl',
    ];
    for (const toolName of codeExecTools) {
      assert.equal(classifyToolKind(toolName), 'code_exec', `${toolName} 应归类为 code_exec`);
      assert.equal(isRedlineMutationTool(toolName), true, `${toolName} 应标记为红线写/执行工具`);

      for (const isSubagent of [false, true]) {
        const res = evaluateFileGuard(
          { toolName, args: { code: 'return 1 + 1;' }, projectRoot: root, isSubagent },
          DEFAULT_CONFIG,
        );
        assert.equal(res.allowed, false, `${toolName} (subagent=${isSubagent}) 应无条件 Fail-Closed 拒绝`);
        assert.equal(res.decisionKind, 'deny');
        assert.equal(res.tier, 'immutable');
        assert.equal(res.protectedPath, '<arbitrary-code-exec>');
      }
    }

    for (const safeTool of ['read', 'grep_search', 'terminal_read', 'hardgate_status']) {
      assert.equal(classifyToolKind(safeTool), 'safe', `${safeTool} 不应被误判为高危工具`);
      assert.equal(isRedlineMutationTool(safeTool), false);
    }
  });

  it('满足 Cordis 0.4.0 严格契约：ctx.on/once 不传布尔第三参数，服务键名不含点号分隔符', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cordis040-'));
    try {
      let preExecute = null;
      const assertEventOptions = (method, args) => {
        if (args.length >= 3) {
          const opts = args[2];
          if (typeof opts !== 'object' || opts === null || Array.isArray(opts)) {
            throw new TypeError(`${method}() third argument must be an EventOptions object, got ${typeof opts}`);
          }
        }
      };
      const assertNoDotServiceKey = (key) => {
        if (typeof key === 'string' && key.includes('.')) {
          throw new TypeError(`legacy dot service key is forbidden in Cordis 0.4.0: ${key}`);
        }
      };

      const makeStrictCtx = () => {
        const ctx = {
          tools: { register: () => () => {} },
          on: (...args) => {
            assertEventOptions('on', args);
            if (args[0] === 'tools/pre-execute') preExecute = args[1];
            return () => {};
          },
          once: (...args) => {
            assertEventOptions('once', args);
            return () => {};
          },
          get: (key) => {
            assertNoDotServiceKey(key);
            return undefined;
          },
          inject: (deps, cb) => {
            if (Array.isArray(deps)) {
              for (const dep of deps) assertNoDotServiceKey(dep);
            } else {
              assertNoDotServiceKey(deps);
            }
            if (typeof cb === 'function') cb(ctx);
            return { dispose: () => {} };
          },
          effect: (fn) => {
            const dispose = fn();
            return typeof dispose === 'function' ? dispose : () => {};
          },
        };
        ctx[Symbol.for('cordis.root')] = ctx;
        return ctx;
      };

      const strictCtx = makeStrictCtx();
      const { cleanup } = applyPlugin(strictCtx, { projectRoot: tmp, mode: 'solo' });
      try {
        assert.equal(typeof preExecute, 'function', 'tools/pre-execute 监听器应成功挂载');
        const decision = await preExecute(
          {
            name: 'scoped_repl',
            arguments: { code: '1+1' },
            agent: {
              id: 'sess-040',
              session: { id: 'sess-040', header: { origin: 'user', delegationDepth: 0, cwd: tmp } },
              ctx: {
                get: (key) => {
                  assertNoDotServiceKey(key);
                  return undefined;
                },
              },
            },
          },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(decision.kind, 'deny');
        assert.match(decision.reason, /scoped_repl/);
      } finally {
        cleanup();
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
