import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { resolveSessionRole } from '../lib/loader/role-resolver.js';
import {
  evaluateRoleAction,
  getRoleRestrictionPlan,
  splitAndNormalizeCommands,
} from '../lib/guards/role-guard.js';

describe('role-resolver & role-guard (LR-01)', () => {
  it('team 模式下能区分主对话 Lead 与 worker/coder 子代理', () => {
    const lead = resolveSessionRole({ agent: { id: 'session-main-01' } }, { mode: 'team' });
    assert.equal(lead.role, 'lead');

    const worker = resolveSessionRole({ agent: { id: 'worker-build-abc123' } }, { mode: 'team' });
    assert.equal(worker.role, 'worker');

    const coder = resolveSessionRole({ agent: { id: 'coder-fix-1' } }, { mode: 'team' });
    assert.equal(coder.role, 'coder');

    const explicit = resolveSessionRole({ agent: { id: 's1', role: 'tester' } }, { mode: 'team' });
    assert.equal(explicit.role, 'tester');

    const solo = resolveSessionRole({ agent: { id: 'session-main-01' } }, { mode: 'solo' });
    assert.equal(solo.role, 'solo');
  });

  it('为 Lead 生成 tools.restrict 清单，solo 模式与子代理不遮断', () => {
    const leadPlan = getRoleRestrictionPlan('lead', DEFAULT_CONFIG);
    assert.equal(leadPlan.shouldRestrict, true);
    assert.ok(leadPlan.denyTools.includes('write_file'));

    const coderPlan = getRoleRestrictionPlan('coder', DEFAULT_CONFIG);
    assert.equal(coderPlan.shouldRestrict, false);

    const soloPlan = getRoleRestrictionPlan('lead', { ...DEFAULT_CONFIG, mode: 'solo' });
    assert.equal(soloPlan.shouldRestrict, false);
  });

  it('拦住 Lead 越权写文件以及复合/包装命令绕过（&&、npx、git -C、cmd /c）', () => {
    const writeCheck = evaluateRoleAction({ role: 'lead', toolName: 'write_file' }, DEFAULT_CONFIG);
    assert.equal(writeCheck.allowed, false);
    assert.equal(writeCheck.ruleId, 'LR-01');

    const bypass1 = evaluateRoleAction(
      { role: 'lead', toolName: 'bash', args: { command: 'echo ok && npx vitest run' } },
      DEFAULT_CONFIG,
    );
    assert.equal(bypass1.allowed, false);

    const bypass2 = evaluateRoleAction(
      { role: 'lead', toolName: 'bash', args: { command: 'git -C D:/repo diff --stat' } },
      DEFAULT_CONFIG,
    );
    assert.equal(bypass2.allowed, false);

    const bypass3 = evaluateRoleAction(
      { role: 'lead', toolName: 'bash', args: { command: 'cmd /c "npm run gate"' } },
      DEFAULT_CONFIG,
    );
    assert.equal(bypass3.allowed, false);

    const safeRead = evaluateRoleAction(
      { role: 'lead', toolName: 'read_file', args: { path: 'README.md' } },
      DEFAULT_CONFIG,
    );
    assert.equal(safeRead.allowed, true);
  });

  it('支持白名单优先（allowTools / allowCommands）', () => {
    const strictCfg = {
      ...DEFAULT_CONFIG,
      roles: {
        lead: {
          allowTools: ['read_file', 'bash'],
          allowCommands: ['git status'],
          denyTools: [],
          denyCommands: [],
        },
      },
    };
    assert.equal(evaluateRoleAction({ role: 'lead', toolName: 'edit_file' }, strictCfg).allowed, false);
    assert.equal(
      evaluateRoleAction({ role: 'lead', toolName: 'bash', args: { command: 'git status' } }, strictCfg).allowed,
      true,
    );
    assert.equal(
      evaluateRoleAction({ role: 'lead', toolName: 'bash', args: { command: 'git status && rm -rf tmp' } }, strictCfg)
        .allowed,
      false,
    );
  });

  it('splitAndNormalizeCommands 正确拆解并归一化命令', () => {
    const segs = splitAndNormalizeCommands('NODE_ENV=test git -C ./sub diff | head -n 5');
    assert.deepEqual(segs, ['git diff', 'head -n 5']);
  });
});
