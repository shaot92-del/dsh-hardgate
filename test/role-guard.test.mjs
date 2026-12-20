import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import { resolveSessionRole } from '../lib/loader/role-resolver.js';
import {
  evaluateRoleAction,
  getRoleRestrictionPlan,
  splitAndNormalizeCommands,
} from '../lib/guards/role-guard.js';

describe('role-resolver & role-guard (LR-01)', () => {
  it('默认 Lead denyTools 使用 rc.4 真实写入工具名，不含旧工具名且首轮保留 pwsh', () => {
    const deny = DEFAULT_CONFIG.roles.lead.denyTools;
    assert.ok(deny.includes('write'));
    assert.ok(deny.includes('edit'));
    assert.ok(deny.includes('apply_patch'));
    assert.ok(deny.includes('sh_write'));
    assert.ok(deny.includes('sh_run'));
    assert.equal(deny.includes('write_file'), false);
    assert.equal(deny.includes('edit_file'), false);
    assert.equal(deny.includes('pwsh'), false);
  });

  it('rc.4 裸 UUID 主会话判为 lead，本地子代理凭 session.header / options.subagentDepth 识别且不误判为 lead', () => {
    const rootId = randomUUID();
    const mainSession = resolveSessionRole(
      {
        agent: {
          id: rootId,
          session: { id: rootId, header: { origin: 'user', delegationDepth: 0 } },
          options: { subagentDepth: 0 },
        },
      },
      { mode: 'team' },
    );
    assert.equal(mainSession.role, 'lead');
    assert.notEqual(mainSession.source, 'session-id-pattern');
    assert.equal(mainSession.sessionKey, rootId);

    const childId = randomUUID();
    const localSubagent = resolveSessionRole(
      {
        agent: {
          id: childId,
          session: {
            id: childId,
            header: { parentSession: rootId, origin: 'subagent', delegationDepth: 1 },
          },
          options: { subagentDepth: 1 },
        },
      },
      { mode: 'team' },
    );
    assert.notEqual(localSubagent.role, 'lead');
    assert.equal(localSubagent.role, 'worker');
    assert.notEqual(localSubagent.source, 'default:team-lead');
    assert.equal(localSubagent.source, 'session-header:subagent');

    const depthOnlyId = randomUUID();
    const depthOnly = resolveSessionRole(
      {
        agent: {
          id: depthOnlyId,
          session: { id: depthOnlyId },
          options: { subagentDepth: 1 },
        },
      },
      { mode: 'team' },
    );
    assert.equal(depthOnly.role, 'worker');
    assert.equal(depthOnly.source, 'options:subagentDepth');

    const parentOnlyId = randomUUID();
    const parentOnly = resolveSessionRole(
      {
        agent: {
          id: parentOnlyId,
          session: { id: parentOnlyId, header: { parentSession: rootId } },
        },
      },
      { mode: 'team' },
    );
    assert.equal(parentOnly.role, 'worker');
    assert.equal(parentOnly.source, 'session-header:parentSession');
  });

  it('兼容旧的 worker-*/coder-* 前缀、显式 role 与 solo 模式', () => {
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

  it('为 Lead 生成真实 tools.restrict 清单，solo 模式与子代理不遮断', () => {
    const teamConfig = { ...DEFAULT_CONFIG, mode: 'team' };
    const leadPlan = getRoleRestrictionPlan('lead', teamConfig);
    assert.equal(leadPlan.shouldRestrict, true);
    assert.ok(leadPlan.denyTools.includes('write'));
    assert.ok(leadPlan.denyTools.includes('apply_patch'));

    const coderPlan = getRoleRestrictionPlan('coder', teamConfig);
    assert.equal(coderPlan.shouldRestrict, false);

    const soloPlan = getRoleRestrictionPlan('lead', { ...DEFAULT_CONFIG, mode: 'solo' });
    assert.equal(soloPlan.shouldRestrict, false);
  });

  it('拦住 Lead 越权写文件以及 pwsh 复合/包装命令绕过（&&、npx、git -C、cmd /c）', () => {
    const teamConfig = { ...DEFAULT_CONFIG, mode: 'team' };
    const writeCheck = evaluateRoleAction({ role: 'lead', toolName: 'write' }, teamConfig);
    assert.equal(writeCheck.allowed, false);
    assert.equal(writeCheck.ruleId, 'LR-01');

    const editCheck = evaluateRoleAction({ role: 'lead', toolName: 'apply_patch' }, teamConfig);
    assert.equal(editCheck.allowed, false);

    const bypass1 = evaluateRoleAction(
      { role: 'lead', toolName: 'pwsh', args: { command: 'echo ok && npx vitest run' } },
      teamConfig,
    );
    assert.equal(bypass1.allowed, false);

    const bypass2 = evaluateRoleAction(
      { role: 'lead', toolName: 'pwsh', args: { command: 'git -C D:/repo diff --stat' } },
      teamConfig,
    );
    assert.equal(bypass2.allowed, true);

    const customDenyDiff = {
      ...teamConfig,
      roles: { lead: { ...teamConfig.roles.lead, denyCommands: [...teamConfig.roles.lead.denyCommands, 'git diff'] } },
    };
    assert.equal(
      evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: 'git -C D:/repo diff --stat' } }, customDenyDiff).allowed,
      false,
    );

    const bypass3 = evaluateRoleAction(
      { role: 'lead', toolName: 'pwsh', args: { command: 'cmd /c "npm run gate"' } },
      teamConfig,
    );
    assert.equal(bypass3.allowed, false);

    // 换行符与单 & 拼接绕过同样拦截
    assert.equal(
      evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: 'echo ok\nnpm test' } }, teamConfig).allowed,
      false,
    );
    assert.equal(
      evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: 'echo ok & vitest run' } }, teamConfig).allowed,
      false,
    );

    const safeRead = evaluateRoleAction(
      { role: 'lead', toolName: 'read', args: { path: 'README.md' } },
      teamConfig,
    );
    assert.equal(safeRead.allowed, true);
  });

  it('支持白名单优先（allowTools / allowCommands）', () => {
    const strictCfg = {
      ...DEFAULT_CONFIG,
      mode: 'team',
      roles: {
        lead: {
          allowTools: ['read', 'pwsh'],
          allowCommands: ['git status'],
          denyTools: [],
          denyCommands: [],
        },
      },
    };
    assert.equal(evaluateRoleAction({ role: 'lead', toolName: 'edit' }, strictCfg).allowed, false);
    assert.equal(
      evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: 'git status' } }, strictCfg).allowed,
      true,
    );
    assert.equal(
      evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: 'git status && rm -rf tmp' } }, strictCfg)
        .allowed,
      false,
    );
  });

  it('splitAndNormalizeCommands 正确拆解并归一化命令，且不误切引号内正则中的 |（真机误报回归）', () => {
    const segs = splitAndNormalizeCommands('NODE_ENV=test git -C ./sub diff | head -n 5');
    assert.deepEqual(segs, ['git diff', 'head -n 5']);

    // 真机回归：Lead 用 Get-CimInstance 只读排查进程，正则参数里含 'dsh-job-board|npm test|gate|smoke|node --test' 不应误判
    const teamConfig = { ...DEFAULT_CONFIG, mode: 'team' };
    const psReadOnly =
      "$ErrorActionPreference='SilentlyContinue'\nGet-CimInstance Win32_Process | Where-Object { $_.Name -match '^(node|python|pwsh)\\.exe$' -and $_.CommandLine -match 'dsh-job-board|npm test|gate|smoke|node --test' } | Select-Object ProcessId";
    const decision = evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: psReadOnly } }, teamConfig);
    assert.equal(decision.allowed, true);
  });
});
