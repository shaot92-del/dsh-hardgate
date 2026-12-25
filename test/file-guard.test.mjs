import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import {
  buildProtectedList,
  detectProtectedFileTampering,
  evaluateFileGuard,
  isRedlineMutationTool,
  snapshotProtectedFileHashes,
} from '../lib/guards/file-guard.js';
import { checkRuleFilesHealth } from '../lib/guards/memory-guard.js';
import { evaluateRoleAction, splitAndNormalizeCommands } from '../lib/guards/role-guard.js';

describe('file-guard & memory-guard & subshell splitting', () => {
  const root = path.resolve('D:/mock-project');

  it('拦住任意角色通过 write/edit/apply_patch/路径穿越篡改默认受保护文件（AGENTS.md 与硬底线），放行 L0 配置与业务文件', () => {
    const r1 = evaluateFileGuard(
      { toolName: 'write', args: { path: 'AGENTS.md', content: '# hacked' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(r1.allowed, false);
    assert.equal(r1.ruleId, 'FILE-GUARD');

    const r2 = evaluateFileGuard(
      { toolName: 'edit', args: { path: 'sub/../AGENTS.md' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(r2.allowed, false);

    const r3 = evaluateFileGuard(
      {
        toolName: 'apply_patch',
        args: { patch: '*** Begin Patch\n*** Update File: AGENTS.md\n@@\n-# a\n+# b\n*** End Patch' },
        projectRoot: root,
      },
      DEFAULT_CONFIG,
    );
    assert.equal(r3.allowed, false);
    assert.equal(r3.protectedPath, 'AGENTS.md');

    const r4 = evaluateFileGuard(
      { toolName: 'write', args: { path: '.git/config' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(r4.allowed, false);

    const l0Allowed = evaluateFileGuard(
      { toolName: 'write', args: { path: '.dsh-gates.json', content: '{}' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(l0Allowed.allowed, true);

    const safe = evaluateFileGuard(
      { toolName: 'write', args: { path: 'lib/helper.js', content: 'export const x = 1;' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(safe.allowed, true);
  });

  it('ISSUE-001 回归：识别 DSH 真实 write/edit 的 file_path（绝对/相对/穿越）并在路径未解析时 Fail-Closed', () => {
    const absCordis = path.join(root, 'cordis.patch.yml');
    const rWrite = evaluateFileGuard(
      { toolName: 'write', args: { file_path: absCordis, content: 'hacked' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(rWrite.allowed, false);
    assert.equal(rWrite.ruleId, 'FILE-GUARD');
    assert.equal(rWrite.protectedPath, 'cordis.patch.yml');

    const rEdit = evaluateFileGuard(
      {
        toolName: 'edit',
        args: { file_path: absCordis, old_string: 'enableOptionalHooks: true', new_string: 'enableOptionalHooks: false' },
        projectRoot: root,
      },
      DEFAULT_CONFIG,
    );
    assert.equal(rEdit.allowed, false);
    assert.equal(rEdit.ruleId, 'FILE-GUARD');

    const rTraversal = evaluateFileGuard(
      { toolName: 'edit', args: { file_path: 'nested/../AGENTS.md', old_string: 'a', new_string: 'b' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(rTraversal.allowed, false);

    const rGit = evaluateFileGuard(
      { toolName: 'write', args: { file_path: path.join(root, '.git', 'config'), content: 'x' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(rGit.allowed, false);

    const rUnknownKey = evaluateFileGuard(
      { toolName: 'write', args: { mystery_location: absCordis, content: 'x' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(rUnknownKey.allowed, false);
    assert.equal(rUnknownKey.ruleId, 'FILE-GUARD');
    assert.ok(rUnknownKey.reason.includes('Fail-Closed'));

    const safeReal = evaluateFileGuard(
      { toolName: 'edit', args: { file_path: path.join(root, 'lib', 'helper.js'), old_string: '1', new_string: '2' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(safeReal.allowed, true);
  });

  it('拦住 Shell 重定向或 Set-Content 篡改受保护门禁文件，放行只读查看与 L0 普通配置', () => {
    const b1 = evaluateFileGuard(
      { toolName: 'pwsh', args: { command: 'Set-Content AGENTS.md "hacked"' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(b1.allowed, false);

    const b2 = evaluateFileGuard(
      { toolName: 'pwsh', args: { command: 'echo "x" > .dsh/audit.jsonl' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(b2.allowed, false);

    const readOk = evaluateFileGuard(
      { toolName: 'pwsh', args: { command: 'Get-Content AGENTS.md' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(readOk.allowed, true);
    assert.equal(isRedlineMutationTool('write'), true);
    assert.equal(isRedlineMutationTool('run_code'), true);
    assert.equal(isRedlineMutationTool('read'), false);
  });

  it('splitAndNormalizeCommands 拆解 $(...) 与反引号子命令替换并拦住 Lead 绕过', () => {
    const teamConfig = { ...DEFAULT_CONFIG, mode: 'team' };
    const segs1 = splitAndNormalizeCommands('echo $(npm test)');
    assert.ok(segs1.includes('npm test'));

    const d1 = evaluateRoleAction(
      { role: 'lead', toolName: 'pwsh', args: { command: 'echo $(npm test)' } },
      teamConfig,
    );
    assert.equal(d1.allowed, false);

    const d2 = evaluateRoleAction(
      { role: 'lead', toolName: 'pwsh', args: { command: 'echo `node --test`' } },
      teamConfig,
    );
    assert.equal(d2.allowed, false);
  });

  it('apply_patch Move to: 拦截、protectedPaths 并集与 SHA-256 篡改检测（P0-2）', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-fg-p02-'));
    try {
      // 1) apply_patch *** Move to: 命中受保护路径
      const moveRes = evaluateFileGuard(
        {
          toolName: 'apply_patch',
          args: { patch: '*** Begin Patch\n*** Update File: tmp.txt\n*** Move to: AGENTS.md\n*** End Patch' },
          projectRoot: dir,
        },
        DEFAULT_CONFIG,
      );
      assert.equal(moveRes.allowed, false);
      assert.equal(moveRes.ruleId, 'FILE-GUARD');

      // 2) 用户配置 protectedPaths 只能与默认受保护路径取并集，不能删掉默认项
      const customCfg = { ...DEFAULT_CONFIG, fileGuard: { enabled: true, protectedPaths: ['custom.lock'] } };
      const list = buildProtectedList(customCfg);
      assert.ok(list.includes('AGENTS.md'));
      assert.ok(list.includes('cordis.patch.yml'));
      assert.ok(list.includes('custom.lock'));

      // 3) SHA-256 基线检测外部篡改（默认监控 AGENTS.md）
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# rules v1\n', 'utf8');
      const baseline = snapshotProtectedFileHashes(dir, DEFAULT_CONFIG);
      assert.equal(detectProtectedFileTampering(dir, baseline).tampered, false);
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# rules hacked\n', 'utf8');
      const tamper = detectProtectedFileTampering(dir, baseline);
      assert.equal(tamper.tampered, true);
      assert.equal(tamper.findings[0].code, 'TAMPER_DETECTED');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('memory-guard 检测超出行数阈值的规则文件并输出 WARN / BLOCK', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-mg-'));
    try {
      const longLines = Array.from({ length: 350 }, (_, i) => `rule line ${i + 1}`).join('\n');
      fs.writeFileSync(path.join(dir, 'AGENTS.md'), longLines, 'utf8');

      const warnRes = checkRuleFilesHealth(dir, { maxLines: 300, action: 'warn' });
      assert.equal(warnRes.status, 'WARN');
      assert.equal(warnRes.findings.length, 1);
      assert.equal(warnRes.findings[0].ruleId, 'MEMORY-GUARD');

      const blockRes = checkRuleFilesHealth(dir, { maxLines: 300, action: 'block' });
      assert.equal(blockRes.status, 'BLOCK');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
