import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG, loadGateConfig, validateGateConfig } from '../lib/loader/config-loader.js';
import {
  detectProtectedFileTampering,
  evaluateFileGuard,
  snapshotProtectedFileHashes,
} from '../lib/guards/file-guard.js';
import { apply as applyPlugin } from '../lib/index.js';
import { runGateVerify } from '../lib/tools/gate-verify.js';
import { formatPlainReportMarkdown } from '../lib/reporter/plain-report.js';

function makeHost({ userQuestions, permissionPreset = 'danger-full-access', approvalPolicy = 'never' } = {}) {
  let preExecute = null;
  const mockCtx = {
    tools: { register: () => () => {} },
    get: (name) => (name === 'userQuestions' ? userQuestions : undefined),
    on: (event, fn) => {
      if (event === 'tools/pre-execute') preExecute = fn;
      return () => {};
    },
    inject: () => ({ dispose: () => {} }),
  };
  const makeAgent = (id, sessionCwd) => {
    const session = { id, header: { origin: 'user', delegationDepth: 0, cwd: sessionCwd } };
    return {
      id,
      session,
      ctx: {
        get: (name) => {
          if (name === 'userQuestions') return userQuestions;
          if (name === 'permissionPresets') return { current: (s) => (s === session ? permissionPreset : undefined) };
          if (name === 'approval') return { effectivePolicy: (s) => (s === session ? approvalPolicy : undefined) };
          return undefined;
        },
        effect: () => {},
      },
    };
  };
  return { mockCtx, getPreExecute: () => preExecute, makeAgent };
}

function initTempGitRepo(dir) {
  execFileSync('git', ['init'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: dir, stdio: 'pipe' });
}

describe('v0.3.2 可选受保护契约清单 + 变更版图摘要', () => {
  it('零配置向后兼容：未配置 protectedContracts 时 .dsh-gates.json 与 .arch/ 保持 L0 放行', () => {
    const root = path.resolve('D:/mock-project');
    assert.deepEqual(DEFAULT_CONFIG.protectedContracts, []);
    assert.deepEqual(DEFAULT_CONFIG.protectedExclude, []);

    const cfgWrite = evaluateFileGuard(
      { toolName: 'write', args: { file_path: path.join(root, '.dsh-gates.json'), content: '{}' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(cfgWrite.allowed, true);

    const archWrite = evaluateFileGuard(
      { toolName: 'write', args: { file_path: path.join(root, '.arch', 'domain.mmd'), content: 'graph TD' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(archWrite.allowed, true);

    const cfgShell = evaluateFileGuard(
      { toolName: 'pwsh', args: { command: 'echo {} > .dsh-gates.json' }, projectRoot: root },
      DEFAULT_CONFIG,
    );
    assert.equal(cfgShell.allowed, true);
  });

  it('精确文件、目录前缀、protectedExclude 与 Windows 分隔符在结构化写入与 Shell 通道行为一致', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-contracts-'));
    try {
      fs.writeFileSync(
        path.join(tmp, '.dsh-gates.json'),
        JSON.stringify({
          protectedContracts: ['.\\arch\\', './docs/API_CONTRACT.md'],
          protectedExclude: ['.\\arch\\.evolve\\'],
        }),
        'utf8',
      );
      const loaded = loadGateConfig(tmp);
      assert.deepEqual(loaded.errors, []);
      assert.deepEqual(loaded.config.protectedContracts, ['arch/', 'docs/API_CONTRACT.md']);
      assert.deepEqual(loaded.config.protectedExclude, ['arch/.evolve/']);

      const askCfg = {
        ...loaded.config,
        protectedContracts: ['.arch/', 'docs/API_CONTRACT.md'],
        protectedExclude: ['.arch/.evolve/'],
      };

      // 结构化写入：正式契约命中 L1 ask，沙盘排除目录放行
      const hitArch = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: path.join(tmp, '.arch', 'domain.mmd'), content: 'graph TD' },
          projectRoot: tmp,
          hasInteractiveQuestionChannel: true,
          permissionPreset: 'danger-full-access',
          approvalPolicy: 'never',
        },
        askCfg,
      );
      assert.equal(hitArch.allowed, false);
      assert.equal(hitArch.decisionKind, 'ask');
      assert.equal(hitArch.matchKind, 'contract');
      assert.match(hitArch.displayReason['zh-CN'], /受保护契约/);

      const hitExact = evaluateFileGuard(
        {
          toolName: 'apply_patch',
          args: { patch: '*** Begin Patch\n*** Update File: docs/API_CONTRACT.md\n@@\n-v1\n+v2\n*** End Patch' },
          projectRoot: tmp,
          hasInteractiveQuestionChannel: true,
          permissionPreset: 'danger-full-access',
          approvalPolicy: 'never',
        },
        askCfg,
      );
      assert.equal(hitExact.allowed, false);
      assert.equal(hitExact.decisionKind, 'ask');
      assert.equal(hitExact.matchKind, 'contract');

      const excludedDraft = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: path.join(tmp, '.arch', '.evolve', 'draft.mmd'), content: 'graph TD' },
          projectRoot: tmp,
          hasInteractiveQuestionChannel: true,
          permissionPreset: 'danger-full-access',
          approvalPolicy: 'never',
        },
        askCfg,
      );
      assert.equal(excludedDraft.allowed, true);

      // Shell 通道：正式契约与 .dsh-gates.json 硬拒（含相对与绝对路径），排除沙盘目录放行
      const absContractWin = path.join(tmp, '.arch', 'domain.mmd');
      const absContractPosix = absContractWin.replace(/\\/g, '/');
      const absExcludedWin = path.join(tmp, '.arch', '.evolve', 'draft.mmd');
      const absExcludedPosix = absExcludedWin.replace(/\\/g, '/');

      const shellBlocked = [
        { toolName: 'pwsh', command: 'echo x > .arch/domain.mmd' },
        { toolName: 'pwsh', command: 'echo x > .arch\\domain.mmd' },
        { toolName: 'pwsh', command: 'Set-Content -Path docs/API_CONTRACT.md -Value x' },
        { toolName: 'pwsh', command: 'Get-Item .arch/domain.mmd | Remove-Item -Force' },
        { toolName: 'pwsh', command: 'echo {} > .dsh-gates.json' },
        { toolName: 'pwsh', command: `echo x > ${absContractWin}` },
        { toolName: 'bash', command: `echo x > ${absContractWin}` },
        { toolName: 'pwsh', command: `echo x > "${absContractPosix}"` },
        { toolName: 'pwsh', command: `Set-Content -Path "${absContractWin}" -Value x` },
        { toolName: 'pwsh', command: `Get-Item "${absContractWin}" | Remove-Item -Force` },
      ];
      for (const { toolName, command } of shellBlocked) {
        const res = evaluateFileGuard(
          { toolName, args: { command }, projectRoot: tmp },
          askCfg,
        );
        assert.equal(res.allowed, false, `Shell(${toolName}) 应拦截契约/配置写入: ${command}`);
        assert.equal(res.decisionKind, 'deny');
      }

      const shellExcluded = [
        { toolName: 'pwsh', command: 'echo x > .arch/.evolve/draft.mmd' },
        { toolName: 'pwsh', command: 'Set-Content -Path .arch\\.evolve\\draft.mmd -Value x' },
        { toolName: 'pwsh', command: 'Get-Item .arch/.evolve/draft.mmd | Remove-Item -Force' },
        { toolName: 'pwsh', command: `echo x > ${absExcludedWin}` },
        { toolName: 'bash', command: `echo x > ${absExcludedWin}` },
        { toolName: 'pwsh', command: `Set-Content -Path "${absExcludedPosix}" -Value x` },
      ];
      for (const { toolName, command } of shellExcluded) {
        const res = evaluateFileGuard(
          { toolName, args: { command }, projectRoot: tmp },
          askCfg,
        );
        assert.equal(res.allowed, true, `Shell(${toolName}) 不应误拦 excluded 沙盘路径: ${command}`);
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('校验拒绝 .. 越界、绝对路径、通配符/正则，以及试图豁免必保基线或 .dsh-gates.json 的 protectedExclude', () => {
    const badRules = ['../secret.md', '/etc/passwd', 'C:\\Windows\\system32\\a', '.arch/' + '*.mmd', 'docs/api?.md', '   ', '.'];
    for (const rule of badRules) {
      const e1 = validateGateConfig({ protectedContracts: [rule] });
      assert.ok(e1.length > 0, `protectedContracts 应拒绝非法规则: ${JSON.stringify(rule)}`);
      const e2 = validateGateConfig({ protectedExclude: [rule] });
      assert.ok(e2.length > 0, `protectedExclude 应拒绝非法规则: ${JSON.stringify(rule)}`);
    }

    const forbiddenExcludes = [
      'AGENTS.md',
      'sub/AGENTS.md',
      'AGENTS.local.md',
      '.git',
      '.git/',
      'cordis.patch.yml',
      '.dsh/',
      '.dsh/audit.jsonl',
      '.dsh-gates.json',
    ];
    for (const ex of forbiddenExcludes) {
      const errs = validateGateConfig({
        protectedContracts: ['.arch/'],
        protectedExclude: [ex],
      });
      assert.ok(errs.length > 0, `protectedExclude 不得豁免基线或自保护配置: ${ex}`);
    }

    // 非法配置通过 loadGateConfig 时应安全回退默认空数组并给出明确错误
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-bad-contracts-'));
    try {
      fs.writeFileSync(
        path.join(tmp, '.dsh-gates.json'),
        JSON.stringify({ protectedContracts: ['../outside.md'] }),
        'utf8',
      );
      const loaded = loadGateConfig(tmp);
      assert.ok(loaded.errors.length > 0);
      assert.match(loaded.errors[0], /仅支持仓库相对精确文件路径或以 \/ 结尾的简单目录前缀/);
      assert.deepEqual(loaded.config.protectedContracts, []);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('启用 protectedContracts 后 .dsh-gates.json 自动纳入 L1 确认与篡改快照，确认卡动态显示类别', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cfg-selfprotect-'));
    try {
      const gatesFile = path.join(tmp, '.dsh-gates.json');
      const archDir = path.join(tmp, '.arch');
      fs.mkdirSync(archDir, { recursive: true });
      fs.writeFileSync(
        gatesFile,
        JSON.stringify({ protectedContracts: ['.arch/'], protectedExclude: ['.arch/.evolve/'] }),
        'utf8',
      );
      const archFile = path.join(archDir, 'domain.mmd');
      fs.writeFileSync(archFile, 'graph TD\n', 'utf8');

      const seenQuestions = [];
      const userQuestions = {
        ask: async (req) => {
          seenQuestions.push(req.questions[0]);
          return { answers: [{ id: req.questions[0].id, selected: ['拒绝'] }] };
        },
      };

      const host = makeHost({ userQuestions });
      const { cleanup } = applyPlugin(host.mockCtx, { projectRoot: tmp, mode: 'solo' });
      try {
        const agent = host.makeAgent('sess-contract', tmp);

        const dContract = await host.getPreExecute()(
          { name: 'edit', arguments: { file_path: archFile }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(dContract.kind, 'deny');
        assert.equal(seenQuestions[0].header, '修改受保护契约确认');
        assert.match(seenQuestions[0].question, /受保护契约/);
        assert.match(seenQuestions[0].detail, /目标类别：受保护契约/);
        assert.match(dContract.reason, /受保护契约/);

        const dConfig = await host.getPreExecute()(
          { name: 'write', arguments: { file_path: gatesFile, content: '{}' }, agent },
          async () => ({ kind: 'allow' }),
        );
        assert.equal(dConfig.kind, 'deny');
        assert.equal(seenQuestions[1].header, '修改门禁配置文件确认');
        assert.match(seenQuestions[1].question, /门禁配置文件/);
        assert.match(seenQuestions[1].detail, /目标类别：门禁配置文件/);
        assert.match(dConfig.reason, /门禁配置文件/);
      } finally {
        cleanup();
      }

      // 篡改快照包含 .dsh-gates.json
      const loaded = loadGateConfig(tmp);
      const baseline = snapshotProtectedFileHashes(tmp, loaded.config);
      assert.ok(baseline.some((b) => b.rel === '.dsh-gates.json'));
      fs.writeFileSync(gatesFile, '{}', 'utf8');
      const tamper = detectProtectedFileTampering(tmp, baseline);
      assert.equal(tamper.tampered, true);
      assert.ok(tamper.findings.some((f) => f.file === '.dsh-gates.json'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('变更版图（Change Footprint）：四分类客观统计、兼容 baseRef/未跟踪文件、非 git 优雅跳过且不触发误拦', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-footprint-'));
    const nonGit = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-nongit-'));
    try {
      initTempGitRepo(tmp);
      fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
      fs.mkdirSync(path.join(tmp, 'test'), { recursive: true });
      fs.mkdirSync(path.join(tmp, '.arch', '.evolve'), { recursive: true });
      fs.writeFileSync(path.join(tmp, '.dsh-gates.json'), JSON.stringify({
        protectedContracts: ['.arch/'],
        protectedExclude: ['.arch/.evolve/'],
      }), 'utf8');
      fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }), 'utf8');
      fs.writeFileSync(path.join(tmp, 'src', 'app.js'), 'export const a = 1;\n', 'utf8');
      fs.writeFileSync(path.join(tmp, 'test', 'app.test.mjs'), 'import assert from "node:assert"; assert.ok(true);\n', 'utf8');
      execFileSync('git', ['add', '.'], { cwd: tmp, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'base'], { cwd: tmp, stdio: 'pipe' });
      const baseSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: tmp, encoding: 'utf8' }).trim();

      // 已提交改动（相对 baseSha）+ 未暂存改动 + 未跟踪文件
      fs.writeFileSync(path.join(tmp, 'src', 'app.js'), 'export const a = 2;\n', 'utf8');
      fs.writeFileSync(path.join(tmp, 'test', 'app.test.mjs'), 'import assert from "node:assert"; assert.equal(1, 1); assert.ok(true);\n', 'utf8');
      execFileSync('git', ['add', 'src/app.js', 'test/app.test.mjs'], { cwd: tmp, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'feature'], { cwd: tmp, stdio: 'pipe' });

      fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.1' }), 'utf8');
      fs.writeFileSync(path.join(tmp, '.arch', 'domain.mmd'), 'graph TD\nA-->B\n', 'utf8');
      // 沙盘文件不在 protectedContracts 有效命中内，应归入 source 而非 rulesAndContracts
      fs.writeFileSync(path.join(tmp, '.arch', '.evolve', 'draft.mmd'), 'graph TD\nC-->D\n', 'utf8');

      const report = runGateVerify({ projectRoot: tmp, baseRef: baseSha });
      assert.equal(report.verdict, 'PASS');
      assert.equal(report.changeFootprint.available, true);
      assert.equal(report.changeFootprint.baseRef, baseSha);
      assert.deepEqual(report.changeFootprint.categories.source.files, ['.arch/.evolve/draft.mmd', 'src/app.js']);
      assert.deepEqual(report.changeFootprint.categories.source.topDirs, ['.arch/', 'src/']);
      assert.deepEqual(report.changeFootprint.categories.tests.files, ['test/app.test.mjs']);
      assert.deepEqual(report.changeFootprint.categories.configAndDeps.files, ['package.json']);
      assert.deepEqual(report.changeFootprint.categories.rulesAndContracts.files, ['.arch/domain.mmd']);

      const md = formatPlainReportMarkdown(report);
      const fpIdx = md.indexOf('【变更版图】');
      const cardIdx = md.indexOf('【逐项体检】');
      assert.ok(fpIdx >= 0 && cardIdx > fpIdx, '【变更版图】应渲染在报告顶部且位于【逐项体检】之前');
      assert.match(md, /业务\/源码文件：2 个（涉及：\.arch\/、src\/）/);
      assert.match(md, /测试文件：有变动（1 个）/);
      assert.match(md, /配置与依赖文件：有变动（1 个：package\.json）/);
      assert.match(md, /规则与契约文件：有变动（1 个：\.arch\/domain\.mmd）/);

      // 非 git 仓库优雅跳过变更版图统计
      const nonGitReport = runGateVerify({ projectRoot: nonGit });
      assert.equal(nonGitReport.changeFootprint.available, false);
      assert.match(formatPlainReportMarkdown(nonGitReport), /【变更版图】/);
      assert.match(formatPlainReportMarkdown(nonGitReport), /非 Git 仓库或 git 不可用/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
      fs.rmSync(nonGit, { recursive: true, force: true });
    }
  });

  it('P1-1 / P1-2 回归：Shell 通道覆盖相对路径折叠、sessionCwd/cd 切换、带空格引号、混合引号、bash 转义、\\\\?\\ 前缀与环境变量路径', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-p1-contracts-'));
    const spaceBase = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-space-'));
    const spaceRepo = path.join(spaceBase, 'demo repo');
    try {
      for (const root of [tmp, spaceRepo]) {
        fs.mkdirSync(path.join(root, '.arch', '.evolve'), { recursive: true });
        fs.mkdirSync(path.join(root, 'docs'), { recursive: true });
        fs.writeFileSync(path.join(root, '.arch', 'domain.mmd'), 'graph TD\n', 'utf8');
        fs.writeFileSync(path.join(root, '.arch', '.evolve', 'draft.mmd'), 'graph TD\n', 'utf8');
        fs.writeFileSync(path.join(root, 'docs', 'API_CONTRACT.md'), '# api\n', 'utf8');
      }

      const cfg = {
        protectedContracts: ['.arch/', 'docs/API_CONTRACT.md'],
        protectedExclude: ['.arch/.evolve/'],
        fileGuard: { humanApproval: 'ask' },
      };

      // 1) .. 折叠相对路径与 sessionCwd
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'Set-Content -Path docs/../.arch/domain.mmd -Value x' }, projectRoot: tmp }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'echo x > docs/../.arch/.evolve/draft.mmd' }, projectRoot: tmp }, cfg).allowed,
        true,
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'Set-Content -Path domain.mmd -Value x' }, projectRoot: tmp, sessionCwd: path.join(tmp, '.arch') }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'Set-Content -Path draft.mmd -Value x' }, projectRoot: tmp, sessionCwd: path.join(tmp, '.arch', '.evolve') }, cfg).allowed,
        true,
      );

      // 2) 同命令 cd / Set-Location 切换目录
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'cd .arch; Set-Content -Path domain.mmd -Value x' }, projectRoot: tmp }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'bash', args: { command: 'cd .arch && echo x > domain.mmd' }, projectRoot: tmp }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'Set-Location .arch/.evolve; Set-Content -Path draft.mmd -Value x' }, projectRoot: tmp }, cfg).allowed,
        true,
      );

      // 3) 含空格目录：双引号、混合引号、bash \ 转义空格与 excluded 放行
      const spaceRepoPosix = spaceRepo.replace(/\\/g, '/');
      const spaceBasePosix = spaceBase.replace(/\\/g, '/');
      const spaceRepoEscaped = spaceRepoPosix.replace(/ /g, '\\ ');
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: `echo x > "${spaceRepoPosix}/.arch/domain.mmd"` }, projectRoot: spaceRepo }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'bash', args: { command: `echo x > "${spaceBasePosix}/demo "'repo/.arch/domain.mmd'` }, projectRoot: spaceRepo }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'bash', args: { command: `echo x > ${spaceRepoEscaped}/.arch/domain.mmd` }, projectRoot: spaceRepo }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: `echo x > "${spaceRepoPosix}/.arch/.evolve/draft.mmd"` }, projectRoot: spaceRepo }, cfg).allowed,
        true,
      );

      // 4) Windows \\?\ 扩展路径前缀
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: `Set-Content -Path "\\\\?\\${tmp}\\.arch\\domain.mmd" -Value x` }, projectRoot: tmp }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: `Set-Content -Path "\\\\?\\${tmp}\\.arch\\.evolve\\draft.mmd" -Value x` }, projectRoot: tmp }, cfg).allowed,
        true,
      );

      // 5) 常见环境变量前缀（如 $env:REPO/...）
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'Set-Content -Path "$env:REPO/docs/API_CONTRACT.md" -Value x' }, projectRoot: tmp }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'Set-Content -Path "$env:REPO/.arch/domain.mmd" -Value x' }, projectRoot: tmp }, cfg).decisionKind,
        'deny',
      );
      assert.equal(
        evaluateFileGuard({ toolName: 'pwsh', args: { command: 'Set-Content -Path "$env:REPO/.arch/.evolve/draft.mmd" -Value x' }, projectRoot: tmp }, cfg).allowed,
        true,
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
      fs.rmSync(spaceBase, { recursive: true, force: true });
    }
  });
});
