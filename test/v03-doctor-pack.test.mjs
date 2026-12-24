import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkAcceptanceContract } from '../lib/guards/acceptance-guard.js';
import { checkPackIntegrity, formatPackGuardMarkdown } from '../lib/guards/pack-guard.js';
import { ACCEPTANCE_TEMPLATE_NAMES, buildAcceptanceTemplate } from '../lib/templates/acceptance-templates.js';
import { buildCiWorkflowYaml } from '../lib/templates/ci-template.js';
import { formatDoctorMarkdown, runDoctor } from '../lib/tools/doctor.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'dsh-hardgate.mjs');
const REPO_ROOT = path.resolve(__dirname, '..');

function initGitRepo(dir) {
  spawnSync('git', ['init'], { cwd: dir, encoding: 'utf8' });
  spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, encoding: 'utf8' });
  spawnSync('git', ['config', 'user.name', 'Test'], { cwd: dir, encoding: 'utf8' });
  fs.writeFileSync(path.join(dir, 'README.md'), '# Demo\n', 'utf8');
  spawnSync('git', ['add', '.'], { cwd: dir, encoding: 'utf8' });
  spawnSync('git', ['commit', '-m', 'init'], { cwd: dir, encoding: 'utf8' });
}

describe('v0.3 M1 + M2：零手写配置向导（doctor / acceptance init）与防退化维护包（check-pack / init --ci）', () => {
  it('内置 web / plugin / doc 三套验收模板均合法，且不存在未知模板静默放行', () => {
    assert.deepEqual([...ACCEPTANCE_TEMPLATE_NAMES].sort(), ['doc', 'plugin', 'web']);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-tpl-'));
    try {
      for (const name of ACCEPTANCE_TEMPLATE_NAMES) {
        const tpl = buildAcceptanceTemplate(name);
        assert.equal(tpl.ok, true);
        assert.ok(Array.isArray(tpl.payload.items) && tpl.payload.items.length >= 3);
        fs.writeFileSync(path.join(dir, '.dsh-acceptance.json'), JSON.stringify(tpl.payload), 'utf8');
        const check = checkAcceptanceContract(dir, { enabled: true });
        const schemaBad = (check.findings || []).filter((f) =>
          ['INVALID_JSON', 'INVALID_FORMAT', 'INVALID_ITEM_TYPE', 'INVALID_PATH', 'INVALID_REGEX', 'MISSING_PATTERN'].includes(
            f.code,
          ),
        );
        assert.equal(schemaBad.length, 0, `模板 ${name} 不应含格式错误`);
      }
      const bad = buildAcceptanceTemplate('unknown');
      assert.equal(bad.ok, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('doctor 在空目录报 BLOCK，在健康仓库全绿，并精准识别缺少 fetch-depth: 0 的 CI', () => {
    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-doc-empty-'));
    const goodDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-doc-good-'));
    try {
      const emptyRes = runDoctor(emptyDir);
      assert.equal(emptyRes.verdict, 'BLOCK');
      assert.equal(emptyRes.checks.find((c) => c.id === 'git').status, 'BLOCK');
      assert.match(formatDoctorMarkdown(emptyRes), /监工体检未通过/);

      initGitRepo(goodDir);
      fs.writeFileSync(path.join(goodDir, '.gitignore'), '.dsh/\n.env\n', 'utf8');
      fs.writeFileSync(
        path.join(goodDir, '.dsh-acceptance.json'),
        JSON.stringify(buildAcceptanceTemplate('doc').payload),
        'utf8',
      );
      fs.mkdirSync(path.join(goodDir, '.github', 'workflows'), { recursive: true });
      fs.writeFileSync(
        path.join(goodDir, '.github', 'workflows', 'ci.yml'),
        'name: CI\non: [push]\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm run verify\n',
        'utf8',
      );

      const warnCi = runDoctor(goodDir);
      assert.equal(warnCi.verdict, 'WARN');
      const ciCheck = warnCi.checks.find((c) => c.id === 'ci');
      assert.equal(ciCheck.status, 'WARN');
      assert.match(ciCheck.message, /fetch-depth: 0/);
      assert.match(ciCheck.message, /permissions:/);

      fs.writeFileSync(path.join(goodDir, '.github', 'workflows', 'ci.yml'), buildCiWorkflowYaml(), 'utf8');
      const soloWarnRes = runDoctor(goodDir);
      assert.equal(soloWarnRes.verdict, 'WARN');
      assert.equal(soloWarnRes.checks.find((c) => c.id === 'config').status, 'WARN');

      fs.writeFileSync(path.join(goodDir, '.dsh-gates.json'), JSON.stringify({ mode: 'team' }), 'utf8');
      const passRes = runDoctor(goodDir);
      assert.equal(passRes.verdict, 'PASS');
      assert.match(formatDoctorMarkdown(passRes), /监工体检全绿/);
    } finally {
      fs.rmSync(emptyDir, { recursive: true, force: true });
      fs.rmSync(goodDir, { recursive: true, force: true });
    }
  });

  it('check-pack 拦截漏打入口、误带 .dsh/ 敏感文件以及版本/tag 不一致，无 package.json 安全跳过', () => {
    const noPkgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-pack-none-'));
    const pkgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-pack-'));
    try {
      const skipped = checkPackIntegrity(noPkgDir);
      assert.equal(skipped.status, 'PASS');
      assert.equal(skipped.skipped, true);

      fs.writeFileSync(
        path.join(pkgDir, 'package.json'),
        JSON.stringify({
          name: 'demo-pkg',
          version: '0.3.0',
          main: './lib/index.js',
          bin: { demo: 'bin/cli.mjs' },
          exports: { '.': './lib/index.js', './client': './lib/client.js' },
        }),
        'utf8',
      );

      const bad = checkPackIntegrity(pkgDir, {
        packFilesOverride: ['package.json', 'lib/index.js', '.dsh/audit.jsonl', '.env'],
        expectedTag: 'v0.2.0',
      });
      assert.equal(bad.status, 'BLOCK');
      assert.equal(bad.licenseCheck.status, 'BLOCK');
      assert.ok(bad.missingEntries.includes('bin/cli.mjs'));
      assert.ok(bad.missingEntries.includes('lib/client.js'));
      assert.equal(bad.forbiddenFiles.length, 2);
      assert.equal(bad.versionCheck.status, 'BLOCK');
      const badMd = formatPackGuardMarkdown(bad);
      assert.match(badMd, /漏打入口文件/);
      assert.match(badMd, /误带敏感\/内部文件/);

      const good = checkPackIntegrity(pkgDir, {
        packFilesOverride: ['package.json', 'lib/index.js', 'lib/client.js', 'bin/cli.mjs', 'LICENSE', 'README.md'],
        expectedTag: 'v0.3.0',
      });
      assert.equal(good.status, 'PASS');
      assert.equal(good.licenseCheck.status, 'PASS');
      assert.equal(good.missingEntries.length, 0);
      assert.equal(good.forbiddenFiles.length, 0);
      assert.match(formatPackGuardMarkdown(good), /打包检查通过/);
    } finally {
      fs.rmSync(noPkgDir, { recursive: true, force: true });
      fs.rmSync(pkgDir, { recursive: true, force: true });
    }
  });

  it('真实 npm pack 生成 tarball 并解包校验：LICENSE 非空通过、缺失或为空均 BLOCK', () => {
    const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-pack-license-'));
    try {
      const pkgDir = path.join(parent, 'pkg');
      fs.mkdirSync(pkgDir);
      fs.writeFileSync(path.join(pkgDir, 'index.js'), 'export const ok = true;\n', 'utf8');
      fs.writeFileSync(path.join(pkgDir, 'LICENSE'), 'MIT License\n\nCopyright (c) 2026 demo\n', 'utf8');
      const writePkg = (files) =>
        fs.writeFileSync(
          path.join(pkgDir, 'package.json'),
          JSON.stringify({
            name: 'license-check-demo',
            version: '1.0.0',
            main: './index.js',
            files,
          }),
          'utf8',
        );

      // npm 会自动打包 LICENSE（即便未列在 files 白名单）：以真实 tarball 解包结果为准 → PASS
      writePkg(['index.js']);
      const packed = checkPackIntegrity(pkgDir, { expectedTag: 'v1.0.0' });
      assert.equal(packed.status, 'PASS');
      assert.equal(packed.skipped, false);
      assert.equal(packed.unpackedVerified, true);
      assert.equal(packed.unpackMode, 'tarball');
      assert.match(packed.tarball.filename, /\.tgz$/);
      assert.ok(packed.tarball.sizeBytes > 0);
      assert.equal(packed.tarball.packListedFiles, packed.tarball.unpackedFiles);
      assert.equal(packed.packedCount, packed.tarball.unpackedFiles);
      assert.equal(packed.licenseCheck.status, 'PASS');
      assert.match(packed.licenseCheck.message, /package\/LICENSE 存在且非空/);
      assert.equal(packed.missingEntries.includes('index.js'), false);
      const passMd = formatPackGuardMarkdown(packed);
      assert.match(passMd, /打包检查通过/);
      assert.match(passMd, /真实 tarball 解包校验/);

      // 虚拟清单（packFilesOverride）缺少 LICENSE → 负向拦截
      const virtual = checkPackIntegrity(pkgDir, {
        packFilesOverride: ['package.json', 'index.js'],
        expectedTag: 'v1.0.0',
      });
      assert.equal(virtual.status, 'BLOCK');
      assert.equal(virtual.licenseCheck.status, 'BLOCK');
      assert.match(virtual.licenseCheck.message, /缺少 LICENSE/);

      // 真实打包：LICENSE 文件不存在 → 解包后缺失 BLOCK
      fs.rmSync(path.join(pkgDir, 'LICENSE'));
      writePkg(['index.js', 'LICENSE']);
      const missing = checkPackIntegrity(pkgDir, { expectedTag: 'v1.0.0' });
      assert.equal(missing.status, 'BLOCK');
      assert.equal(missing.unpackedVerified, true);
      assert.equal(missing.licenseCheck.status, 'BLOCK');
      assert.match(missing.licenseCheck.message, /缺失/);
      const missingMd = formatPackGuardMarkdown(missing);
      assert.match(missingMd, /打包检查已拦下/);
      assert.match(missingMd, /LICENSE/);
      assert.match(missingMd, /真实 tarball 解包校验/);

      // 真实打包：LICENSE 为空文件 → BLOCK
      fs.writeFileSync(path.join(pkgDir, 'LICENSE'), '   \n\t\n', 'utf8');
      const empty = checkPackIntegrity(pkgDir, { expectedTag: 'v1.0.0' });
      assert.equal(empty.status, 'BLOCK');
      assert.equal(empty.unpackedVerified, true);
      assert.equal(empty.licenseCheck.status, 'BLOCK');
      assert.match(empty.licenseCheck.message, /为空/);
    } finally {
      fs.rmSync(parent, { recursive: true, force: true });
    }
  });

  it('真实 tarball 解包后拦截禁止脏文件（docs/issues/）与本机敏感路径，且报告打码', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-pack-dirty-'));
    try {
      fs.mkdirSync(path.join(dir, 'docs', 'issues'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'index.js'), 'export default 1;\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'LICENSE'), 'MIT License\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'docs', 'issues', 'internal.md'), '# internal issue\n', 'utf8');

      const dirtyPkg = {
        name: 'dirty-pack-demo',
        version: '1.0.0',
        main: './index.js',
        files: ['index.js', 'LICENSE', 'docs/issues/'],
      };
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(dirtyPkg), 'utf8');
      const dirty = checkPackIntegrity(dir, { expectedTag: 'v1.0.0' });
      assert.equal(dirty.status, 'BLOCK');
      assert.equal(dirty.unpackedVerified, true);
      assert.equal(dirty.unpackMismatch.onlyInPackList.length, 0);
      assert.equal(dirty.unpackMismatch.onlyInTarball.length, 0);
      assert.ok(dirty.forbiddenFiles.some((f) => f.file === 'docs/issues/internal.md'));
      assert.match(dirty.reason, /误带禁止\/敏感文件/);
      assert.match(formatPackGuardMarkdown(dirty), /误带敏感\/内部文件：docs\/issues\/internal\.md/);

      // 清掉脏文件后，在入口源码里放入本机用户目录绝对路径：解包内容扫描必须拦下并打码
      fs.rmSync(path.join(dir, 'docs'), { recursive: true, force: true });
      const userPath = ['C:', 'Users', 'AliceDev', 'notes.txt'].join('\\');
      fs.writeFileSync(path.join(dir, 'index.js'), `export const leaked = '${userPath}';\n`, 'utf8');
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ ...dirtyPkg, files: ['index.js', 'LICENSE'] }), 'utf8');
      const sensitive = checkPackIntegrity(dir, { expectedTag: 'v1.0.0' });
      assert.equal(sensitive.status, 'BLOCK');
      assert.equal(sensitive.unpackedVerified, true);
      assert.ok(sensitive.contentFindings.length >= 1);
      assert.equal(sensitive.contentFindings[0].file, 'index.js');
      assert.equal(sensitive.contentFindings[0].rule, '本机用户目录绝对路径');
      assert.equal(JSON.stringify(sensitive).includes(userPath), false);
      assert.match(sensitive.reason, /解包内容中发现/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('check-pack 版本/tag 校验诚实区分：--tag 仅字符串核对，缺省核对 HEAD 实际 tag，缺失或不匹配为 WARN', () => {
    const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-pack-tag-'));
    const dir = path.join(parent, 'pkg');
    const plainDir = path.join(parent, 'plain');
    try {
      fs.mkdirSync(dir);
      fs.mkdirSync(plainDir);
      for (const target of [dir, plainDir]) {
        fs.writeFileSync(path.join(target, 'index.js'), 'export const ok = true;\n', 'utf8');
        fs.writeFileSync(path.join(target, 'LICENSE'), 'MIT License\n', 'utf8');
        fs.writeFileSync(
          path.join(target, 'package.json'),
          JSON.stringify({ name: 'tag-check-demo', version: '1.0.0', main: './index.js', files: ['index.js', 'LICENSE'] }),
          'utf8',
        );
      }
      initGitRepo(dir);

      // 未传 --tag：HEAD 没有任何实际 tag → 诚实 WARN，但打包本身正常且退出 0
      const noTag = checkPackIntegrity(dir);
      assert.equal(noTag.status, 'WARN');
      assert.equal(noTag.versionCheck.mode, 'head-tag');
      assert.equal(noTag.versionCheck.gitTagChecked, true);
      assert.deepEqual(noTag.versionCheck.headTags, []);
      assert.equal(noTag.versionCheck.status, 'WARN');
      assert.match(noTag.versionCheck.message, /没有 git tag/);
      const noTagMd = formatPackGuardMarkdown(noTag);
      assert.match(noTagMd, /⚠️ 打包基本正常，但有版本提醒/);
      assert.match(noTagMd, /版本对齐/);

      // 显式 --tag：保留兼容，只核对期望标签字符串，不谎称读取了实际 git tag
      const stringOnly = checkPackIntegrity(dir, { expectedTag: 'v1.0.0' });
      assert.equal(stringOnly.status, 'PASS');
      assert.equal(stringOnly.versionCheck.mode, 'expected-tag');
      assert.equal(stringOnly.versionCheck.gitTagChecked, false);
      assert.match(stringOnly.versionCheck.message, /仅字符串核对，不检查实际 git tag/);

      // 把 HEAD 真实打上匹配 tag：CLI 缺省 --tag 走实际 tag 核对 → PASS
      const addTag = spawnSync('git', ['tag', 'v1.0.0'], { cwd: dir, encoding: 'utf8' });
      assert.equal(addTag.status, 0, addTag.stderr || addTag.stdout);
      const cli = spawnSync(process.execPath, [CLI_PATH, 'check-pack', '--root', dir], { encoding: 'utf8' });
      assert.equal(cli.status, 0, cli.stderr || cli.stdout);
      const parsed = JSON.parse(cli.stdout);
      assert.equal(parsed.status, 'PASS', parsed.reason || '');
      assert.equal(parsed.versionCheck.status, 'PASS');
      assert.equal(parsed.versionCheck.mode, 'head-tag');
      assert.equal(parsed.versionCheck.gitTagChecked, true);
      assert.ok(parsed.versionCheck.headTags.includes('v1.0.0'));
      assert.match(parsed.versionCheck.message, /实际 git tag 核对/);

      // HEAD 只有不匹配 tag：未传 --tag 时不能 PASS，应 WARN 并说明不一致
      spawnSync('git', ['tag', '-d', 'v1.0.0'], { cwd: dir, encoding: 'utf8' });
      spawnSync('git', ['tag', 'v2.0.0'], { cwd: dir, encoding: 'utf8' });
      const mismatch = checkPackIntegrity(dir);
      assert.equal(mismatch.versionCheck.mode, 'head-tag');
      assert.equal(mismatch.versionCheck.status, 'WARN');
      assert.deepEqual(mismatch.versionCheck.headTags, ['v2.0.0']);
      assert.match(mismatch.versionCheck.message, /不一致/);
      assert.equal(mismatch.status, 'WARN');

      // 非 git 目录：不能伪装成已核对实际 tag → WARN，gitTagChecked=true 但 headTags 为空
      const notGit = checkPackIntegrity(plainDir);
      assert.equal(notGit.versionCheck.mode, 'head-tag');
      assert.equal(notGit.versionCheck.gitTagChecked, true);
      assert.deepEqual(notGit.versionCheck.headTags, []);
      assert.equal(notGit.versionCheck.status, 'WARN');
      assert.match(notGit.versionCheck.message, /无法读取当前 HEAD 的 git tag/);
      assert.equal(notGit.status, 'WARN');
    } finally {
      fs.rmSync(parent, { recursive: true, force: true });
    }
  });

  it('CLI 端到端验证 acceptance init、init --ci、防覆盖与 doctor/check-pack --plain', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-v03-cli-'));
    try {
      initGitRepo(dir);
      fs.writeFileSync(path.join(dir, '.gitignore'), '.dsh/\n.env\n', 'utf8');

      // acceptance init
      const acc1 = spawnSync(process.execPath, [CLI_PATH, 'acceptance', 'init', '--root', dir, '--template', 'doc'], {
        encoding: 'utf8',
      });
      assert.equal(acc1.status, 0);
      assert.ok(fs.existsSync(path.join(dir, '.dsh-acceptance.json')));

      // 不带 --force 拒绝覆盖
      const accDup = spawnSync(process.execPath, [CLI_PATH, 'acceptance', 'init', '--root', dir, '--template', 'web'], {
        encoding: 'utf8',
      });
      assert.equal(accDup.status, 1);

      // init --ci 生成工作流
      const ci1 = spawnSync(process.execPath, [CLI_PATH, 'init', '--ci', '--root', dir], { encoding: 'utf8' });
      assert.equal(ci1.status, 0);
      assert.ok(fs.existsSync(path.join(dir, '.github', 'workflows', 'ci.yml')));
      assert.ok(fs.existsSync(path.join(dir, '.dsh-gates.json')));

      // 不带 --force 拒绝覆盖 ci.yml
      const ciDup = spawnSync(process.execPath, [CLI_PATH, 'init', '--ci', '--root', dir], { encoding: 'utf8' });
      assert.equal(ciDup.status, 1);

      // 默认 solo 模式下 doctor --plain 诚实提示 WARN（返回 0），切为 team 后全绿
      const docSolo = spawnSync(process.execPath, [CLI_PATH, 'doctor', '--root', dir, '--plain'], { encoding: 'utf8' });
      assert.equal(docSolo.status, 0);
      assert.match(docSolo.stdout, /普通模式（solo/);

      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify({ mode: 'team' }), 'utf8');
      const doc = spawnSync(process.execPath, [CLI_PATH, 'doctor', '--root', dir, '--plain'], { encoding: 'utf8' });
      assert.equal(doc.status, 0);
      assert.match(doc.stdout, /监工体检全绿/);

      // 对真实 dsh-hardgate 本仓跑 check-pack --plain
      const pack = spawnSync(process.execPath, [CLI_PATH, 'check-pack', '--root', REPO_ROOT, '--plain'], {
        encoding: 'utf8',
      });
      assert.equal(pack.status, 0, pack.stderr || pack.stdout);
      assert.match(pack.stdout, /真实 tarball 解包校验/);
      assert.match(pack.stdout, /版本对齐/);
      assert.doesNotMatch(pack.stdout, /打包检查已拦下/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
