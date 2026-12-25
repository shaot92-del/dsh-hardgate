import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkAcceptanceContract } from '../lib/guards/acceptance-guard.js';
import { evaluateFileGuard } from '../lib/guards/file-guard.js';
import { loadGateConfig } from '../lib/loader/config-loader.js';
import { buildPlainReport, formatPlainReportMarkdown } from '../lib/reporter/plain-report.js';
import { buildSemanticReviewPrompt } from '../lib/reviewer/semantic-prompt.js';
import { runGateVerify } from '../lib/tools/gate-verify.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'dsh-hardgate.mjs');

function initGitRepo(dir) {
  spawnSync('git', ['init'], { cwd: dir, encoding: 'utf8' });
  spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, encoding: 'utf8' });
  spawnSync('git', ['config', 'user.name', 'Test'], { cwd: dir, encoding: 'utf8' });
  fs.writeFileSync(path.join(dir, 'README.md'), '# Demo\n', 'utf8');
  spawnSync('git', ['add', '.'], { cwd: dir, encoding: 'utf8' });
  spawnSync('git', ['commit', '-m', 'init'], { cwd: dir, encoding: 'utf8' });
}

describe('v0.2 用户自定验收契约 + 大白话监工报告 + 第三方大白话终审', () => {
  it('acceptance-guard 支持 file_exists / file_contains / file_not_contains / manual 与路径越界拦截', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-accept-'));
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<html><body><h1>欢迎使用</h1></body></html>', 'utf8');
      fs.writeFileSync(
        path.join(dir, '.dsh-acceptance.json'),
        JSON.stringify({
          items: [
            { id: 'A1', title: '首页文件存在', type: 'file_exists', path: 'index.html' },
            { id: 'A2', title: '包含欢迎标题', type: 'file_contains', path: 'index.html', pattern: '欢迎使用' },
            { id: 'A3', title: '不含 TODO 占位符', type: 'file_not_contains', path: 'index.html', pattern: 'TODO' },
            { id: 'A4', title: '手机端排版不溢出', type: 'manual' },
          ],
        }),
        'utf8',
      );

      const res = checkAcceptanceContract(dir, { enabled: true });
      assert.equal(res.status, 'PASS');
      assert.equal(res.passedCount, 3);
      assert.equal(res.failedCount, 0);
      assert.equal(res.manualItems.length, 1);
      assert.equal(res.manualItems[0].id, 'A4');

      // 注入违禁字样与路径越界项 -> 应 BLOCK
      fs.writeFileSync(path.join(dir, 'index.html'), '<html><body>TODO 还没做完</body></html>', 'utf8');
      const blocked = checkAcceptanceContract(dir, {
        enabled: true,
        items: [
          { id: 'B1', title: '禁止越界读取', type: 'file_exists', path: '../secret.txt' },
        ],
      });
      assert.equal(blocked.status, 'BLOCK');
      assert.ok(blocked.failedCount >= 2);
      assert.ok(blocked.findings.some((f) => f.id === 'A3' && f.status === 'BLOCK'));
      assert.ok(blocked.findings.some((f) => f.id === 'B1' && f.code === 'INVALID_PATH'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('FILE-GUARD 默认仅拦截 AGENTS.md（.dsh-acceptance.json 归入 L0 放行；显式配置后仍可保护）', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-accept-guard-'));
    try {
      const { config } = loadGateConfig(dir);
      const defaultLead = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: path.join(dir, '.dsh-acceptance.json'), content: '{}' },
          projectRoot: dir,
          isSubagent: false,
        },
        config,
      );
      assert.equal(defaultLead.allowed, true);

      const strictConfig = {
        ...config,
        fileGuard: {
          ...config.fileGuard,
          protectedPaths: [...config.fileGuard.protectedPaths, '.dsh-acceptance.json'],
          approvablePaths: [...config.fileGuard.approvablePaths, '.dsh-acceptance.json'],
        },
      };
      const subDecision = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: path.join(dir, '.dsh-acceptance.json'), content: '{}' },
          projectRoot: dir,
          isSubagent: true,
        },
        strictConfig,
      );
      assert.equal(subDecision.allowed, false);
      assert.equal(subDecision.decisionKind, 'deny');

      const leadDecision = evaluateFileGuard(
        {
          toolName: 'write',
          args: { file_path: path.join(dir, '.dsh-acceptance.json'), content: '{}' },
          projectRoot: dir,
          isSubagent: false,
        },
        strictConfig,
      );
      assert.equal(leadDecision.allowed, false);
      assert.equal(leadDecision.decisionKind, 'ask');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('gate-verify 产出 plainReport（含返工指令 copyToAiPrompt）与大白话第三方终审指令', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-plain-'));
    try {
      initGitRepo(dir);
      fs.writeFileSync(
        path.join(dir, '.dsh-acceptance.json'),
        JSON.stringify({
          items: [
            { id: 'C1', title: '必须交付导出页面', type: 'file_exists', path: 'dist/export.html' },
            { id: 'C2', title: '人工抽查按钮文案', type: 'manual' },
          ],
        }),
        'utf8',
      );

      const report = runGateVerify({ projectRoot: dir });
      assert.equal(report.verdict, 'BLOCK');
      assert.ok(report.plainReport, 'runGateVerify 应附带 plainReport');
      assert.equal(report.plainReport.verdictLabel, '已拦下');
      assert.match(report.plainReport.headline, /监工拦下/);
      assert.ok(report.plainReport.copyToAiPrompt.includes('必须交付导出页面'));
      assert.equal(report.plainReport.manualChecklist.length, 1);

      const md = formatPlainReportMarkdown(report);
      assert.match(md, /【逐项体检】/);
      assert.match(md, /【可直接复制发给干活 AI 的话】/);

      // 机械门禁 BLOCK 时，禁止进入语义终审
      const blockedReview = buildSemanticReviewPrompt({
        projectName: 'demo-shop',
        gateReport: report,
        audience: 'plain',
      });
      assert.equal(blockedReview.ready, false);

      // 补齐交付文件后再检 -> 机械项全过，人工项挂入 manualChecklist，且允许生成大白话第三方盲审提示词
      fs.mkdirSync(path.join(dir, 'dist'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'dist/export.html'), '<h1>Export</h1>', 'utf8');
      const passReport = runGateVerify({ projectRoot: dir });
      assert.equal(passReport.verdict, 'PASS');
      assert.equal(passReport.plainReport.verdictLabel, '部分未核验');
      const rebuilt = buildPlainReport(passReport);
      assert.equal(rebuilt.manualChecklist.length, 1);

      const review = buildSemanticReviewPrompt({
        projectName: 'demo-shop',
        gateReport: passReport,
        audience: 'plain',
      });
      assert.equal(review.ready, true);
      assert.equal(review.prompt, review.plainPrompt);
      assert.match(review.plainPrompt, /独立第三方监工/);
      assert.match(review.plainPrompt, /人工抽查按钮文案/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('CLI verify --plain 与 review-prompt --plain 端到端输出大白话并保持退出码契约', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cli-plain-'));
    try {
      initGitRepo(dir);
      const passRun = spawnSync(process.execPath, [CLI_PATH, 'verify', '--root', dir, '--plain'], {
        encoding: 'utf8',
      });
      assert.equal(passRun.status, 0);
      assert.match(passRun.stdout, /【逐项体检】/);

      const promptRun = spawnSync(process.execPath, [CLI_PATH, 'review-prompt', '--root', dir, '--plain'], {
        encoding: 'utf8',
      });
      assert.equal(promptRun.status, 0);
      assert.match(promptRun.stdout, /独立第三方监工/);

      fs.writeFileSync(
        path.join(dir, '.dsh-acceptance.json'),
        JSON.stringify({
          items: [{ id: 'X1', title: '缺少关键交付物', type: 'file_exists', path: 'missing.txt' }],
        }),
        'utf8',
      );
      const blockRun = spawnSync(process.execPath, [CLI_PATH, 'verify', '--root', dir, '--plain'], {
        encoding: 'utf8',
      });
      assert.equal(blockRun.status, 2);
      assert.match(blockRun.stdout, /缺少关键交付物/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
