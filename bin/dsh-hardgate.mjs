#!/usr/bin/env node
// dsh-hardgate 独立 CLI：可直接在终端、npm run gate 或 CI 中离线运行。

import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_CONFIG, loadGateConfig } from '../lib/loader/config-loader.js';
import { scanDirectoriesForSecrets } from '../lib/guards/secret-scanner.js';
import { lintReportText } from '../lib/guards/phrase-linter.js';
import { checkWaiverLedger } from '../lib/guards/waiver-guard.js';
import { checkGitWorkingDiff } from '../lib/guards/fake-green.js';
import { runGateVerify } from '../lib/tools/gate-verify.js';
import { formatPlainReportMarkdown } from '../lib/reporter/plain-report.js';
import { buildSemanticReviewPrompt } from '../lib/reviewer/semantic-prompt.js';

function parseArgs(argv) {
  const cmd = argv[0] || 'verify';
  const flags = {};
  const rest = [];
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      rest.push(a);
    }
  }
  return { cmd, flags, rest };
}

function printHelp() {
  console.log(`dsh-hardgate CLI（0-Token 机械工程门禁 & 大白话 AI 监工）

用法:
  dsh-hardgate verify [--root <dir>] [--mode team|solo] [--out <gate-report.json>] [--base <git-ref>] [--report <file.md>] [--plain]
  dsh-hardgate review-prompt [--root <dir>] [--plain] [--base <git-ref>]
  dsh-hardgate scan-secrets [--root <dir>] [--dirs dir1,dir2]
  dsh-hardgate check-text <file.md> [--root <dir>]
  dsh-hardgate check-waivers [--root <dir>] [--version <ver>]
  dsh-hardgate check-diff [--root <dir>] [--base <git-ref>]
  dsh-hardgate init [--root <dir>] [--force]
`);
}

function main() {
  const { cmd, flags, rest } = parseArgs(process.argv.slice(2));
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    process.exit(0);
  }

  const root = path.resolve(typeof flags.root === 'string' ? flags.root : process.cwd());

  if (cmd === 'init') {
    const target = path.join(root, '.dsh-gates.json');
    if (fs.existsSync(target) && !flags.force) {
      console.error(`已存在 ${target}，如需覆盖请加 --force`);
      process.exit(1);
    }
    fs.writeFileSync(target, JSON.stringify(DEFAULT_CONFIG, null, 2) + '\n', 'utf8');
    console.log(`已生成默认门禁配置：${target}`);
    process.exit(0);
  }

  if (cmd === 'verify') {
    const reportFiles = typeof flags.report === 'string' ? flags.report.split(',').filter(Boolean) : undefined;
    const scanDirs = typeof flags.dirs === 'string' ? flags.dirs.split(',').filter(Boolean) : undefined;
    const result = runGateVerify({
      projectRoot: root,
      modeOverride: typeof flags.mode === 'string' ? flags.mode : 'auto',
      scanDirs,
      reportFiles,
      baseRef: typeof flags.base === 'string' ? flags.base : undefined,
      writeReportPath: typeof flags.out === 'string' ? flags.out : undefined,
    });
    if (flags.plain) {
      console.log(formatPlainReportMarkdown(result));
    } else {
      console.log(JSON.stringify(result, null, 2));
    }
    process.exit(result.verdict === 'BLOCK' ? 2 : 0);
  }

  if (cmd === 'review-prompt') {
    const { config } = loadGateConfig(root);
    const report = runGateVerify({
      projectRoot: root,
      baseRef: typeof flags.base === 'string' ? flags.base : undefined,
    });
    const sem = buildSemanticReviewPrompt({
      projectName: path.basename(root),
      targetVersion: config.projectVersion,
      gateReport: report,
      checklist: config.semanticReview && config.semanticReview.checklist,
      audience: flags.plain ? 'plain' : 'dev',
    });
    if (!sem.ready) {
      console.error(sem.reason);
      process.exit(2);
    }
    console.log(sem.prompt);
    process.exit(0);
  }

  if (cmd === 'scan-secrets') {
    const { config } = loadGateConfig(root);
    const dirs = typeof flags.dirs === 'string' ? flags.dirs.split(',').filter(Boolean) : undefined;
    const res = scanDirectoriesForSecrets(root, config.secrets, { explicitDirs: dirs });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.status === 'BLOCK' ? 2 : 0);
  }

  if (cmd === 'check-text') {
    const file = rest[0] || flags.file;
    if (!file) {
      console.error('请指定待检查的文本文件路径：dsh-hardgate check-text <file.md>');
      process.exit(1);
    }
    const { config } = loadGateConfig(root);
    const abs = path.resolve(root, file);
    const content = fs.readFileSync(abs, 'utf8');
    const res = lintReportText(content, config.phraseLinter, { label: path.relative(root, abs) });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.status === 'BLOCK' ? 2 : 0);
  }

  if (cmd === 'check-waivers') {
    const { config } = loadGateConfig(root);
    const res = checkWaiverLedger(root, config.waivers, {
      currentVersion: typeof flags.version === 'string' ? flags.version : config.projectVersion,
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.status === 'BLOCK' ? 2 : 0);
  }

  if (cmd === 'check-diff') {
    const { config } = loadGateConfig(root);
    const res = checkGitWorkingDiff(root, config.antiFakeGreen, {
      baseRef: typeof flags.base === 'string' ? flags.base : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.status === 'BLOCK' ? 2 : 0);
  }

  console.error(`未知子命令：${cmd}`);
  printHelp();
  process.exit(1);
}

main();
