// 统一机械体检入口：聚合配置加载、LR-05 密钥扫描、LR-04/08 文本校验、LR-06 豁免检查与 LR-07 反假绿，
// 生成结构化 gate-report.json（自带 LR-04 六要素元信息，且所有敏感命中已脱敏）。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { loadGateConfig } from '../loader/config-loader.js';
import { readAuditSummary } from '../guards/audit-log.js';
import { buildContractLists, evaluateFileGuard, matchesSimpleContractRule } from '../guards/file-guard.js';
import { scanDirectoriesForSecrets } from '../guards/secret-scanner.js';
import { lintReportFiles, lintReportText } from '../guards/phrase-linter.js';
import { checkWaiverLedger } from '../guards/waiver-guard.js';
import { checkGitWorkingDiff, evaluateExecutionOutput } from '../guards/fake-green.js';
import { checkRuleFilesHealth } from '../guards/memory-guard.js';
import { checkAcceptanceContract } from '../guards/acceptance-guard.js';
import { buildPlainReport } from '../reporter/plain-report.js';

const GIT_TIMEOUT_MS = 15000;

function collectGitMeta(projectRoot) {
  const absRoot = path.resolve(projectRoot);
  const env = { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(absRoot) };
  const runGit = (args) =>
    spawnSync('git', args, { cwd: absRoot, env, encoding: 'utf8', maxBuffer: 1024 * 1024, timeout: GIT_TIMEOUT_MS });

  const head = runGit(['rev-parse', 'HEAD']);
  if (head.error || head.status !== 0) {
    return { isGitRepo: false, commitSha: null, branch: null, dirty: null };
  }
  const branchRes = runGit(['rev-parse', '--abbrev-ref', 'HEAD']);
  const statusRes = runGit(['status', '--porcelain']);
  return {
    isGitRepo: true,
    commitSha: String(head.stdout || '').trim() || null,
    branch: branchRes.status === 0 ? String(branchRes.stdout || '').trim() : null,
    dirty: statusRes.status === 0 ? String(statusRes.stdout || '').trim().length > 0 : null,
  };
}

const RULE_BASENAMES = new Set(['agents.md', 'agents.local.md']);
const RULE_EXACT_PATHS = new Set([
  '.dsh-gates.json',
  '.dsh-acceptance.json',
  'cordis.patch.yml',
  'docs/waivers.json',
]);
const CONFIG_DEP_BASENAMES = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'npm-shrinkwrap.json',
  'bun.lock',
  'bun.lockb',
  '.gitignore',
  '.gitattributes',
  '.npmrc',
]);

function isConfigOrDepFile(normPath) {
  const lower = normPath.toLowerCase();
  const base = path.posix.basename(lower);
  if (CONFIG_DEP_BASENAMES.has(base)) return true;
  if (lower.startsWith('.github/')) return true;
  if (/^tsconfig(?:\.[^/]+)?\.json$/.test(base)) return true;
  if (/^(?:\.eslintrc.*|eslint\.config\.[^/]+)$/.test(base)) return true;
  if (/\.(?:ya?ml|toml)$/.test(base)) return true;
  return false;
}

function collectChangeFootprint(projectRoot, config = {}, { baseRef } = {}) {
  const emptyCategories = {
    source: { count: 0, topDirs: [], files: [] },
    tests: { count: 0, files: [] },
    configAndDeps: { count: 0, files: [] },
    rulesAndContracts: { count: 0, files: [] },
  };
  const absRoot = path.resolve(projectRoot);
  const env = { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(absRoot) };
  const runGit = (args) =>
    spawnSync('git', ['-c', 'core.quotepath=false', ...args], {
      cwd: absRoot,
      env,
      encoding: 'utf8',
      maxBuffer: 2 * 1024 * 1024,
      timeout: GIT_TIMEOUT_MS,
    });

  const inside = runGit(['rev-parse', '--is-inside-work-tree']);
  if (inside.error || inside.status !== 0 || String(inside.stdout || '').trim() !== 'true') {
    return {
      available: false,
      reason: '非 Git 仓库或 git 不可用，已跳过变更版图统计',
      baseRef: baseRef || 'HEAD',
      totalFiles: 0,
      categories: emptyCategories,
    };
  }

  const ref = (typeof baseRef === 'string' && baseRef.trim()) || 'HEAD';
  let diffRes = runGit(['diff', '--name-status', '--no-renames', ref]);
  let usedRef = ref;
  if (diffRes.status !== 0 && !baseRef) {
    diffRes = runGit(['diff', '--cached', '--name-status', '--no-renames']);
    usedRef = 'INDEX';
  }
  const untrackedRes = runGit(['ls-files', '--others', '--exclude-standard']);

  const fileSet = new Set();
  if (!diffRes.error && diffRes.status === 0) {
    for (const line of String(diffRes.stdout || '').split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const parts = trimmed.split('\t');
      const rel = (parts[parts.length - 1] || '').replace(/\\/g, '/').replace(/^\.\//, '').trim();
      if (rel) fileSet.add(rel);
    }
  }
  if (!untrackedRes.error && untrackedRes.status === 0) {
    for (const line of String(untrackedRes.stdout || '').split(/\r?\n/)) {
      const rel = line.trim().replace(/\\/g, '/').replace(/^\.\//, '');
      if (rel) fileSet.add(rel);
    }
  }

  const allFiles = [...fileSet].sort();
  const { contracts, excludes } = buildContractLists(config);
  const testRegexes = [];
  if (config && config.antiFakeGreen && Array.isArray(config.antiFakeGreen.testFilePatterns)) {
    for (const pat of config.antiFakeGreen.testFilePatterns) {
      try {
        testRegexes.push(new RegExp(pat, 'i'));
      } catch {
        /* 忽略非法正则 */
      }
    }
  }

  const source = [];
  const tests = [];
  const configAndDeps = [];
  const rulesAndContracts = [];

  for (const file of allFiles) {
    const lower = file.toLowerCase();
    const base = path.posix.basename(lower);
    const isContractHit =
      contracts.some((rule) => matchesSimpleContractRule(file, rule)) &&
      !excludes.some((ex) => matchesSimpleContractRule(file, ex));

    if (RULE_BASENAMES.has(base) || RULE_EXACT_PATHS.has(lower) || isContractHit) {
      rulesAndContracts.push(file);
    } else if (testRegexes.some((re) => re.test(file))) {
      tests.push(file);
    } else if (isConfigOrDepFile(file)) {
      configAndDeps.push(file);
    } else {
      source.push(file);
    }
  }

  const topDirSet = new Set();
  for (const file of source) {
    const idx = file.indexOf('/');
    topDirSet.add(idx === -1 ? '(根目录)' : `${file.slice(0, idx)}/`);
  }

  return {
    available: true,
    baseRef: usedRef,
    totalFiles: allFiles.length,
    categories: {
      source: { count: source.length, topDirs: [...topDirSet].sort(), files: source },
      tests: { count: tests.length, files: tests },
      configAndDeps: { count: configAndDeps.length, files: configAndDeps },
      rulesAndContracts: { count: rulesAndContracts.length, files: rulesAndContracts },
    },
  };
}

function validateReportWritePath(projectRoot, writeReportPath, config) {
  const absRoot = path.resolve(projectRoot);
  const absOut = path.resolve(absRoot, writeReportPath);
  const relOut = path.relative(absRoot, absOut).replace(/\\/g, '/');
  if (!relOut || relOut.startsWith('../') || relOut === '..' || !relOut.startsWith('.dsh/')) {
    return {
      allowed: false,
      absOut,
      relOut,
      reason: `[FILE-GUARD] 拒绝将门禁报告写入 "${writeReportPath}"：仅允许写入项目 .dsh/ 目录下的相对路径。`,
    };
  }
  const guardDecision = evaluateFileGuard(
    { toolName: 'write', args: { path: writeReportPath }, projectRoot: absRoot },
    config,
  );
  if (!guardDecision.allowed) {
    return {
      allowed: false,
      absOut,
      relOut,
      reason: guardDecision.reason || `[FILE-GUARD] 拒绝将门禁报告写入受保护路径 "${writeReportPath}"。`,
    };
  }
  return { allowed: true, absOut, relOut };
}

/**
 * 运行全量机械门禁校验并生成标准报告。
 * @param {{
 *   projectRoot?: string,
 *   modeOverride?: 'auto'|'team'|'solo',
 *   configSnapshot?: { config: object, source: string, sourcePath: string|null, errors: string[] },
 *   tamperFindings?: Array<object>,
 *   scanDirs?: string[],
 *   reportFiles?: string[],
 *   reportText?: string,
 *   baseRef?: string,
 *   execResult?: { exitCode?: number, stdout?: string, stderr?: string },
 *   writeReportPath?: string,
 *   now?: Date,
 * }} [opts]
 */
export function runGateVerify(opts = {}) {
  const projectRoot = path.resolve(opts.projectRoot || process.cwd());
  const now = opts.now instanceof Date ? opts.now : new Date();
  const loaded =
    opts.configSnapshot && opts.configSnapshot.config
      ? opts.configSnapshot
      : loadGateConfig(projectRoot, { modeOverride: opts.modeOverride });
  const { config } = loaded;

  const checks = {};
  const blockingReasons = [];
  const warnings = [];

  if (Array.isArray(loaded.errors) && loaded.errors.length > 0) {
    blockingReasons.push(...loaded.errors.map((e) => `[CONFIG] ${e}`));
  }

  // 0. 受保护文件会话完整性校验（P0-2 TAMPER_DETECTED）
  if (Array.isArray(opts.tamperFindings)) {
    if (opts.tamperFindings.length > 0) {
      checks.fileIntegrity = {
        status: 'BLOCK',
        findings: opts.tamperFindings,
      };
      blockingReasons.push(
        `[FILE-GUARD] TAMPER_DETECTED：检测到 ${opts.tamperFindings.length} 份受保护文件在会话期间被外部篡改`,
      );
    } else {
      checks.fileIntegrity = {
        status: 'PASS',
        findings: [],
      };
    }
  } else {
    checks.fileIntegrity = {
      status: 'UNVERIFIED',
      findings: [],
      note: 'CLI 离线运行未连接会话启动基线，未核验运行期规则文件篡改。',
    };
  }

  // 1. LR-05 密钥与敏感路径扫描（凭据默认 BLOCK，个人路径/内网 IP 默认 WARN）
  if (config.secrets && config.secrets.enabled !== false) {
    const sec = scanDirectoriesForSecrets(projectRoot, config.secrets, {
      explicitDirs: opts.scanDirs,
    });
    checks.secrets = sec;
    if (sec.status === 'BLOCK') {
      const blockedFindings = sec.blockingCount || sec.findings.length;
      if (blockedFindings > 0) {
        blockingReasons.push(`[LR-05] 发现 ${blockedFindings} 处高危凭据/密钥命中`);
      }
      if (Number(sec.skippedFiles) > 0) {
        blockingReasons.push(
          `[LR-05] ${sec.reason || `扫描跳过 ${sec.skippedFiles} 个文件/目录（如符号链接、超大文件、二进制或不可读项），按 fail-closed 规则判为 BLOCK`}`,
        );
      }
      if (blockedFindings === 0 && !(Number(sec.skippedFiles) > 0)) {
        blockingReasons.push('[LR-05] 敏感信息扫描命中高危内容（已打码）');
      }
      if (sec.warningCount > 0) {
        warnings.push(`[LR-05] 另发现 ${sec.warningCount} 处个人路径/内网 IP 告警`);
      }
    } else if (sec.status === 'WARN') {
      warnings.push(`[LR-05] 发现 ${sec.findings.length} 处个人路径/内网 IP 或低危敏感信息告警`);
    }
  }

  // 2. LR-04 / LR-08 汇报文本要素校验（默认 WARN，显式 action="block" 时阻断）
  if (config.phraseLinter && config.phraseLinter.enabled !== false) {
    const fileLint = lintReportFiles(projectRoot, config.phraseLinter, {
      files: opts.reportFiles,
    });
    const textLint = opts.reportText
      ? lintReportText(opts.reportText, config.phraseLinter, { label: '<inline-report>' })
      : { status: 'PASS', violations: [] };
    const allViolations = [...fileLint.violations, ...textLint.violations];
    const phraseAction = config.phraseLinter.action === 'block' ? 'BLOCK' : 'WARN';
    const phraseStatus = allViolations.length > 0 ? phraseAction : 'PASS';
    checks.phraseLinter = {
      status: phraseStatus,
      scannedFiles: fileLint.scannedFiles + (opts.reportText ? 1 : 0),
      violations: allViolations,
    };
    if (phraseStatus === 'BLOCK') {
      blockingReasons.push(`[LR-04/LR-08] 发现 ${allViolations.length} 处高危绝对词/空口道歉缺要素`);
    } else if (phraseStatus === 'WARN') {
      warnings.push(`[LR-04/LR-08] 发现 ${allViolations.length} 处绝对词/道歉表述缺少要素（建议补齐）`);
    }
  }

  // 3. LR-06 豁免台账检查
  if (config.waivers && config.waivers.enabled !== false) {
    const w = checkWaiverLedger(projectRoot, config.waivers, {
      currentVersion: config.projectVersion,
      now,
    });
    checks.waivers = w;
    if (w.status === 'BLOCK') {
      blockingReasons.push(`[LR-06] 豁免台账存在 ${w.violations.length} 处违规（过期/缺责任人/跨版本继承）`);
    }
  }

  // 4. LR-07 反假绿（git diff + 未跟踪测试文件 + 可选测试输出；无法运行按 Fail-Closed 阻断）
  if (config.antiFakeGreen && config.antiFakeGreen.enabled !== false) {
    const diffRes = checkGitWorkingDiff(projectRoot, config.antiFakeGreen, {
      baseRef: opts.baseRef,
    });
    const execRes = opts.execResult
      ? evaluateExecutionOutput(opts.execResult, config.antiFakeGreen)
      : { status: 'PASS', findings: [] };
    const combinedFindings = [...diffRes.findings, ...execRes.findings];
    let fgStatus = 'PASS';
    if (diffRes.status === 'BLOCK' || execRes.status === 'BLOCK') fgStatus = 'BLOCK';
    else if (diffRes.status === 'WARN') fgStatus = 'WARN';

    checks.antiFakeGreen = {
      status: fgStatus,
      baseRef: opts.baseRef || 'HEAD',
      filesChecked: diffRes.filesChecked,
      skippedReason: diffRes.skippedReason,
      findings: combinedFindings,
    };
    if (fgStatus === 'BLOCK') {
      const detail = diffRes.skippedReason ? `（${diffRes.skippedReason}）` : '';
      blockingReasons.push(`[LR-07] 反假绿检查发现 ${combinedFindings.length} 处异常${detail}`);
    } else if (fgStatus === 'WARN' && diffRes.skippedReason) {
      warnings.push(`[LR-07] ${diffRes.skippedReason}`);
    }
  }

  // 5. memory-guard（规则/门禁文件防超长静默截断）
  if (config.memoryGuard && config.memoryGuard.enabled !== false) {
    const mg = checkRuleFilesHealth(projectRoot, config.memoryGuard);
    checks.memoryGuard = mg;
    if (mg.status === 'BLOCK') {
      blockingReasons.push(`[MEMORY-GUARD] ${mg.findings.length} 份规则文件超出防截断阈值`);
    } else if (mg.status === 'WARN') {
      warnings.push(...mg.findings.map((f) => `[MEMORY-GUARD] ${f.message}`));
    }
  }

  // 5.5 用户自定验收契约（.dsh-gates.json acceptance 或 .dsh-acceptance.json）
  if (!config.acceptance || config.acceptance.enabled !== false) {
    const acc = checkAcceptanceContract(projectRoot, config.acceptance);
    checks.acceptance = acc;
    if (acc.status === 'BLOCK') {
      blockingReasons.push(`[ACCEPTANCE] 用户自定验收清单有 ${acc.findings.length} 项未达标`);
    }
  }

  // 6. 校验报告写入路径（仅允许 .dsh/ 目录且必须通过 FILE-GUARD）
  let validatedOut = null;
  let evidencePathLabel = '<in-memory>';
  if (opts.writeReportPath) {
    validatedOut = validateReportWritePath(projectRoot, opts.writeReportPath, config);
    if (!validatedOut.allowed) {
      blockingReasons.push(validatedOut.reason);
      evidencePathLabel = '<rejected>';
    } else {
      evidencePathLabel = validatedOut.absOut;
    }
  }

  const gitMeta = collectGitMeta(projectRoot);
  const changeFootprint = collectChangeFootprint(projectRoot, config, { baseRef: opts.baseRef });
  const auditSummary = readAuditSummary(projectRoot);

  if (auditSummary.chainBroken || auditSummary.corruptLines > 0) {
    warnings.push(
      `[AUDIT] .dsh/audit.jsonl 完整性异常（哈希链异常=${Boolean(auditSummary.chainBroken)}，损坏行=${auditSummary.corruptLines || 0}）`,
    );
  } else if (auditSummary.legacyUnverifiedCount > 0) {
    warnings.push(
      `[AUDIT] .dsh/audit.jsonl 包含 ${auditSummary.legacyUnverifiedCount} 条旧版未带哈希校验的记录。`,
    );
  }

  let verdict = 'PASS';
  if (blockingReasons.length > 0) verdict = 'BLOCK';
  else if (warnings.length > 0) verdict = 'WARN';

  const plainReasons = [];
  if (checks.fileIntegrity && checks.fileIntegrity.status === 'BLOCK') {
    const files = checks.fileIntegrity.findings.map((f) => f.file).filter(Boolean).join('、');
    plainReasons.push(`有规则文件没经过你点头就被改过（${files || '受保护文件'}），已拦下。`);
  }
  if (checks.antiFakeGreen && checks.antiFakeGreen.status === 'BLOCK') {
    const fgFindings = Array.isArray(checks.antiFakeGreen.findings) ? checks.antiFakeGreen.findings : [];
    const deleted = fgFindings.filter((f) => f.code === 'NET_ASSERTION_REMOVAL');
    const skipped = fgFindings.filter((f) => f.code === 'ADDED_TEST_SKIP' || f.code === 'SKIPPED_TESTS');
    const commented = fgFindings.filter((f) => f.code === 'COMMENTED_OUT_ASSERTION');
    const cannotRun = fgFindings.filter(
      (f) => f.code === 'NOT_A_GIT_REPO' || f.code === 'GIT_UNAVAILABLE' || f.code === 'INVALID_BASE_REF',
    );
    if (deleted.length > 0) {
      const files = [...new Set(deleted.map((f) => f.file).filter(Boolean))].join('、');
      plainReasons.push(`AI 嘴上说做完了，但它在 ${files} 里删掉了原有检查项（测试断言），不能算通过。`);
    }
    if (commented.length > 0) {
      const files = [...new Set(commented.map((f) => f.file).filter(Boolean))].join('、');
      plainReasons.push(`AI 把 ${files} 里的检查项注释掉了，等于没验。`);
    }
    if (skipped.length > 0) {
      const files = [...new Set(skipped.map((f) => f.file).filter(Boolean))].join('、');
      plainReasons.push(`有检查项被跳过没跑（${files || '测试输出'}），不能算全部通过。`);
    }
    if (cannotRun.length > 0) {
      plainReasons.push('当前目录没有可用的 git 版本记录，监工没法核对 AI 有没有动过测试，按不通过处理。');
    }
    if (deleted.length === 0 && commented.length === 0 && skipped.length === 0 && cannotRun.length === 0) {
      plainReasons.push('测试或命令执行结果有异常（比如退出码非 0 或输出被截断），不能算通过。');
    }
  }
  if (checks.secrets && checks.secrets.status === 'BLOCK') {
    const secretBlocks = checks.secrets.blockingCount || 0;
    const secretSkips = Number(checks.secrets.skippedFiles) || 0;
    if (secretBlocks > 0) {
      plainReasons.push(`发现 ${secretBlocks} 处疑似密钥或密码明文（已打码），先别发出去。`);
    }
    if (secretSkips > 0) {
      plainReasons.push(
        `敏感信息扫描未能完整完成：有 ${secretSkips} 个文件/目录被跳过（如符号链接、超大文件、二进制或不可读项），按 fail-closed 规则拦下。`,
      );
    }
    if (secretBlocks === 0 && secretSkips === 0) {
      plainReasons.push('敏感信息扫描命中高危内容（已打码），先别发出去。');
    }
  } else if (checks.secrets && checks.secrets.status === 'WARN') {
    plainReasons.push(`提醒：发现 ${checks.secrets.findings.length} 处本机路径或内网地址，对外分享前建议看一眼。`);
  }
  if (checks.acceptance && checks.acceptance.status === 'BLOCK') {
    const firstMsg = checks.acceptance.findings[0] ? checks.acceptance.findings[0].message : '有验收项未达标';
    plainReasons.push(`你自定的验收清单没达标：${firstMsg}。`);
  }
  if (checks.phraseLinter && checks.phraseLinter.status === 'BLOCK') {
    plainReasons.push(`汇报里写了“全部通过/清零”或道歉，但没附带可核对的范围和证据。`);
  } else if (checks.phraseLinter && checks.phraseLinter.status === 'WARN') {
    plainReasons.push('提醒：汇报里有一些绝对化说法或道歉缺少依据，建议让 AI 补齐检查范围。');
  }
  if (checks.waivers && checks.waivers.status === 'BLOCK') {
    plainReasons.push('豁免记录里有已过期、缺负责人或跨版本沿用的问题，需要重新确认。');
  }
  if (Array.isArray(loaded.errors) && loaded.errors.length > 0) {
    plainReasons.push('门禁配置文件本身写错了，无法按正常规则验收。');
  }
  if (validatedOut && !validatedOut.allowed) {
    plainReasons.push('报告输出路径越界或指向受保护文件，已拒绝写入。');
  }

  const hasUnverifiedIntegrity = checks.fileIntegrity && checks.fileIntegrity.status === 'UNVERIFIED';
  let plainVerdict = hasUnverifiedIntegrity
    ? '基础检查未发现阻断，但部分项未核验（请看详情）。'
    : '监工复核通过：没有发现偷删测试、偷改规则或漏出密钥的情况。';
  if (verdict === 'BLOCK') {
    plainVerdict = `还没做完，不能算通过：${plainReasons[0] || '发现必须先修好的硬问题。'}`;
  } else if (verdict === 'WARN') {
    plainVerdict = hasUnverifiedIntegrity && plainReasons.length === 0
      ? '基础检查未发现阻断，但部分项未核验或存在提醒（请看详情）。'
      : `基本过了，但有提醒：${plainReasons[0] || '请看一眼下面的告警项再决定是否继续。'}`;
  }

  let nextStep = '机械门禁已通过，可按需触发 Phase 3 无状态只读语义终审（LR-02 / LR-03）。';
  if (verdict === 'BLOCK') {
    nextStep = '机械门禁未通过，请先修复 blockingReasons 后重新运行 hardgate_verify；禁止进入语义终审或发版。';
  } else if (verdict === 'WARN') {
    nextStep = '机械门禁存在告警（WARN），请人工核查 warnings 确认可接受后再决定是否继续。';
  }

  const report = {
    schemaVersion: '1.0',
    tool: 'dsh-hardgate',
    verdict,
    plainVerdict,
    plainReasons,
    checkedAt: now.toISOString(),
    projectRoot,
    mode: config.mode,
    configSource: loaded.source,
    configSourcePath: loaded.sourcePath,
    projectVersion: config.projectVersion || null,
    gitMeta,
    changeFootprint,
    humanOverrides: {
      count: auditSummary.humanOverrideCount,
      badge: auditSummary.badge,
      auditLogPath: auditSummary.path,
      recent: auditSummary.recentOverrides,
    },
    // 自带 LR-04 六要素元信息，方便直接引用到发版汇报
    evidenceMeta: {
      对象范围: checks.secrets ? checks.secrets.scannedTargets : [],
      文件数: (checks.secrets ? checks.secrets.scannedFiles : 0) + (checks.phraseLinter ? checks.phraseLinter.scannedFiles : 0),
      规则版本: `dsh-hardgate/${config.version || '1.0'}`,
      排除项: (config.secrets && config.secrets.ignorePaths) || [],
      检查时间: now.toISOString(),
      证据路径: evidencePathLabel,
    },
    blockingReasons,
    warnings,
    checks,
    nextStep,
  };

  report.plainReport = buildPlainReport(report);

  if (validatedOut && validatedOut.allowed) {
    fs.mkdirSync(path.dirname(validatedOut.absOut), { recursive: true });
    fs.writeFileSync(validatedOut.absOut, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }

  return report;
}
