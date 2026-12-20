// 统一机械体检入口：聚合配置加载、LR-05 密钥扫描、LR-04/08 文本校验、LR-06 豁免检查与 LR-07 反假绿，
// 生成结构化 gate-report.json（自带 LR-04 六要素元信息，且所有敏感命中已脱敏）。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { loadGateConfig } from '../loader/config-loader.js';
import { readAuditSummary } from '../guards/audit-log.js';
import { evaluateFileGuard } from '../guards/file-guard.js';
import { scanDirectoriesForSecrets } from '../guards/secret-scanner.js';
import { lintReportFiles, lintReportText } from '../guards/phrase-linter.js';
import { checkWaiverLedger } from '../guards/waiver-guard.js';
import { checkGitWorkingDiff, evaluateExecutionOutput } from '../guards/fake-green.js';
import { checkRuleFilesHealth } from '../guards/memory-guard.js';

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
  if (Array.isArray(opts.tamperFindings) && opts.tamperFindings.length > 0) {
    checks.fileIntegrity = {
      status: 'BLOCK',
      findings: opts.tamperFindings,
    };
    blockingReasons.push(
      `[FILE-GUARD] TAMPER_DETECTED：检测到 ${opts.tamperFindings.length} 份受保护文件在会话期间被外部篡改`,
    );
  }

  // 1. LR-05 密钥与敏感路径扫描（凭据默认 BLOCK，个人路径/内网 IP 默认 WARN）
  if (config.secrets && config.secrets.enabled !== false) {
    const sec = scanDirectoriesForSecrets(projectRoot, config.secrets, {
      explicitDirs: opts.scanDirs,
    });
    checks.secrets = sec;
    if (sec.status === 'BLOCK') {
      blockingReasons.push(`[LR-05] 发现 ${sec.blockingCount || sec.findings.length} 处高危凭据/密钥命中`);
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
  const auditSummary = readAuditSummary(projectRoot);

  let verdict = 'PASS';
  if (blockingReasons.length > 0) verdict = 'BLOCK';
  else if (warnings.length > 0) verdict = 'WARN';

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
    checkedAt: now.toISOString(),
    projectRoot,
    mode: config.mode,
    configSource: loaded.source,
    configSourcePath: loaded.sourcePath,
    projectVersion: config.projectVersion || null,
    gitMeta,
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

  if (validatedOut && validatedOut.allowed) {
    fs.mkdirSync(path.dirname(validatedOut.absOut), { recursive: true });
    fs.writeFileSync(validatedOut.absOut, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }

  return report;
}
