// 纯只读环境体检器（doctor）：
// 帮不会编程的用户一眼看清“当前项目的 AI 监工保护有没有真挂好”，绝不修改目标仓库任何文件。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { readAuditSummary } from '../guards/audit-log.js';
import { checkAcceptanceContract } from '../guards/acceptance-guard.js';
import { loadGateConfig } from '../loader/config-loader.js';

function statusMeta(status) {
  if (status === 'BLOCK') return { icon: '🛑', label: '未就绪' };
  if (status === 'WARN') return { icon: '⚠️', label: '有提醒' };
  return { icon: '✅', label: '正常' };
}

function checkGitHealth(projectRoot) {
  const gitDir = path.join(projectRoot, '.git');
  if (!fs.existsSync(gitDir)) {
    return {
      id: 'git',
      category: '版本历史（git 仓库）',
      status: 'BLOCK',
      message: '当前目录还不是 git 仓库，反假绿（检测删测试/跳过测试）无法工作。',
      fix: '先在项目目录执行 git init 并提交一次初始版本。',
    };
  }
  const res = spawnSync('git', ['rev-parse', '--verify', 'HEAD'], {
    cwd: projectRoot,
    env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(projectRoot) },
    encoding: 'utf8',
    timeout: 10000,
  });
  if (res.error || res.status !== 0) {
    return {
      id: 'git',
      category: '版本历史（git 仓库）',
      status: 'WARN',
      message: '已初始化 git，但还没有任何提交记录，反假绿暂时缺少比对基准。',
      fix: '先做一次初始提交（git add . && git commit -m "init"）。',
    };
  }
  return {
    id: 'git',
    category: '版本历史（git 仓库）',
    status: 'PASS',
    message: `git 仓库正常，当前 HEAD 基准：${String(res.stdout || '').trim().slice(0, 12)}。`,
    fix: '',
  };
}

function checkConfigHealth(projectRoot) {
  const loaded = loadGateConfig(projectRoot);
  if (loaded.errors && loaded.errors.length > 0) {
    return {
      id: 'config',
      category: '门禁配置（.dsh-gates.json / AGENTS.md）',
      status: 'BLOCK',
      message: `配置校验发现 ${loaded.errors.length} 处错误：${loaded.errors.join('；')}。`,
      fix: '修复配置格式错误，或用 dsh-hardgate init --force 重置为默认配置。',
      loaded,
    };
  }
  const sourceLabel =
    loaded.source === 'default'
      ? '使用内置安全默认配置（未放 .dsh-gates.json）'
      : `已加载 ${loaded.sourcePath || loaded.source}`;
  if (loaded.config.mode === 'solo') {
    return {
      id: 'config',
      category: '门禁配置（.dsh-gates.json / AGENTS.md）',
      status: 'WARN',
      message: `${sourceLabel}，当前为普通模式（solo，未启用角色隔离 LR-01；规则自保护与反假绿仍可用）。`,
      fix: '如需启用主控与执行子代理分工隔离，请在 .dsh-gates.json 设置 "mode": "team"，或在 DSH 对话点开关/输入 /hardgate team。',
      loaded,
    };
  }
  return {
    id: 'config',
    category: '门禁配置（.dsh-gates.json / AGENTS.md）',
    status: 'PASS',
    message: `${sourceLabel}，当前默认模式：${loaded.config.mode}（已启用角色隔离 LR-01）。`,
    fix: '',
    loaded,
  };
}

function checkAcceptanceHealth(projectRoot, config) {
  const res = checkAcceptanceContract(projectRoot, config.acceptance);
  if (!res.configured) {
    return {
      id: 'acceptance',
      category: '自定义验收契约（.dsh-acceptance.json）',
      status: 'WARN',
      message: '还没配置自定义验收清单，AI 只受通用底线约束。',
      fix: '可运行 dsh-hardgate acceptance init --template plugin（或 web / doc）一键生成。',
    };
  }
  const invalidFindings = (res.findings || []).filter((f) =>
    ['INVALID_JSON', 'INVALID_FORMAT', 'INVALID_ITEM_TYPE', 'INVALID_PATH', 'INVALID_REGEX', 'MISSING_PATTERN'].includes(
      f.code,
    ),
  );
  if (invalidFindings.length > 0) {
    return {
      id: 'acceptance',
      category: '自定义验收契约（.dsh-acceptance.json）',
      status: 'BLOCK',
      message: `验收清单存在 ${invalidFindings.length} 处写法错误：${invalidFindings.map((f) => f.message).join('；')}。`,
      fix: '修正上述条目后重跑 doctor。',
    };
  }
  return {
    id: 'acceptance',
    category: '自定义验收契约（.dsh-acceptance.json）',
    status: 'PASS',
    message: `已加载 ${res.source || '.dsh-acceptance.json'}，共 ${res.totalItems} 项（含 ${res.manualCount} 项人工核对）。`,
    fix: '',
  };
}

function checkAuditHealth(projectRoot) {
  const summary = readAuditSummary(projectRoot);
  const absAuditPath = summary.absPath || path.resolve(projectRoot, summary.path);
  if (!summary.exists || !fs.existsSync(absAuditPath)) {
    return {
      id: 'audit',
      category: '审批审计账本（.dsh/audit.jsonl）',
      status: 'PASS',
      message: '尚未产生人工特批记录（首次点“允许一次”改规则后会自动创建）。',
      fix: '',
    };
  }
  if (summary.chainBroken || summary.corruptLines > 0) {
    return {
      id: 'audit',
      category: '审批审计账本（.dsh/audit.jsonl）',
      status: 'WARN',
      message: `审计账本存在异常（哈希链异常=${Boolean(summary.chainBroken)}，损坏行=${summary.corruptLines || 0}），累计人工特批：${summary.humanOverrideCount} 次。`,
      fix: '请人工核查 .dsh/audit.jsonl 是否被外部改写或截断。',
    };
  }
  if (summary.legacyUnverifiedCount > 0) {
    return {
      id: 'audit',
      category: '审批审计账本（.dsh/audit.jsonl）',
      status: 'WARN',
      message: `审计账本可读，但包含 ${summary.legacyUnverifiedCount} 条旧版未带哈希校验的记录（累计人工特批：${summary.humanOverrideCount} 次）。`,
      fix: '新产生的审批记录会自动带 SHA-256 哈希链；旧记录建议仅作历史参考。',
    };
  }
  return {
    id: 'audit',
    category: '审批审计账本（.dsh/audit.jsonl）',
    status: 'PASS',
    message: `审计账本可读且校验通过，累计人工特批（HUMAN_OVERRIDE）：${summary.humanOverrideCount} 次。`,
    fix: '',
  };
}

function checkCiHealth(projectRoot) {
  const wfDir = path.join(projectRoot, '.github', 'workflows');
  if (!fs.existsSync(wfDir)) {
    return {
      id: 'ci',
      category: '云端 CI 护栏（.github/workflows）',
      status: 'WARN',
      message: '尚未配置 GitHub Actions CI 自动门禁。',
      fix: '可运行 dsh-hardgate init --ci 生成最小权限防假绿 CI 模板。',
    };
  }
  const files = fs.readdirSync(wfDir).filter((f) => /\.ya?ml$/i.test(f));
  if (files.length === 0) {
    return {
      id: 'ci',
      category: '云端 CI 护栏（.github/workflows）',
      status: 'WARN',
      message: '.github/workflows 目录为空，没有可用的自动门禁。',
      fix: '可运行 dsh-hardgate init --ci 生成最小权限防假绿 CI 模板。',
    };
  }

  const combined = files.map((f) => fs.readFileSync(path.join(wfDir, f), 'utf8')).join('\n');
  const issues = [];
  if (!/fetch-depth:\s*0\b/.test(combined)) {
    issues.push('缺少 fetch-depth: 0（浅克隆会导致反假绿误判）');
  }
  if (!/^\s*permissions\s*:/m.test(combined)) {
    issues.push('未显式声明最小权限 permissions:');
  }
  if (!/(dsh-hardgate|npm run verify|npm run gate)/.test(combined)) {
    issues.push('未发现 dsh-hardgate / verify / gate 检查步骤');
  }
  if (issues.length > 0) {
    return {
      id: 'ci',
      category: '云端 CI 护栏（.github/workflows）',
      status: 'WARN',
      message: `检测到 ${files.length} 个工作流，但有可加固项：${issues.join('；')}。`,
      fix: '补全对应配置，或参考 dsh-hardgate init --ci 模板。',
    };
  }
  return {
    id: 'ci',
    category: '云端 CI 护栏（.github/workflows）',
    status: 'PASS',
    message: `已检测 ${files.length} 个 CI 工作流，包含 fetch-depth: 0、permissions 与门禁检查。`,
    fix: '',
  };
}

function checkGitignoreHealth(projectRoot) {
  const pkgPath = path.join(projectRoot, 'package.json');
  const giPath = path.join(projectRoot, '.gitignore');
  if (!fs.existsSync(pkgPath) && !fs.existsSync(giPath)) {
    return {
      id: 'gitignore',
      category: '隐私忽略规则（.gitignore）',
      status: 'PASS',
      message: '未检测到 package.json 或 .gitignore，跳过忽略项检查。',
      fix: '',
    };
  }
  if (!fs.existsSync(giPath)) {
    return {
      id: 'gitignore',
      category: '隐私忽略规则（.gitignore）',
      status: 'WARN',
      message: '缺少 .gitignore，容易误提交 .dsh/ 或 .env 文件。',
      fix: '创建 .gitignore 并加入 .dsh/ 和 .env。',
    };
  }
  const text = fs.readFileSync(giPath, 'utf8');
  const missing = [];
  if (!/^\s*\.dsh\/?\s*$/m.test(text)) missing.push('.dsh/');
  if (!/^\s*\.env(\.\*)?\s*$/m.test(text)) missing.push('.env');
  if (missing.length > 0) {
    return {
      id: 'gitignore',
      category: '隐私忽略规则（.gitignore）',
      status: 'WARN',
      message: `.gitignore 尚未排除 ${missing.join('、')}，存在误提交风险。`,
      fix: `在 .gitignore 中追加：${missing.join('、')}。`,
    };
  }
  return {
    id: 'gitignore',
    category: '隐私忽略规则（.gitignore）',
    status: 'PASS',
    message: '.gitignore 已排除 .dsh/ 与 .env。',
    fix: '',
  };
}

/**
 * 运行只读项目体检，返回结构化结果。
 * @param {string} projectRoot
 */
export function runDoctor(projectRoot) {
  const absRoot = path.resolve(projectRoot || process.cwd());
  const gitCheck = checkGitHealth(absRoot);
  const configCheckWithLoaded = checkConfigHealth(absRoot);
  const { loaded, ...configCheck } = configCheckWithLoaded;
  const acceptanceCheck = checkAcceptanceHealth(absRoot, loaded.config);
  const auditCheck = checkAuditHealth(absRoot);
  const ciCheck = checkCiHealth(absRoot);
  const gitignoreCheck = checkGitignoreHealth(absRoot);

  const checks = [gitCheck, configCheck, acceptanceCheck, auditCheck, ciCheck, gitignoreCheck];
  const hasBlock = checks.some((c) => c.status === 'BLOCK');
  const hasWarn = checks.some((c) => c.status === 'WARN');
  const verdict = hasBlock ? 'BLOCK' : hasWarn ? 'WARN' : 'PASS';

  return {
    tool: 'dsh-hardgate',
    command: 'doctor',
    projectRoot: absRoot,
    checkedAt: new Date().toISOString(),
    verdict,
    checks,
  };
}

/**
 * 将 doctor 结果渲染为适合非程序员阅读的大白话体检单。
 * @param {object} report
 * @returns {string}
 */
export function formatDoctorMarkdown(report = {}) {
  const headline =
    report.verdict === 'BLOCK'
      ? '🛑 监工体检未通过：关键保护还没挂上'
      : report.verdict === 'WARN'
        ? '⚠️ 监工基本可用，但有几项可以补齐'
        : '✅ 监工体检全绿：当前项目保护齐全';

  const lines = [headline, '', '【逐项检查】'];
  for (const c of report.checks || []) {
    const meta = statusMeta(c.status);
    lines.push(`- ${meta.icon} ${meta.label} ${c.category}：${c.message}`);
    if (c.fix) {
      lines.push(`  建议动作：${c.fix}`);
    }
  }
  return lines.join('\n');
}
