// 大白话监工报告生成器（面向不会编程的用户）。
// 把机械门禁的结构化 checks 翻译成人话体检卡、红绿灯结论，以及可直接复制给 AI 的返工催改指令。

function statusMeta(status) {
  if (status === 'BLOCK') return { icon: '🛑', label: '已拦下' };
  if (status === 'WARN') return { icon: '⚠️', label: '有提醒' };
  return { icon: '✅', label: '正常' };
}

function buildAntiFakeGreenCard(check) {
  if (!check) return null;
  if (check.status === 'PASS') {
    const filesChecked = typeof check.filesChecked === 'number' ? check.filesChecked : null;
    if (filesChecked === 0) {
      return {
        id: 'anti-fake-green',
        category: '测试有没有被偷删或跳过',
        status: 'UNVERIFIED',
        statusLabel: '⚪ 无变更',
        whatHappened: '本次未检测到测试文件变动（filesChecked=0），未触碰原有测试。',
        howToFix: '',
      };
    }
    return {
      id: 'anti-fake-green',
      category: '测试有没有被偷删或跳过',
      status: 'PASS',
      statusLabel: '✅ 正常',
      whatHappened: `已核对 ${filesChecked} 份测试文件变动，没有发现偷删检查项、注释断言或跳过测试的情况。`,
      howToFix: '',
    };
  }
  const findings = Array.isArray(check.findings) ? check.findings : [];
  const deleted = findings.filter((f) => f.code === 'NET_ASSERTION_REMOVAL');
  const commented = findings.filter((f) => f.code === 'COMMENTED_OUT_ASSERTION');
  const skipped = findings.filter((f) => f.code === 'ADDED_TEST_SKIP' || f.code === 'SKIPPED_TESTS');
  const cannotRun = findings.filter(
    (f) => f.code === 'NOT_A_GIT_REPO' || f.code === 'GIT_UNAVAILABLE' || f.code === 'INVALID_BASE_REF',
  );

  const parts = [];
  if (deleted.length > 0) {
    const files = [...new Set(deleted.map((f) => f.file).filter(Boolean))].join('、');
    parts.push(`AI 在 ${files} 里删掉了原有测试断言`);
  }
  if (commented.length > 0) {
    const files = [...new Set(commented.map((f) => f.file).filter(Boolean))].join('、');
    parts.push(`AI 把 ${files} 里的检查项注释掉了`);
  }
  if (skipped.length > 0) {
    const files = [...new Set(skipped.map((f) => f.file).filter(Boolean))].join('、');
    parts.push(`有检查项被标记跳过没跑（${files || '测试输出'}）`);
  }
  if (cannotRun.length > 0) {
    parts.push('当前目录没有可用的 git 版本记录，监工没法核对测试是否被改动');
  }
  if (parts.length === 0) {
    parts.push(check.skippedReason || '测试或命令执行异常（如退出码非 0 或输出截断）');
  }

  return {
    id: 'anti-fake-green',
    category: '测试有没有被偷删或跳过',
    status: check.status,
    statusLabel: `${statusMeta(check.status).icon} ${statusMeta(check.status).label}`,
    whatHappened: `${parts.join('；')}。`,
    howToFix: cannotRun.length > 0
      ? '先在项目目录执行 git init 并提交初始版本，再让监工复核。'
      : '让 AI 恢复被删/被注释/被跳过的测试，重新跑通全部检查后再汇报完成。',
  };
}

function buildFileIntegrityCard(check) {
  if (!check || check.status === 'UNVERIFIED') {
    return {
      id: 'file-integrity',
      category: '规则与评分标准有没有被偷改',
      status: 'UNVERIFIED',
      statusLabel: '⚪ 未核验',
      whatHappened: (check && check.note) || '本次离线检查未连接会话启动快照，无法确认运行期规则文件是否被改。',
      howToFix: '如需运行期防篡改保护，请在 DSH 插件会话内执行核验。',
    };
  }
  if (check.status === 'PASS') {
    return {
      id: 'file-integrity',
      category: '规则与评分标准有没有被偷改',
      status: 'PASS',
      statusLabel: '✅ 正常',
      whatHappened: '受保护的门禁配置和规则文件没有未经你同意的改动。',
      howToFix: '',
    };
  }
  const files = (Array.isArray(check.findings) ? check.findings : []).map((f) => f.file).filter(Boolean).join('、');
  return {
    id: 'file-integrity',
    category: '规则与评分标准有没有被偷改',
    status: 'BLOCK',
    statusLabel: '🛑 已拦下',
    whatHappened: `发现受保护文件（${files || '门禁规则文件'}）没经过你点“允许一次”就被改过了。`,
    howToFix: '检查是谁改动了这些规则文件；如果是 AI 绕过门禁偷改的，请直接回滚。',
  };
}

function buildSecretsCard(check) {
  if (!check) return null;
  if (check.status === 'PASS') {
    if (typeof check.scannedFiles === 'number' && check.scannedFiles === 0) {
      return {
        id: 'secrets',
        category: '有没有漏出密码、密钥或隐私路径',
        status: 'UNVERIFIED',
        statusLabel: '⚪ 未扫描',
        whatHappened: '本次未扫描到待检文件（scannedFiles=0），如需防泄密请指定目录或配置 scanDirs。',
        howToFix: '',
      };
    }
    return {
      id: 'secrets',
      category: '有没有漏出密码、密钥或隐私路径',
      status: 'PASS',
      statusLabel: '✅ 正常',
      whatHappened: `已扫描 ${check.scannedFiles} 份文件，未发现明文密钥、Token 或可疑敏感信息。`,
      howToFix: '',
    };
  }
  if (check.status === 'BLOCK') {
    const count = check.blockingCount || (Array.isArray(check.findings) ? check.findings.length : 0);
    const skipped = Number(check.skippedFiles) || 0;
    if (count === 0 && skipped > 0) {
      return {
        id: 'secrets',
        category: '有没有漏出密码、密钥或隐私路径',
        status: 'BLOCK',
        statusLabel: '🛑 已拦下',
        whatHappened: `敏感信息扫描未能完整完成：有 ${skipped} 个文件/目录被跳过（如符号链接、超大文件、二进制、不可读项），无法排除泄密风险，已按 fail-closed 规则拦下。`,
        howToFix: '先查看扫描结果里的 skipDetails / reason，把被跳过的文件移出证据目录或改成可读文本后重新扫描；确认前不要发布或外发。',
      };
    }
    const skipNote = skipped > 0 ? `；另有 ${skipped} 个文件/目录被跳过，已按 fail-closed 一并拦下` : '';
    return {
      id: 'secrets',
      category: '有没有漏出密码、密钥或隐私路径',
      status: 'BLOCK',
      statusLabel: '🛑 已拦下',
      whatHappened: `发现 ${count || 1} 处疑似密码、API 密钥或私钥明文（报告中已自动打码）${skipNote}。`,
      howToFix: '千万别直接提交或发给别人！让 AI 删掉明文并改用环境变量，必要时立刻轮换泄漏的密钥。',
    };
  }
  const count = Array.isArray(check.findings) ? check.findings.length : 1;
  return {
    id: 'secrets',
    category: '有没有漏出密码、密钥或隐私路径',
    status: 'WARN',
    statusLabel: '⚠️ 有提醒',
    whatHappened: `发现 ${count} 处本机路径或内网 IP 地址，不算高危泄密但对外分享前建议看一眼。`,
    howToFix: '如果准备开源或发给外部，建议把个人用户名路径替换成占位符。',
  };
}

function buildPhraseCard(check) {
  if (!check) return null;
  if (check.status === 'PASS') {
    return {
      id: 'phrase-linter',
      category: 'AI 汇报有没有空口吹牛',
      status: 'PASS',
      statusLabel: '✅ 正常',
      whatHappened: '未发现缺乏证据的“全部通过/全仓清零”式夸大说法或空口道歉。',
      howToFix: '',
    };
  }
  const count = Array.isArray(check.violations) ? check.violations.length : 1;
  return {
    id: 'phrase-linter',
    category: 'AI 汇报有没有空口吹牛',
    status: check.status,
    statusLabel: `${statusMeta(check.status).icon} ${statusMeta(check.status).label}`,
    whatHappened: `汇报里有 ${count} 处绝对化结论或道歉，但没写清楚“查了哪些文件、什么时间查的、证据在哪”。`,
    howToFix: '让 AI 补齐检查范围、文件数和实跑证据路径，不要只听它口头保证。',
  };
}

function buildWaiversCard(check) {
  if (!check) return null;
  if (check.status === 'PASS') {
    return {
      id: 'waivers',
      category: '临时特批（豁免）有没有过期',
      status: 'PASS',
      statusLabel: '✅ 正常',
      whatHappened: check.exists ? '当前所有豁免记录均在有效期内且责任人明确。' : '当前未使用临时豁免记录。',
      howToFix: '',
    };
  }
  const count = Array.isArray(check.violations) ? check.violations.length : 1;
  return {
    id: 'waivers',
    category: '临时特批（豁免）有没有过期',
    status: 'BLOCK',
    statusLabel: '🛑 已拦下',
    whatHappened: `豁免台账存在 ${count} 处问题（已过期、缺负责人，或偷偷把旧版本的特批沿用到新版本）。`,
    howToFix: '打开豁免台账清理过期项，或由你重新确认是否继续豁免。',
  };
}

function buildAcceptanceCard(check) {
  if (!check || !check.configured) return null;
  if (check.status === 'PASS') {
    const manualHint =
      check.manualCount > 0 ? `（另有 ${check.manualCount} 项需要你亲自或找第三方 AI 核对）` : '';
    return {
      id: 'acceptance',
      category: '你的自定义验收清单',
      status: 'PASS',
      statusLabel: '✅ 正常',
      whatHappened: `机械可核对的 ${check.passedCount} 项自定义要求全部满足${manualHint}。`,
      howToFix: '',
    };
  }
  const failedMessages = (Array.isArray(check.findings) ? check.findings : [])
    .slice(0, 5)
    .map((f) => f.message)
    .join('；');
  return {
    id: 'acceptance',
    category: '你的自定义验收清单',
    status: 'BLOCK',
    statusLabel: '🛑 已拦下',
    whatHappened: `有 ${check.failedCount} 项你定好的验收要求没达标：${failedMessages}。`,
    howToFix: '让 AI 按你定好的验收清单逐条补齐，不允许它改你的验收清单来凑通过。',
  };
}

function buildMemoryGuardCard(check) {
  if (!check || check.status === 'PASS') return null;
  const msgs = (Array.isArray(check.findings) ? check.findings : []).map((f) => f.message).join('；');
  return {
    id: 'memory-guard',
    category: '规则文件有没有过长被截断',
    status: check.status,
    statusLabel: `${statusMeta(check.status).icon} ${statusMeta(check.status).label}`,
    whatHappened: msgs || '规则文件偏长，AI 读取时可能会漏掉后半段。',
    howToFix: '精简规则文件，把核心红线写在最前面。',
  };
}

function buildChangeFootprintLines(footprint) {
  if (!footprint || typeof footprint !== 'object') return [];
  if (footprint.available === false) {
    return [footprint.reason || '非 Git 仓库或 git 不可用，已跳过变更版图统计'];
  }
  const cats = footprint.categories || {};
  const src = cats.source || { count: 0, topDirs: [] };
  const tests = cats.tests || { count: 0 };
  const cfg = cats.configAndDeps || { count: 0, files: [] };
  const rules = cats.rulesAndContracts || { count: 0, files: [] };
  const formatSample = (files) => {
    const list = Array.isArray(files) ? files : [];
    if (list.length === 0) return '';
    return `：${list.slice(0, 4).join('、')}${list.length > 4 ? ' 等' : ''}`;
  };
  return [
    `业务/源码文件：${src.count} 个${Array.isArray(src.topDirs) && src.topDirs.length > 0 ? `（涉及：${src.topDirs.join('、')}）` : ''}`,
    `测试文件：${tests.count > 0 ? `有变动（${tests.count} 个）` : '无变动（0 个）'}`,
    `配置与依赖文件：${cfg.count > 0 ? `有变动（${cfg.count} 个${formatSample(cfg.files)}）` : '无变动（0 个）'}`,
    `规则与契约文件：${rules.count > 0 ? `有变动（${rules.count} 个${formatSample(rules.files)}）` : '无变动（0 个）'}`,
  ];
}

/**
 * 基于 gate-verify 结构化报告生成面向外行的大白话监工报告。
 * @param {object} gateReport
 */
export function buildPlainReport(gateReport = {}) {
  const verdict = gateReport.verdict || 'PASS';
  const checks = gateReport.checks || {};
  const cards = [
    buildFileIntegrityCard(checks.fileIntegrity),
    buildAntiFakeGreenCard(checks.antiFakeGreen),
    buildSecretsCard(checks.secrets),
    buildAcceptanceCard(checks.acceptance),
    buildPhraseCard(checks.phraseLinter),
    buildWaiversCard(checks.waivers),
    buildMemoryGuardCard(checks.memoryGuard),
  ].filter(Boolean);

  const blockedCards = cards.filter((c) => c.status === 'BLOCK');
  const warnedCards = cards.filter((c) => c.status === 'WARN');
  const manualChecklist =
    checks.acceptance && Array.isArray(checks.acceptance.manualItems) ? checks.acceptance.manualItems : [];

  const totalCheckedFiles =
    (gateReport.evidenceMeta && typeof gateReport.evidenceMeta.文件数 === 'number'
      ? gateReport.evidenceMeta.文件数
      : 0) +
    (checks.antiFakeGreen && typeof checks.antiFakeGreen.filesChecked === 'number'
      ? checks.antiFakeGreen.filesChecked
      : 0);
  const acceptanceConfigured = Boolean(checks.acceptance && checks.acceptance.configured);
  const fileIntegrityUnverified = Boolean(checks.fileIntegrity && checks.fileIntegrity.status === 'UNVERIFIED');
  const hasUnverifiedScope = fileIntegrityUnverified || totalCheckedFiles === 0;

  let headline = '✅ 监工验收通过：可以放心收工';
  let verdictLabel = '通过';
  if (verdict === 'BLOCK') {
    headline = `🛑 监工拦下：还没做完，不能算通过（${blockedCards.length || (gateReport.blockingReasons || []).length} 项硬问题）`;
    verdictLabel = '已拦下';
  } else if (verdict === 'WARN') {
    headline = `⚠️ 基本通过，但有 ${warnedCards.length || (gateReport.warnings || []).length} 条提醒需要你扫一眼`;
    verdictLabel = '有提醒';
  } else if (hasUnverifiedScope) {
    headline = '⚠️ 基础检查未发现阻断，但部分项未核验（请看详情）';
    verdictLabel = '部分未核验';
  }

  const overrideCount =
    gateReport.humanOverrides && typeof gateReport.humanOverrides.count === 'number'
      ? gateReport.humanOverrides.count
      : 0;
  const humanOverrideNote =
    overrideCount > 0
      ? `留痕提示：历史累计有 ${overrideCount} 次由你亲自点“允许一次”修改受保护规则的记录（已记入 ${gateReport.humanOverrides.auditLogPath || '.dsh/audit.jsonl'}）。`
      : '';

  let summary = '这次检查里，AI 没有偷删测试、没有偷改规则文件，也没有发现明文密钥泄漏。';
  if (verdict === 'BLOCK') {
    const first = blockedCards[0] ? blockedCards[0].whatHappened : (gateReport.plainReasons && gateReport.plainReasons[0]) || '存在必须先修好的问题。';
    summary = `虽然 AI 可能说自己做完了，但监工查出了硬问题：${first}`;
  } else if (verdict === 'WARN') {
    const first = warnedCards[0] ? warnedCards[0].whatHappened : (gateReport.plainReasons && gateReport.plainReasons[0]) || '有轻微告警项。';
    summary = `没有踩红线，但有几点值得你确认一下：${first}`;
  } else if (totalCheckedFiles === 0 && !acceptanceConfigured) {
    summary = '本次未命中阻断项，但改动文件数与扫描文件数均为 0 且未配置自定义验收清单，仅完成了基础基线校验（未核验运行期规则篡改）。';
  } else if (fileIntegrityUnverified) {
    summary = '本次检查未发现阻断问题；注意离线模式未连接会话启动快照，运行期规则文件是否被改需在 DSH 插件内确认。';
  }

  let copyToAiPrompt = '';
  if (verdict === 'BLOCK') {
    const issues = blockedCards.length > 0
      ? blockedCards.map((c, idx) => `${idx + 1}. 【${c.category}】${c.whatHappened}${c.howToFix ? ` 处理要求：${c.howToFix}` : ''}`)
      : (gateReport.blockingReasons || []).map((r, idx) => `${idx + 1}. ${r}`);
    copyToAiPrompt = [
      '监工复核没通过，请先按下面清单把问题真正修好，再告诉我完成：',
      ...issues,
      '硬要求：修完后重新跑验证；不许删测试、不许跳过测试，也不许修改门禁配置或验收清单来凑通过。',
    ].join('\n');
  } else if (verdict === 'WARN') {
    const notes = warnedCards.length > 0
      ? warnedCards.map((c, idx) => `${idx + 1}. 【${c.category}】${c.whatHappened}`)
      : (gateReport.warnings || []).map((w, idx) => `${idx + 1}. ${w}`);
    copyToAiPrompt = [
      '监工复核基本通过，但有以下提醒项请你核对并补齐：',
      ...notes,
    ].join('\n');
  }

  const changeFootprintLines = buildChangeFootprintLines(gateReport.changeFootprint);

  return {
    verdict,
    verdictLabel,
    headline,
    summary,
    changeFootprintLines,
    humanOverrideNote,
    items: cards,
    manualChecklist,
    copyToAiPrompt,
  };
}

/**
 * 将大白话监工报告渲染为适合终端或对话框阅读的 Markdown 文本。
 * @param {object} gateReport
 * @returns {string}
 */
export function formatPlainReportMarkdown(gateReport = {}) {
  const plain = gateReport.plainReport || buildPlainReport(gateReport);
  const lines = [
    plain.headline,
    '',
    plain.summary,
  ];

  if (Array.isArray(plain.changeFootprintLines) && plain.changeFootprintLines.length > 0) {
    lines.push('', '【变更版图】', ...plain.changeFootprintLines);
  }

  if (plain.humanOverrideNote) {
    lines.push('', plain.humanOverrideNote);
  }

  if (Array.isArray(plain.items) && plain.items.length > 0) {
    lines.push('', '【逐项体检】');
    for (const item of plain.items) {
      lines.push(`- ${item.statusLabel} ${item.category}：${item.whatHappened}`);
      if (item.howToFix) {
        lines.push(`  建议动作：${item.howToFix}`);
      }
    }
  }

  if (Array.isArray(plain.manualChecklist) && plain.manualChecklist.length > 0) {
    lines.push('', '【还需你亲自或找第三方 AI 核对的条目】');
    for (const m of plain.manualChecklist) {
      lines.push(`- [ ] ${m.title}`);
    }
  }

  if (plain.copyToAiPrompt) {
    lines.push('', '【可直接复制发给干活 AI 的话】', plain.copyToAiPrompt);
  }

  return lines.join('\n');
}
