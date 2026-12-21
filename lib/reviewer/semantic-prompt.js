// Phase 3：无状态只读语义终审子代理 Prompt 构造器（LR-02 / LR-03 + 外行大白话第三方盲审模式）。
// 设计红线：仅在机械门禁（gate-verify）未 BLOCK 时才允许进入语义终审，
// 且审验子代理必须与 Lead 历史上下文完全隔离，禁止直接采信自报结论。

/**
 * 构造无状态只读审验子代理的隔离指令（同时输出工程版 prompt 与外行大白话版 plainPrompt）。
 * @param {{
 *   projectName?: string,
 *   targetVersion?: string,
 *   gateReport?: {
 *     verdict?: string,
 *     checkedAt?: string,
 *     blockingReasons?: string[],
 *     plainVerdict?: string,
 *     checks?: { acceptance?: { manualItems?: Array<{ id: string, title: string }> } },
 *   },
 *   checklist?: string[],
 *   evidencePaths?: string[],
 *   externalAuditDiffPath?: string,
 *   audience?: 'dev'|'plain',
 * }} [params]
 * @returns {{ ready: boolean, reason?: string, prompt?: string, plainPrompt?: string }}
 */
export function buildSemanticReviewPrompt(params = {}) {
  const report = params.gateReport;
  if (report && report.verdict === 'BLOCK') {
    return {
      ready: false,
      reason: `机械门禁当前为 BLOCK（${(report.blockingReasons || []).join('；')}），禁止跳过机械层进入语义终审。`,
    };
  }

  const projectName = params.projectName || '目标项目';
  const targetVersion = params.targetVersion || '未指定版本';
  const checklist =
    Array.isArray(params.checklist) && params.checklist.length > 0
      ? params.checklist
      : ['LR-02-UI-UX', 'LR-02-README-USER-LANG', 'LR-03-EXTERNAL-AUDIT'];
  const evidencePaths = Array.isArray(params.evidencePaths) ? params.evidencePaths : [];
  const manualItems =
    report &&
    report.checks &&
    report.checks.acceptance &&
    Array.isArray(report.checks.acceptance.manualItems)
      ? report.checks.acceptance.manualItems
      : [];

  const sections = [
    `# 无状态只读语义终审任务（${projectName} ${targetVersion}）`,
    '',
    '## 身份与隔离红线',
    '- 你是独立、无状态、**严格只读**的终审子代理，与主控（Lead）历史对话完全隔离。',
    '- **禁止修改任何源码、配置文件或提交 git**；仅允许读取文件、检查产物与输出审验结论。',
    '- **禁止采信自报数字或口头保证**：每一条 PASS/FAIL 结论都必须附带直接查验到的文件路径、行号或实跑证据。',
    '- 若发现未验证项，必须显式写入“未验证边界”，严禁使用“全仓清零/全部通过”等无要素绝对词（LR-04）。',
    '',
    '## 本次审验清单',
  ];

  if (checklist.includes('LR-02-README-USER-LANG')) {
    sections.push(
      '1. **[LR-02 README 与用户语言]**：核对 `README.md` 是否面向真实用户（安装步骤、使用场景、常见问题），是否混入内部门禁术语或开发黑话；检查版本号与功能描述是否和源码一致。',
    );
  }
  if (checklist.includes('LR-02-UI-UX')) {
    sections.push(
      '2. **[LR-02 UI/UX 与无障碍体验]**：检查是否存在真实 GUI/多视口截图或交互验证证据，而非仅以无头 DOM 单测全绿代替产品体验验收；核对关键架构/ADR 文档是否随改动同步更新。',
    );
  }
  if (checklist.includes('LR-03-EXTERNAL-AUDIT')) {
    sections.push(
      '3. **[LR-03 外审副本实质复核]**：若本次包含外部 AI 审查副本，核对是否附带真实 diff 与实跑日志，判断其提出的修复是否治本（而非只抠格式或改宽测试断言），并确认己方已独立复跑验证。',
    );
  }

  if (manualItems.length > 0) {
    sections.push('', '## 用户自定人工验收清单', ...manualItems.map((m, idx) => `${idx + 1}. ${m.title}`));
  }

  if (evidencePaths.length > 0) {
    sections.push('', '## 待核验材料路径', ...evidencePaths.map((p) => `- ${p}`));
  }
  if (params.externalAuditDiffPath) {
    sections.push('', `## 外审副本 Diff 路径`, `- ${params.externalAuditDiffPath}`);
  }

  sections.push(
    '',
    '## 输出格式要求',
    '- 顶部给出明确结论：`PASS` / `BLOCK`（附阻断项列表，按 P0/P1/P2 分级）。',
    '- 末尾必须单列“已验证证据索引”与“未验证边界”。',
  );

  // 面向不会编程用户的独立第三方大白话盲审提示词（可直接复制到另一款 AI 对话框）
  const plainLines = [
    `请你扮演「独立第三方监工」，帮我复核项目「${projectName}」（版本：${targetVersion}）是不是真的做完了。`,
    '',
    '【你的工作规矩】',
    '1. 不要轻信前面干活 AI 的口头保证，只看实际文件、改动内容和真实运行结果。',
    '2. 只做检查和打分，不要直接替我改代码。',
    '3. 全程用不会编程的人也能听懂的大白话汇报，不要堆砌专业黑话。',
    '4. 没亲眼核对过的地方，必须如实写“我没查到/没法确认”，不能含糊说“都没问题”。',
  ];

  if (report && report.plainVerdict) {
    plainLines.push('', `【机械监工前置结论】`, `- ${report.plainVerdict}`);
  }

  plainLines.push('', '【请逐条核对以下几件事】');
  if (manualItems.length > 0) {
    manualItems.forEach((m, idx) => {
      plainLines.push(`${idx + 1}. ${m.title}`);
    });
  } else {
    plainLines.push(
      '1. 给普通人看的说明文档（如 README）是否写清楚了怎么用，和实际功能对得上吗？',
      '2. 如果这次改了界面或按钮，有没有真实的界面截图或运行验证，而不是只靠“代码自测通过”？',
      '3. 有没有偷工减料、留着半成品占位符、或者为了过关而把问题藏起来的地方？',
    );
  }

  if (evidencePaths.length > 0) {
    plainLines.push('', '【重点要看的文件/材料】', ...evidencePaths.map((p) => `- ${p}`));
  }
  if (params.externalAuditDiffPath) {
    plainLines.push('', '【改动清单路径】', `- ${params.externalAuditDiffPath}`);
  }

  plainLines.push(
    '',
    '【请按这个格式回复我】',
    '- 第一行只写结论：「可以放行」或「打回重做」。',
    '- 逐条说明每一项核对结果（附你看到的真实依据）。',
    '- 如果要打回重做，最后顺手给我写一段“可以直接复制发给干活 AI 的返工指令”。',
  );

  const devPrompt = sections.join('\n');
  const plainPrompt = plainLines.join('\n');

  return {
    ready: true,
    prompt: params.audience === 'plain' ? plainPrompt : devPrompt,
    plainPrompt,
  };
}
