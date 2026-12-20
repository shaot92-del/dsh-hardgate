// Phase 3：无状态只读语义终审子代理 Prompt 构造器（LR-02 / LR-03）。
// 设计红线：仅在机械门禁（gate-verify）未 BLOCK 时才允许进入语义终审，
// 且审验子代理必须与 Lead 历史上下文完全隔离，禁止直接采信自报结论。

/**
 * 构造无状态只读审验子代理的隔离指令。
 * @param {{
 *   projectName?: string,
 *   targetVersion?: string,
 *   gateReport?: { verdict?: string, checkedAt?: string, blockingReasons?: string[] },
 *   checklist?: string[],
 *   evidencePaths?: string[],
 *   externalAuditDiffPath?: string,
 * }} [params]
 * @returns {{ ready: boolean, reason?: string, prompt?: string }}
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

  return {
    ready: true,
    prompt: sections.join('\n'),
  };
}
