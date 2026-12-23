// 内置 .dsh-acceptance.json 验收契约模板（面向不会编程的用户，零手写 JSON）。
// 支持三种常见项目类型：web（网页/前端）、plugin（开源插件/CLI）、doc（文档/内容项目）。

export const ACCEPTANCE_TEMPLATES = Object.freeze({
  web: {
    label: '网页 / 前端项目',
    description: '检查成品页面是否存在、无 TODO 占位符，并附带手机端排版人工核对项。',
    items: [
      { id: 'W1', title: '成品入口页面存在', type: 'file_exists', path: 'index.html' },
      { id: 'W2', title: '页面没有残留 TODO 占位符', type: 'file_not_contains', path: 'index.html', pattern: 'TODO' },
      { id: 'W3', title: '电脑与手机端打开排版不溢出', type: 'manual' },
      { id: 'W4', title: '主要按钮与页面跳转实际点过可用', type: 'manual' },
    ],
  },
  plugin: {
    label: '开源插件 / CLI 工具',
    description: '检查说明文档、入口清单与无占位符，并附带真机验证人工核对项。',
    items: [
      { id: 'P1', title: '说明文档 README.md 存在', type: 'file_exists', path: 'README.md' },
      { id: 'P2', title: '包清单 package.json 存在', type: 'file_exists', path: 'package.json' },
      { id: 'P3', title: 'README 没有残留 TODO 或待补充占位符', type: 'file_not_contains', path: 'README.md', pattern: 'TODO' },
      { id: 'P4', title: '新功能已在真实宿主或终端里手动跑过一遍', type: 'manual' },
    ],
  },
  doc: {
    label: '文档 / 内容交付项目',
    description: '检查主文档存在且没有草稿占位符，并附带可读性人工核对项。',
    items: [
      { id: 'D1', title: '说明或主文档 README.md 存在', type: 'file_exists', path: 'README.md' },
      { id: 'D2', title: '主文档不含 TBD 占位符', type: 'file_not_contains', path: 'README.md', pattern: 'TBD' },
      { id: 'D3', title: '不含个人隐私或未脱敏路径', type: 'manual' },
      { id: 'D4', title: '普通读者能看懂核心结论与操作步骤', type: 'manual' },
    ],
  },
});

export const ACCEPTANCE_TEMPLATE_NAMES = Object.freeze(Object.keys(ACCEPTANCE_TEMPLATES));

/**
 * 获取指定模板的深拷贝 JSON 内容。
 * @param {string} templateName
 * @returns {{ ok: true, name: string, label: string, description: string, payload: { items: Array<object> } } | { ok: false, error: string }}
 */
export function buildAcceptanceTemplate(templateName = 'plugin') {
  const key = String(templateName || 'plugin').trim().toLowerCase();
  const tpl = ACCEPTANCE_TEMPLATES[key];
  if (!tpl) {
    return {
      ok: false,
      error: `不支持的模板 "${templateName}"（可选：${ACCEPTANCE_TEMPLATE_NAMES.join(' / ')}）`,
    };
  }
  return {
    ok: true,
    name: key,
    label: tpl.label,
    description: tpl.description,
    payload: {
      items: tpl.items.map((item) => ({ ...item })),
    },
  };
}
