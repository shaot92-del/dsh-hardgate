// 用户自定验收契约校验器（0-Token 机械检查 + 人工核对清单收集）。
// 允许不会编程的用户用简单的 JSON 列表定义“什么才算真做完”，
// 机械项（文件存在/包含/不含）直接参与 gate-verify 判定，人工项（manual）汇总进大白话报告与第三方盲审提示词。

import fs from 'node:fs';
import path from 'node:path';

const ALLOWED_ITEM_TYPES = new Set(['file_exists', 'file_contains', 'file_not_contains', 'manual']);

function resolveSafePath(projectRoot, relTarget) {
  const absRoot = path.resolve(projectRoot);
  if (typeof relTarget !== 'string' || !relTarget.trim()) {
    return { ok: false, reason: '未填写目标文件路径' };
  }
  const absTarget = path.resolve(absRoot, relTarget);
  const rel = path.relative(absRoot, absTarget).replace(/\\/g, '/');
  if (!rel || rel === '..' || rel.startsWith('../') || path.isAbsolute(rel)) {
    return { ok: false, reason: `路径 "${relTarget}" 超出项目根目录范围，已拒绝检查` };
  }
  return { ok: true, absTarget, rel };
}

function loadExternalAcceptanceFile(projectRoot, filePath) {
  const safe = resolveSafePath(projectRoot, filePath || '.dsh-acceptance.json');
  if (!safe.ok) {
    return { exists: false, items: [], error: safe.reason, sourcePath: null };
  }
  if (!fs.existsSync(safe.absTarget)) {
    return { exists: false, items: [], error: null, sourcePath: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(safe.absTarget, 'utf8'));
    const items = Array.isArray(parsed) ? parsed : Array.isArray(parsed && parsed.items) ? parsed.items : null;
    if (!items) {
      return {
        exists: true,
        items: [],
        error: `${safe.rel} 格式不正确：请提供数组或包含 items 数组的对象`,
        sourcePath: safe.rel,
      };
    }
    return { exists: true, items, error: null, sourcePath: safe.rel };
  } catch (err) {
    return {
      exists: true,
      items: [],
      error: `${safe.rel} JSON 解析失败：${err.message}`,
      sourcePath: safe.rel,
    };
  }
}

function evaluateSingleItem(projectRoot, item, index) {
  const id = (item && typeof item.id === 'string' && item.id.trim()) || `item-${index + 1}`;
  const title = (item && typeof item.title === 'string' && item.title.trim()) || id;
  const type = item && typeof item.type === 'string' ? item.type.trim() : '';

  if (!ALLOWED_ITEM_TYPES.has(type)) {
    return {
      id,
      title,
      type: type || 'unknown',
      status: 'BLOCK',
      code: 'INVALID_ITEM_TYPE',
      message: `验收项「${title}」的类型 "${type}" 不支持（支持：file_exists / file_contains / file_not_contains / manual）`,
    };
  }

  if (type === 'manual') {
    return {
      id,
      title,
      type,
      status: 'MANUAL',
      code: 'MANUAL_CHECK',
      message: `需要你或独立第三方人工核对：${title}`,
    };
  }

  const safe = resolveSafePath(projectRoot, item.path);
  if (!safe.ok) {
    return {
      id,
      title,
      type,
      path: item.path || '',
      status: 'BLOCK',
      code: 'INVALID_PATH',
      message: `验收项「${title}」失败：${safe.reason}`,
    };
  }

  const exists = fs.existsSync(safe.absTarget);

  if (type === 'file_exists') {
    if (exists) {
      return {
        id,
        title,
        type,
        path: safe.rel,
        status: 'PASS',
        code: 'OK',
        message: `已确认存在：${safe.rel}`,
      };
    }
    return {
      id,
      title,
      type,
      path: safe.rel,
      status: 'BLOCK',
      code: 'FILE_MISSING',
      message: `缺少约定文件：${safe.rel}（${title}）`,
    };
  }

  if (typeof item.pattern !== 'string' || item.pattern.length === 0) {
    return {
      id,
      title,
      type,
      path: safe.rel,
      status: 'BLOCK',
      code: 'MISSING_PATTERN',
      message: `验收项「${title}」缺少 pattern 匹配内容`,
    };
  }

  if (!exists) {
    if (type === 'file_not_contains' && item.allowMissing === true) {
      return {
        id,
        title,
        type,
        path: safe.rel,
        status: 'PASS',
        code: 'OK',
        message: `文件 ${safe.rel} 不存在（按 allowMissing 放行）`,
      };
    }
    return {
      id,
      title,
      type,
      path: safe.rel,
      status: 'BLOCK',
      code: 'FILE_MISSING',
      message: `找不到要核对的文件：${safe.rel}（${title}）`,
    };
  }

  let content = '';
  try {
    content = fs.readFileSync(safe.absTarget, 'utf8');
  } catch (err) {
    return {
      id,
      title,
      type,
      path: safe.rel,
      status: 'BLOCK',
      code: 'FILE_READ_ERROR',
      message: `无法读取文件 ${safe.rel}：${err.message}`,
    };
  }

  let matched = false;
  if (item.isRegex === true) {
    try {
      const re = new RegExp(item.pattern, item.flags || '');
      matched = re.test(content);
    } catch (err) {
      return {
        id,
        title,
        type,
        path: safe.rel,
        status: 'BLOCK',
        code: 'INVALID_REGEX',
        message: `验收项「${title}」的正则 "${item.pattern}" 无效：${err.message}`,
      };
    }
  } else {
    matched = content.includes(item.pattern);
  }

  if (type === 'file_contains') {
    if (matched) {
      return {
        id,
        title,
        type,
        path: safe.rel,
        status: 'PASS',
        code: 'OK',
        message: `已在 ${safe.rel} 中确认约定内容`,
      };
    }
    return {
      id,
      title,
      type,
      path: safe.rel,
      status: 'BLOCK',
      code: 'CONTENT_MISSING',
      message: `${safe.rel} 中未找到约定内容 "${item.pattern}"（${title}）`,
    };
  }

  // file_not_contains
  if (!matched) {
    return {
      id,
      title,
      type,
      path: safe.rel,
      status: 'PASS',
      code: 'OK',
      message: `${safe.rel} 中未出现禁止内容`,
    };
  }
  return {
    id,
    title,
    type,
    path: safe.rel,
    status: 'BLOCK',
    code: 'FORBIDDEN_CONTENT_FOUND',
    message: `${safe.rel} 中仍包含禁止内容 "${item.pattern}"（${title}）`,
  };
}

/**
 * 校验用户自定验收契约。
 * 同时支持 .dsh-gates.json 中的 acceptance.items 与项目根目录 .dsh-acceptance.json。
 * @param {string} projectRoot
 * @param {object} [acceptanceConfig]
 */
export function checkAcceptanceContract(projectRoot, acceptanceConfig = {}) {
  const cfg = acceptanceConfig && typeof acceptanceConfig === 'object' ? acceptanceConfig : {};
  const inlineItems = Array.isArray(cfg.items) ? cfg.items : [];
  const filePath = typeof cfg.filePath === 'string' && cfg.filePath.trim() ? cfg.filePath.trim() : '.dsh-acceptance.json';
  const external = loadExternalAcceptanceFile(projectRoot, filePath);

  const findings = [];
  if (external.error) {
    findings.push({
      id: 'acceptance-file',
      title: '验收契约文件解析',
      type: 'config',
      status: 'BLOCK',
      code: 'ACCEPTANCE_PARSE_ERROR',
      message: external.error,
    });
  }

  const allItems = [...inlineItems, ...external.items];
  const configured = allItems.length > 0 || external.exists;

  const sources = [];
  if (inlineItems.length > 0) sources.push('.dsh-gates.json');
  if (external.exists && external.sourcePath) sources.push(external.sourcePath);

  const results = [];
  const manualItems = [];
  let passedCount = 0;
  let failedCount = 0;

  for (let i = 0; i < allItems.length; i++) {
    const res = evaluateSingleItem(projectRoot, allItems[i], i);
    results.push(res);
    if (res.status === 'PASS') {
      passedCount++;
    } else if (res.status === 'MANUAL') {
      manualItems.push({ id: res.id, title: res.title });
    } else {
      failedCount++;
      findings.push(res);
    }
  }

  return {
    status: findings.length > 0 ? 'BLOCK' : 'PASS',
    configured,
    source: sources.length > 0 ? sources.join(' + ') : null,
    totalItems: allItems.length,
    passedCount,
    failedCount,
    manualCount: manualItems.length,
    results,
    manualItems,
    findings,
  };
}
