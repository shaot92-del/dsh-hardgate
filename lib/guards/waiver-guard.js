// LR-06：豁免台账闭环与防跨版本静默继承校验器（0 Token）。

import fs from 'node:fs';
import path from 'node:path';

/**
 * 校验豁免台账数组。
 * 每条豁免需包含：id, rule, owner, reason, expiresAt (ISO 日期/时间), version（若开启防跨版本继承）。
 * @param {unknown} rawLedger
 * @param {{ now?: Date, currentVersion?: string, forbidSilentCarryOver?: boolean }} [opts]
 * @returns {{ status: 'PASS'|'BLOCK', total: number, active: number, violations: Array<{ ruleId: string, waiverId: string, code: string, message: string }> }}
 */
export function evaluateWaivers(rawLedger, opts = {}) {
  const now = opts.now instanceof Date ? opts.now : new Date();
  const currentVersion = String(opts.currentVersion || '').trim();
  const forbidSilentCarryOver = opts.forbidSilentCarryOver !== false;

  const list = Array.isArray(rawLedger)
    ? rawLedger
    : (rawLedger && Array.isArray(rawLedger.waivers) ? rawLedger.waivers : null);

  if (!list) {
    return {
      status: 'BLOCK',
      total: 0,
      active: 0,
      violations: [
        {
          ruleId: 'LR-06',
          waiverId: '<ledger>',
          code: 'INVALID_FORMAT',
          message: 'waivers.json 必须为数组或包含 waivers 数组的对象。',
        },
      ],
    };
  }

  const violations = [];
  let active = 0;

  for (let i = 0; i < list.length; i++) {
    const w = list[i];
    const wid = String((w && w.id) || `waiver#${i + 1}`);
    if (!w || typeof w !== 'object') {
      violations.push({
        ruleId: 'LR-06',
        waiverId: wid,
        code: 'INVALID_ENTRY',
        message: `豁免项 ${wid} 格式非法（必须为对象）。`,
      });
      continue;
    }

    if (w.status === 'closed' || w.status === 'revoked') {
      continue;
    }
    active++;

    if (!w.rule || typeof w.rule !== 'string' || !w.rule.trim()) {
      violations.push({
        ruleId: 'LR-06',
        waiverId: wid,
        code: 'MISSING_RULE',
        message: `豁免项 ${wid} 缺少目标门禁编号（rule）。`,
      });
    }

    if (!w.owner || typeof w.owner !== 'string' || !w.owner.trim()) {
      violations.push({
        ruleId: 'LR-06',
        waiverId: wid,
        code: 'MISSING_OWNER',
        message: `豁免项 ${wid} 缺少责任人（owner）。`,
      });
    }

    if (!w.reason || typeof w.reason !== 'string' || !w.reason.trim()) {
      violations.push({
        ruleId: 'LR-06',
        waiverId: wid,
        code: 'MISSING_REASON',
        message: `豁免项 ${wid} 缺少豁免理由（reason）。`,
      });
    }

    if (!w.expiresAt || typeof w.expiresAt !== 'string') {
      violations.push({
        ruleId: 'LR-06',
        waiverId: wid,
        code: 'MISSING_EXPIRY',
        message: `豁免项 ${wid} 未设置到期时间（expiresAt），禁止永久豁免。`,
      });
    } else {
      const exp = new Date(w.expiresAt);
      if (Number.isNaN(exp.getTime())) {
        violations.push({
          ruleId: 'LR-06',
          waiverId: wid,
          code: 'INVALID_EXPIRY',
          message: `豁免项 ${wid} 的 expiresAt "${w.expiresAt}" 不是合法时间格式。`,
        });
      } else if (exp.getTime() <= now.getTime()) {
        violations.push({
          ruleId: 'LR-06',
          waiverId: wid,
          code: 'EXPIRED',
          message: `豁免项 ${wid} 已于 ${w.expiresAt} 过期，必须修复根因或重新审批。`,
        });
      }
    }

    if (forbidSilentCarryOver && currentVersion) {
      const waiverVer = String(w.version || '').trim();
      if (!waiverVer) {
        violations.push({
          ruleId: 'LR-06',
          waiverId: wid,
          code: 'MISSING_VERSION',
          message: `豁免项 ${wid} 未绑定版本号（version），无法防止跨版本静默继承。`,
        });
      } else if (waiverVer !== currentVersion) {
        violations.push({
          ruleId: 'LR-06',
          waiverId: wid,
          code: 'VERSION_CARRY_OVER',
          message: `豁免项 ${wid} 绑定版本为 ${waiverVer}，与当前项目版本 ${currentVersion} 不一致（禁止跨版本静默继承）。`,
        });
      }
    }
  }

  return {
    status: violations.length > 0 ? 'BLOCK' : 'PASS',
    total: list.length,
    active,
    violations,
  };
}

/**
 * 从项目磁盘加载并校验 waivers.json。
 * @param {string} projectRoot
 * @param {object} waiversConfig
 * @param {{ currentVersion?: string, now?: Date }} [opts]
 */
export function checkWaiverLedger(projectRoot, waiversConfig = {}, opts = {}) {
  const root = path.resolve(projectRoot);
  const ledgerRel = waiversConfig.ledgerPath || 'docs/waivers.json';
  const ledgerAbs = path.resolve(root, ledgerRel);

  if (!fs.existsSync(ledgerAbs)) {
    if (waiversConfig.requireLedgerFile) {
      return {
        status: 'BLOCK',
        ledgerPath: ledgerRel,
        exists: false,
        total: 0,
        active: 0,
        violations: [
          {
            ruleId: 'LR-06',
            waiverId: '<ledger>',
            code: 'LEDGER_MISSING',
            message: `配置要求存在豁免台账 ${ledgerRel}，但文件缺失。`,
          },
        ],
      };
    }
    return {
      status: 'PASS',
      ledgerPath: ledgerRel,
      exists: false,
      total: 0,
      active: 0,
      violations: [],
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(ledgerAbs, 'utf8'));
  } catch (err) {
    return {
      status: 'BLOCK',
      ledgerPath: ledgerRel,
      exists: true,
      total: 0,
      active: 0,
      violations: [
        {
          ruleId: 'LR-06',
          waiverId: '<ledger>',
          code: 'PARSE_ERROR',
          message: `豁免台账 ${ledgerRel} JSON 解析失败：${err.message}`,
        },
      ],
    };
  }

  const res = evaluateWaivers(parsed, {
    now: opts.now,
    currentVersion: opts.currentVersion,
    forbidSilentCarryOver: waiversConfig.forbidSilentCarryOver,
  });
  return {
    ...res,
    ledgerPath: ledgerRel,
    exists: true,
  };
}
