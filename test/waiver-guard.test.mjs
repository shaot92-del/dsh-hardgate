import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkWaiverLedger, evaluateWaivers } from '../lib/guards/waiver-guard.js';

describe('waiver-guard (LR-06)', () => {
  const fixedNow = new Date('2026-12-20T00:00:00Z');

  it('有效且绑定当前版本的豁免项通过校验', () => {
    const res = evaluateWaivers(
      [
        {
          id: 'W-001',
          rule: 'LR-05',
          owner: 'alice',
          reason: '测试环境脱敏样本临时放行',
          version: '2.10.3',
          expiresAt: '2026-12-31T23:59:59Z',
        },
      ],
      { now: fixedNow, currentVersion: '2.10.3', forbidSilentCarryOver: true },
    );
    assert.equal(res.status, 'PASS');
    assert.equal(res.active, 1);
  });

  it('拦截过期、缺责任人、跨版本静默继承的豁免项', () => {
    const res = evaluateWaivers(
      [
        {
          id: 'W-EXPIRED',
          rule: 'LR-05',
          owner: 'bob',
          reason: 'old',
          version: '2.10.3',
          expiresAt: '2026-12-01T00:00:00Z',
        },
        {
          id: 'W-CARRY',
          rule: 'LR-07',
          owner: '',
          reason: 'legacy',
          version: '2.10.2',
          expiresAt: '2027-01-01T00:00:00Z',
        },
      ],
      { now: fixedNow, currentVersion: '2.10.3', forbidSilentCarryOver: true },
    );
    assert.equal(res.status, 'BLOCK');
    const codes = res.violations.map((v) => v.code);
    assert.ok(codes.includes('EXPIRED'));
    assert.ok(codes.includes('MISSING_OWNER'));
    assert.ok(codes.includes('VERSION_CARRY_OVER'));
  });

  it('已关闭（closed）的旧版本豁免不阻断', () => {
    const res = evaluateWaivers(
      [
        {
          id: 'W-CLOSED',
          rule: 'LR-05',
          owner: 'alice',
          reason: '已修复',
          version: '2.9.0',
          expiresAt: '2026-01-01T00:00:00Z',
          status: 'closed',
        },
      ],
      { now: fixedNow, currentVersion: '2.10.3', forbidSilentCarryOver: true },
    );
    assert.equal(res.status, 'PASS');
    assert.equal(res.active, 0);
  });

  it('磁盘台账文件缺失时按 requireLedgerFile 决定 PASS 或 BLOCK', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-waiver-'));
    try {
      const r1 = checkWaiverLedger(dir, { ledgerPath: 'docs/waivers.json', requireLedgerFile: false });
      assert.equal(r1.status, 'PASS');
      const r2 = checkWaiverLedger(dir, { ledgerPath: 'docs/waivers.json', requireLedgerFile: true });
      assert.equal(r2.status, 'BLOCK');
      assert.equal(r2.violations[0].code, 'LEDGER_MISSING');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
