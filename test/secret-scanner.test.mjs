import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_CONFIG } from '../lib/loader/config-loader.js';
import {
  redactSecret,
  resolveSecretFindingsStatus,
  scanDirectoriesForSecrets,
  scanTextForSecrets,
} from '../lib/guards/secret-scanner.js';

describe('secret-scanner (LR-05)', () => {
  it('命中密钥、channelSecrets、内网 IP 与个人路径（含正反斜杠与带下划线 sk-），且输出严格打码防二次泄密', () => {
    const fakeKey = 'sk-proj_LiveSecretToken000000123456';
    const text = [
      `apiKey = "${fakeKey}"`,
      'channelSecrets: { "discord": "abc" }',
      'host = 192.168.1.55',
      'path = C:\\Users\\AliceDev\\secret.json',
      'posixWinPath = C:/Users/BobDev/notes.txt',
    ].join('\n');

    const findings = scanTextForSecrets(text, DEFAULT_CONFIG.secrets, { fileLabel: 'evidence.log' });
    assert.ok(findings.length >= 5);
    // 确保返回结果中绝不出现明文密钥（即使含 000000 也不会被误跳过）
    const serialized = JSON.stringify(findings);
    assert.equal(serialized.includes(fakeKey), false);
    assert.equal(redactSecret(fakeKey), 'sk-p***56');
  });

  it('凭据命中默认 BLOCK，仅个人路径或内网 IP 默认 WARN（降低误报）', () => {
    const nonCredOnly = scanTextForSecrets('host=192.168.1.20\npath=C:/Users/Alice/app.log', DEFAULT_CONFIG.secrets);
    const nonCredSummary = resolveSecretFindingsStatus(nonCredOnly, DEFAULT_CONFIG.secrets);
    assert.equal(nonCredSummary.status, 'WARN');
    assert.equal(nonCredSummary.blockingCount, 0);
    assert.equal(nonCredSummary.warningCount, 2);

    const credHit = scanTextForSecrets('token=sk-proj_AbCdEfGhIjKlMnOpQrStUvWx', DEFAULT_CONFIG.secrets);
    const credSummary = resolveSecretFindingsStatus(credHit, DEFAULT_CONFIG.secrets);
    assert.equal(credSummary.status, 'BLOCK');
    assert.equal(credSummary.blockingCount, 1);
  });

  it('忽略带 example / placeholder / hardgate-ignore 标记的示例行', () => {
    const text = [
      'apiKey = "sk-ExamplePlaceholder12345678901234" // example',
      'token = "nt_123456789012" # hardgate-ignore',
    ].join('\n');
    const findings = scanTextForSecrets(text, DEFAULT_CONFIG.secrets);
    assert.equal(findings.length, 0);
  });

  it('递归扫描 release-evidence-* 通配目录并遵守 ignorePaths 与二进制跳过', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-sec-'));
    try {
      const evDir = path.join(dir, 'release-evidence-2.10.3');
      fs.mkdirSync(path.join(evDir, 'sub'), { recursive: true });
      fs.writeFileSync(path.join(evDir, 'sub', 'leak.txt'), 'Authorization: Bearer AbCdEfGhIjKlMnOpQrStUvWx');
      // 二进制文件应被跳过
      fs.writeFileSync(path.join(evDir, 'bin.dat'), Buffer.from([0x00, 0x01, 0x02, 0x73, 0x6b, 0x2d]));

      const res = scanDirectoriesForSecrets(dir, DEFAULT_CONFIG.secrets);
      assert.equal(res.status, 'BLOCK');
      assert.equal(res.scannedFiles, 1);
      assert.equal(res.skippedFiles, 1);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, 'LR-05');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
