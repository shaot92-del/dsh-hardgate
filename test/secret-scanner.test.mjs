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
      assert.equal(res.skipDetails.length, 1);
      assert.equal(res.skipDetails[0].code, 'binary');
      assert.match(res.reason, /fail-closed/);
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, 'LR-05');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('无敏感命中的跳过场景也必须 fail-closed 返回 BLOCK：符号链接 / 超大文件 / 二进制', () => {
    const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-sec-skip-'));
    const dir = path.join(parent, 'project');
    const scanDir = path.join(dir, 'release-evidence-skip');
    fs.mkdirSync(scanDir, { recursive: true });
    try {
      const outside = path.join(parent, 'outside');
      fs.mkdirSync(outside, { recursive: true });
      fs.writeFileSync(path.join(outside, 'clean.txt'), 'nothing sensitive here\n');
      fs.symlinkSync(outside, path.join(scanDir, 'linked-dir'), process.platform === 'win32' ? 'junction' : 'dir');
      assert.equal(fs.lstatSync(path.join(scanDir, 'linked-dir')).isSymbolicLink(), true);

      const linkRes = scanDirectoriesForSecrets(dir, DEFAULT_CONFIG.secrets);
      assert.equal(linkRes.status, 'BLOCK');
      assert.equal(linkRes.findings.length, 0);
      assert.equal(linkRes.scannedFiles, 0);
      assert.equal(linkRes.skippedFiles, 1);
      assert.equal(linkRes.skipDetails[0].code, 'symbolic-link');
      assert.match(linkRes.skipDetails[0].path, /release-evidence-skip\/linked-dir$/);
      assert.match(linkRes.reason, /跳过 1 个/);
      assert.match(linkRes.reason, /fail-closed/);

      fs.unlinkSync(path.join(scanDir, 'linked-dir'));
      fs.writeFileSync(path.join(scanDir, 'huge.txt'), 'a'.repeat(DEFAULT_CONFIG.secrets.maxFileBytes + 16));
      const largeRes = scanDirectoriesForSecrets(dir, DEFAULT_CONFIG.secrets);
      assert.equal(largeRes.status, 'BLOCK');
      assert.equal(largeRes.findings.length, 0);
      assert.equal(largeRes.scannedFiles, 0);
      assert.equal(largeRes.skippedFiles, 1);
      assert.equal(largeRes.skipDetails[0].code, 'too-large');
      assert.match(largeRes.reason, /too-large×1/);

      fs.rmSync(path.join(scanDir, 'huge.txt'));
      fs.writeFileSync(path.join(scanDir, 'blob.bin'), Buffer.from([0x00, 0x01, 0x02, 0x03]));
      const binRes = scanDirectoriesForSecrets(dir, DEFAULT_CONFIG.secrets);
      assert.equal(binRes.status, 'BLOCK');
      assert.equal(binRes.findings.length, 0);
      assert.equal(binRes.scannedFiles, 0);
      assert.equal(binRes.skippedFiles, 1);
      assert.equal(binRes.skipDetails[0].code, 'binary');
    } finally {
      fs.rmSync(parent, { recursive: true, force: true });
    }
  });

  it('不可读文件与不可读目录的跳过同样计为 BLOCK，且保留已有凭据命中的打码 findings', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-sec-unreadable-'));
    try {
      const scanDir = path.join(dir, 'release-evidence-unreadable');
      fs.mkdirSync(scanDir);
      const fakeKey = 'sk-proj_LiveSecretToken000000123456';
      fs.writeFileSync(path.join(scanDir, 'leak.txt'), `apiKey = "${fakeKey}"\n`);
      fs.writeFileSync(path.join(scanDir, 'locked.txt'), 'clean content\n');
      fs.mkdirSync(path.join(scanDir, 'locked-dir'));
      fs.writeFileSync(path.join(scanDir, 'locked-dir', 'inside.txt'), 'clean\n');

      const originalReadFileSync = fs.readFileSync;
      const originalReaddirSync = fs.readdirSync;
      fs.readFileSync = function patchedReadFileSync(target, ...args) {
        if (String(target).endsWith('locked.txt')) {
          const err = new Error('EACCES: permission denied');
          err.code = 'EACCES';
          throw err;
        }
        return originalReadFileSync.call(this, target, ...args);
      };
      fs.readdirSync = function patchedReaddirSync(target, ...args) {
        if (String(target).endsWith('locked-dir')) {
          const err = new Error('EACCES: permission denied');
          err.code = 'EACCES';
          throw err;
        }
        return originalReaddirSync.call(this, target, ...args);
      };
      let res;
      try {
        res = scanDirectoriesForSecrets(dir, DEFAULT_CONFIG.secrets);
      } finally {
        fs.readFileSync = originalReadFileSync;
        fs.readdirSync = originalReaddirSync;
      }

      assert.equal(res.status, 'BLOCK');
      assert.equal(res.scannedFiles, 1);
      assert.equal(res.skippedFiles, 2);
      assert.deepEqual(
        res.skipDetails.map((item) => item.code).sort(),
        ['unreadable-directory', 'unreadable-file'],
      );
      assert.equal(res.findings.length, 1);
      assert.equal(res.blockingCount, 1);
      assert.equal(JSON.stringify(res).includes(fakeKey), false);
      assert.match(res.reason, /跳过 2 个/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('配置声明的 ignorePaths 是显式排除项，不计入 skippedFiles，不触发 fail-closed', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-sec-ignore-'));
    try {
      const evDir = path.join(dir, 'release-evidence-ok');
      fs.mkdirSync(path.join(evDir, 'test'), { recursive: true });
      fs.writeFileSync(path.join(evDir, 'clean.txt'), 'clean text\n');
      fs.writeFileSync(path.join(evDir, 'test', 'ignored.txt'), 'also clean\n');
      const res = scanDirectoriesForSecrets(dir, DEFAULT_CONFIG.secrets);
      assert.equal(res.status, 'PASS');
      assert.equal(res.scannedFiles, 1);
      assert.equal(res.skippedFiles, 0);
      assert.equal(res.ignoredFiles, 1);
      assert.deepEqual(res.skipDetails, []);
      assert.equal(res.reason, undefined);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
