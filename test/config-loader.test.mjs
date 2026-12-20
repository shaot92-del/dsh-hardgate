import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadGateConfig, extractAgentsGateBlock, validateGateConfig } from '../lib/loader/config-loader.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cfg-'));
}

describe('config-loader', () => {
  it('优先读取 .dsh-gates.json 并与默认配置深度合并', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(dir, '.dsh-gates.json'),
        JSON.stringify({ mode: 'solo', secrets: { action: 'warn' } }),
      );
      fs.writeFileSync(
        path.join(dir, 'AGENTS.md'),
        '<!-- dsh-hardgate:start -->\n```json\n{"mode":"team"}\n```\n<!-- dsh-hardgate:end -->',
      );
      const res = loadGateConfig(dir);
      assert.equal(res.source, 'dsh-gates.json');
      assert.equal(res.errors.length, 0);
      assert.equal(res.config.mode, 'solo');
      assert.equal(res.config.secrets.action, 'warn');
      // 未覆盖的默认项应保留
      assert.ok(Array.isArray(res.config.secrets.patterns) && res.config.secrets.patterns.length > 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('无 .dsh-gates.json 时回退解析 AGENTS.md 标记区块', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(dir, 'AGENTS.md'),
        '# 项目规则\n<!-- dsh-hardgate:start -->\n```json\n{"mode":"team","projectVersion":"2.10.3"}\n```\n<!-- dsh-hardgate:end -->\n',
      );
      const res = loadGateConfig(dir);
      assert.equal(res.source, 'AGENTS.md');
      assert.equal(res.errors.length, 0);
      assert.equal(res.config.projectVersion, '2.10.3');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('支持 ```json dsh-hardgate 围栏区块提取', () => {
    const md = '# Rules\n```json dsh-hardgate\n{"mode":"solo"}\n```\n';
    const ext = extractAgentsGateBlock(md);
    assert.equal(ext.found, true);
    assert.equal(JSON.parse(ext.jsonText).mode, 'solo');
  });

  it('两者皆无时回退内置默认配置并读取 package.json 版本', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.2.3' }));
      const res = loadGateConfig(dir);
      assert.equal(res.source, 'default');
      assert.equal(res.errors.length, 0);
      assert.equal(res.config.mode, 'team');
      assert.equal(res.config.projectVersion, '1.2.3');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('非法配置项或非法正则返回校验错误', () => {
    const errs = validateGateConfig({
      mode: 'invalid',
      unknownKey: 1,
      secrets: { patterns: ['[unclosed'] },
    });
    assert.ok(errs.length >= 3);
  });
});
