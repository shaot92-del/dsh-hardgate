import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_CONFIG,
  loadGateConfig,
  migrateLegacyGateConfig,
  extractAgentsGateBlock,
  validateGateConfig,
} from '../lib/loader/config-loader.js';
import {
  DEFAULT_APPROVABLE_PATHS,
  DEFAULT_IMMUTABLE_PATHS,
  DEFAULT_PROTECTED_PATHS,
} from '../lib/guards/file-guard.js';
import { evaluateRoleAction } from '../lib/guards/role-guard.js';
import { lintReportText } from '../lib/guards/phrase-linter.js';

const SCHEMA = JSON.parse(
  fs.readFileSync(
    path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'schemas', 'gates.schema.json'),
    'utf8',
  ),
);
const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'dsh-hardgate.mjs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-cfg-'));
}

// 已发布 v0.2.0 的 init 原始默认配置文本（fileGuard 两个数组当时尚不含 package.json）。
function makeLegacyV020Config() {
  return {
    version: '1.0',
    mode: 'solo',
    projectVersion: '',
    roles: {
      lead: {
        denyTools: ['write', 'edit', 'apply_patch', 'sh_write', 'sh_run'],
        allowTools: [],
        denyCommands: ['npm test', 'npm run gate', 'npm run smoke', 'node --test', 'vitest', 'jest', 'pytest'],
        allowCommands: [],
      },
    },
    secrets: {
      enabled: true,
      scanDirs: ['release-evidence-*', 'logs', 'backups'],
      ignorePaths: ['.git', 'node_modules', 'test', 'schemas'],
      patterns: [
        'sk-[A-Za-z0-9_\\-]{20,}',
        'nt_[A-Za-z0-9_\\-]{10,}',
        'channelSecrets\\s*[:=]\\s*["\'{\\[]',
        'Authorization\\s*:\\s*Bearer\\s+[A-Za-z0-9._\\-]{12,}',
      ],
      checkPrivateIp: true,
      checkPersonalPaths: true,
      maxFileBytes: 1024 * 1024,
      action: 'block',
      nonCredentialAction: 'warn',
    },
    phraseLinter: {
      enabled: true,
      action: 'warn',
      scanFiles: [],
      ignoreCodeBlocks: true,
      absoluteClaims: {
        triggers: ['全仓清零', '零明文', '全部通过', '已彻底', '无残留'],
        requiredFields: ['对象范围', '文件数', '规则版本', '排除项', '检查时间', '证据路径'],
      },
      apologyCheck: {
        triggers: ['我的问题', '管理失职', '抱歉'],
        requiredFields: ['错误动作与时间', '影响范围', '补上的硬门禁', '验证结果'],
      },
    },
    waivers: {
      enabled: true,
      ledgerPath: 'docs/waivers.json',
      requireLedgerFile: false,
      forbidSilentCarryOver: true,
    },
    antiFakeGreen: {
      enabled: true,
      forbidTestAssertionRemoval: true,
      treatSkipAsFail: true,
      testFilePatterns: ['\\.test\\.[cm]?[jt]sx?$', '\\.spec\\.[cm]?[jt]sx?$', '(^|/)test/'],
    },
    fileGuard: {
      enabled: true,
      humanApproval: 'ask',
      protectedPaths: [
        '.dsh-gates.json',
        '.dsh-acceptance.json',
        'AGENTS.md',
        'docs/waivers.json',
        'cordis.patch.yml',
        '.git',
        '.dsh/audit.jsonl',
      ],
      approvablePaths: ['.dsh-gates.json', '.dsh-acceptance.json', 'AGENTS.md', 'docs/waivers.json'],
      immutablePaths: ['.git', 'cordis.patch.yml', '.dsh/audit.jsonl'],
    },
    acceptance: {
      enabled: true,
      filePath: '.dsh-acceptance.json',
      items: [],
    },
    memoryGuard: {
      enabled: true,
      files: ['AGENTS.md', '.dsh-gates.json', 'docs/waivers.json'],
      maxLines: 300,
      maxBytes: 32768,
      action: 'warn',
    },
    semanticReview: {
      enabled: true,
      checklist: ['LR-02-UI-UX', 'LR-02-README-USER-LANG', 'LR-03-EXTERNAL-AUDIT'],
    },
  };
}

function schemaErrors(schema, value, at = '$') {
  const errors = [];
  const matchesType = (type, v) => {
    if (type === 'object') return v !== null && typeof v === 'object' && !Array.isArray(v);
    if (type === 'array') return Array.isArray(v);
    if (type === 'integer') return Number.isInteger(v);
    if (type === 'number') return typeof v === 'number' && Number.isFinite(v);
    return typeof v === type;
  };
  if (schema.type && !matchesType(schema.type, value)) {
    return [`${at}: 期望类型 ${schema.type}，实际为 ${JSON.stringify(value)}`];
  }
  if (Object.hasOwn(schema, 'const') && JSON.stringify(value) !== JSON.stringify(schema.const)) {
    errors.push(`${at}: 必须等于 ${JSON.stringify(schema.const)}（实际 ${JSON.stringify(value)}）`);
  }
  if (Array.isArray(schema.enum) && !schema.enum.some((allowed) => JSON.stringify(allowed) === JSON.stringify(value))) {
    errors.push(`${at}: 必须属于 ${JSON.stringify(schema.enum)}（实际 ${JSON.stringify(value)}）`);
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) errors.push(`${at}: 不得小于 ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) errors.push(`${at}: 不得大于 ${schema.maximum}`);
  }
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of schema.required || []) {
      if (!Object.hasOwn(value, key)) errors.push(`${at}: 缺少必需属性 ${key}`);
    }
    for (const [key, child] of Object.entries(value)) {
      if (schema.properties && Object.hasOwn(schema.properties, key)) {
        errors.push(...schemaErrors(schema.properties[key], child, `${at}.${key}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${at}.${key}: 不允许的额外属性`);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        errors.push(...schemaErrors(schema.additionalProperties, child, `${at}.${key}`));
      }
    }
  }
  if (Array.isArray(value)) {
    if (schema.items && typeof schema.items === 'object') {
      value.forEach((item, index) => errors.push(...schemaErrors(schema.items, item, `${at}[${index}]`)));
    }
    for (const rule of schema.allOf || []) {
      if (rule.contains) {
        const ok = value.some((item) => schemaErrors(rule.contains, item, at).length === 0);
        if (!ok) errors.push(`${at}: 缺少必需项 ${JSON.stringify(rule.contains.const ?? rule.contains.enum)}`);
      } else {
        errors.push(...schemaErrors(rule, value, at));
      }
    }
  } else {
    for (const rule of schema.allOf || []) errors.push(...schemaErrors(rule, value, at));
  }
  return errors;
}

describe('config-loader', () => {
  it('优先读取 .dsh-gates.json 并与默认配置深度合并（合法收紧通过）', () => {
    const dir = makeTempDir();
    const customPattern = 'CUSTOM_SECRET_[A-Z]{8}';
    try {
      fs.writeFileSync(
        path.join(dir, '.dsh-gates.json'),
        JSON.stringify({
          mode: 'solo',
          secrets: {
            action: 'block',
            nonCredentialAction: 'block',
            patterns: [...DEFAULT_CONFIG.secrets.patterns, customPattern],
            ignorePaths: ['.git', 'node_modules', 'test'],
          },
          fileGuard: { humanApproval: 'deny' },
          memoryGuard: { maxLines: 200 },
        }),
      );
      fs.writeFileSync(
        path.join(dir, 'AGENTS.md'),
        '<!-- dsh-hardgate:start -->\n```json\n{"mode":"team"}\n```\n<!-- dsh-hardgate:end -->',
      );
      const res = loadGateConfig(dir);
      assert.equal(res.source, 'dsh-gates.json');
      assert.equal(res.errors.length, 0);
      assert.equal(res.config.mode, 'solo');
      assert.equal(res.config.secrets.action, 'block');
      assert.equal(res.config.secrets.nonCredentialAction, 'block');
      assert.equal(res.config.secrets.patterns.length, DEFAULT_CONFIG.secrets.patterns.length + 1);
      assert.equal(res.config.secrets.patterns.at(-1), customPattern);
      assert.deepEqual(res.config.secrets.ignorePaths, ['.git', 'node_modules', 'test']);
      assert.equal(res.config.fileGuard.humanApproval, 'deny');
      assert.equal(res.config.memoryGuard.maxLines, 200);
      assert.deepEqual(res.config.semanticReview.checklist, DEFAULT_CONFIG.semanticReview.checklist);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('拒绝任何削弱内置安全基线的配置，并回落到安全内置默认（不采用被拒配置）', () => {
    const S = DEFAULT_CONFIG.secrets;
    const F = DEFAULT_CONFIG.fileGuard;
    const A = DEFAULT_CONFIG.antiFakeGreen;
    const M = DEFAULT_CONFIG.memoryGuard;
    const R = DEFAULT_CONFIG.semanticReview;
    const L = DEFAULT_CONFIG.roles.lead;
    const P = DEFAULT_CONFIG.phraseLinter;
    const weakCases = [
      ['secrets.action=warn', { secrets: { action: 'warn' } }, /secrets\.action/],
      ['secrets.enabled=false', { secrets: { enabled: false } }, /secrets\.enabled/],
      ['secrets.checkPrivateIp=false', { secrets: { checkPrivateIp: false } }, /secrets\.checkPrivateIp/],
      ['secrets.checkPersonalPaths=false', { secrets: { checkPersonalPaths: false } }, /secrets\.checkPersonalPaths/],
      ['secrets.maxFileBytes 低于默认', { secrets: { maxFileBytes: S.maxFileBytes - 1 } }, /maxFileBytes/],
      ['secrets.scanDirs=[]', { secrets: { scanDirs: [] } }, /secrets\.scanDirs/],
      ['secrets.scanDirs 替换默认目录', { secrets: { scanDirs: ['logs'] } }, /secrets\.scanDirs/],
      ['secrets.scanDirs 含空白项', { secrets: { scanDirs: [...S.scanDirs, '   '] } }, /secrets\.scanDirs/],
      ['secrets.ignorePaths 新增忽略项', { secrets: { ignorePaths: [...S.ignorePaths, 'src'] } }, /ignorePaths/],
      ['secrets.patterns 移除默认', { secrets: { patterns: [S.patterns[0]] } }, /secrets\.patterns/],
      ['secrets.patterns 追加空正则', { secrets: { patterns: [...S.patterns, ''] } }, /secrets\.patterns/],
      ['roles.lead.denyTools 清空', { roles: { lead: { denyTools: [] } } }, /roles\.lead\.denyTools/],
      [
        'roles.lead.denyTools 移除默认项',
        { roles: { lead: { denyTools: [L.denyTools[0]] } } },
        /roles\.lead\.denyTools/,
      ],
      ['roles.lead.denyCommands 清空', { roles: { lead: { denyCommands: [] } } }, /roles\.lead\.denyCommands/],
      [
        'roles.lead.denyCommands 移除默认项',
        { roles: { lead: { denyCommands: [L.denyCommands[0]] } } },
        /roles\.lead\.denyCommands/,
      ],
      ['fileGuard.enabled=false', { fileGuard: { enabled: false } }, /fileGuard\.enabled/],
      ['fileGuard.protectedPaths=[]', { fileGuard: { protectedPaths: [] } }, /protectedPaths/],
      ['fileGuard.protectedPaths 移除默认', { fileGuard: { protectedPaths: [F.protectedPaths[0]] } }, /protectedPaths/],
      ['fileGuard.immutablePaths=[]', { fileGuard: { immutablePaths: [] } }, /immutablePaths/],
      ['fileGuard.immutablePaths 移除默认', { fileGuard: { immutablePaths: [F.immutablePaths[0]] } }, /immutablePaths/],
      ['fileGuard.approvablePaths=[]', { fileGuard: { approvablePaths: [] } }, /approvablePaths/],
      ['fileGuard.approvablePaths 移除默认', { fileGuard: { approvablePaths: ['other-rule.md'] } }, /approvablePaths/],
      [
        'fileGuard.approvablePaths 覆盖 immutable 路径',
        { fileGuard: { approvablePaths: [...F.approvablePaths, '.git/config'] } },
        /immutable/,
      ],
      [
        'fileGuard.approvablePaths 加入 cordis.patch.yml',
        { fileGuard: { approvablePaths: [...F.approvablePaths, 'cordis.patch.yml'] } },
        /immutable/,
      ],
      ['antiFakeGreen.enabled=false', { antiFakeGreen: { enabled: false } }, /antiFakeGreen\.enabled/],
      [
        'antiFakeGreen.forbidTestAssertionRemoval=false',
        { antiFakeGreen: { forbidTestAssertionRemoval: false } },
        /forbidTestAssertionRemoval/,
      ],
      ['antiFakeGreen.treatSkipAsFail=false', { antiFakeGreen: { treatSkipAsFail: false } }, /treatSkipAsFail/],
      ['antiFakeGreen.testFilePatterns=[]', { antiFakeGreen: { testFilePatterns: [] } }, /testFilePatterns/],
      [
        'antiFakeGreen.testFilePatterns 移除默认',
        { antiFakeGreen: { testFilePatterns: [A.testFilePatterns[0]] } },
        /testFilePatterns/,
      ],
      ['waivers.enabled=false', { waivers: { enabled: false } }, /waivers\.enabled/],
      ['waivers.forbidSilentCarryOver=false', { waivers: { forbidSilentCarryOver: false } }, /forbidSilentCarryOver/],
      ['waivers.ledgerPath 改到其他文件', { waivers: { ledgerPath: 'docs/empty-waivers.json' } }, /ledgerPath/],
      ['phraseLinter.enabled=false', { phraseLinter: { enabled: false } }, /phraseLinter\.enabled/],
      [
        'phraseLinter.absoluteClaims.triggers=[]',
        { phraseLinter: { absoluteClaims: { triggers: [] } } },
        /phraseLinter\.absoluteClaims\.triggers/,
      ],
      [
        'phraseLinter.absoluteClaims.triggers 移除默认项',
        { phraseLinter: { absoluteClaims: { triggers: [P.absoluteClaims.triggers[0]] } } },
        /phraseLinter\.absoluteClaims\.triggers/,
      ],
      [
        'phraseLinter.absoluteClaims.requiredFields=[]',
        { phraseLinter: { absoluteClaims: { requiredFields: [] } } },
        /phraseLinter\.absoluteClaims\.requiredFields/,
      ],
      [
        'phraseLinter.absoluteClaims.requiredFields 移除默认项',
        { phraseLinter: { absoluteClaims: { requiredFields: [P.absoluteClaims.requiredFields[0]] } } },
        /phraseLinter\.absoluteClaims\.requiredFields/,
      ],
      [
        'phraseLinter.apologyCheck.triggers=[]',
        { phraseLinter: { apologyCheck: { triggers: [] } } },
        /phraseLinter\.apologyCheck\.triggers/,
      ],
      [
        'phraseLinter.apologyCheck.triggers 移除默认项',
        { phraseLinter: { apologyCheck: { triggers: [P.apologyCheck.triggers[0]] } } },
        /phraseLinter\.apologyCheck\.triggers/,
      ],
      [
        'phraseLinter.apologyCheck.requiredFields=[]',
        { phraseLinter: { apologyCheck: { requiredFields: [] } } },
        /phraseLinter\.apologyCheck\.requiredFields/,
      ],
      [
        'phraseLinter.apologyCheck.requiredFields 移除默认项',
        { phraseLinter: { apologyCheck: { requiredFields: [P.apologyCheck.requiredFields[0]] } } },
        /phraseLinter\.apologyCheck\.requiredFields/,
      ],
      ['memoryGuard.enabled=false', { memoryGuard: { enabled: false } }, /memoryGuard\.enabled/],
      ['memoryGuard.maxLines 放宽', { memoryGuard: { maxLines: M.maxLines + 1 } }, /memoryGuard\.maxLines/],
      ['memoryGuard.maxBytes 放宽', { memoryGuard: { maxBytes: M.maxBytes + 1 } }, /memoryGuard\.maxBytes/],
      ['memoryGuard.files=[]', { memoryGuard: { files: [] } }, /memoryGuard\.files/],
      ['memoryGuard.files 替换为其他文件', { memoryGuard: { files: ['README.md'] } }, /memoryGuard\.files/],
      ['memoryGuard.files 追加空白项', { memoryGuard: { files: [...M.files, ''] } }, /memoryGuard\.files/],
      ['memoryGuard.action 非法值', { memoryGuard: { action: 'off' } }, /memoryGuard\.action/],
      ['semanticReview.enabled=false', { semanticReview: { enabled: false } }, /semanticReview\.enabled/],
      ['semanticReview.checklist=[]', { semanticReview: { checklist: [] } }, /semanticReview\.checklist/],
      ['semanticReview.checklist 移除默认', { semanticReview: { checklist: [R.checklist[0]] } }, /semanticReview\.checklist/],
      ['acceptance.enabled=false', { acceptance: { enabled: false } }, /acceptance\.enabled/],
      ['acceptance.filePath 改到其他文件', { acceptance: { filePath: 'other-acceptance.json' } }, /acceptance\.filePath/],
    ];

    for (const [label, weakening, pattern] of weakCases) {
      const raw = { mode: 'team', ...weakening };
      const errs = validateGateConfig(raw);
      assert.ok(errs.length > 0, `${label} 应产生校验错误`);
      assert.ok(errs.some((e) => pattern.test(e)), `${label} 的错误信息应清晰匹配 ${pattern}: ${errs.join(' | ')}`);

      const dir = makeTempDir();
      try {
        fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
        const res = loadGateConfig(dir);
        assert.ok(res.errors.length > 0, `${label} 经 loadGateConfig 应返回校验错误`);
        assert.equal(res.config.secrets.action, 'block', `${label} 被拒后应回落默认 secrets.action=block`);
        assert.equal(res.config.secrets.enabled, true);
        assert.equal(res.config.fileGuard.enabled, true);
        assert.equal(res.config.mode, 'solo', `${label} 被拒后整份配置不采用，mode 也应回落默认`);
        assert.deepEqual(res.config.roles.lead.denyTools, L.denyTools, `${label} 被拒后主控默认禁用的工具必须保留`);
        assert.deepEqual(res.config.roles.lead.denyCommands, L.denyCommands, `${label} 被拒后主控默认禁用的命令必须保留`);
        assert.deepEqual(res.config.secrets.scanDirs, S.scanDirs, `${label} 被拒后默认扫描目录必须保留`);
        assert.deepEqual(res.config.secrets.patterns, S.patterns, `${label} 被拒后默认凭据规则必须保留`);
        assert.deepEqual(
          res.config.phraseLinter.absoluteClaims,
          P.absoluteClaims,
          `${label} 被拒后绝对词基线必须保留`,
        );
        assert.deepEqual(
          res.config.phraseLinter.apologyCheck,
          P.apologyCheck,
          `${label} 被拒后空口道歉基线必须保留`,
        );
        assert.deepEqual(res.config.memoryGuard.files, M.files, `${label} 被拒后规则文件监控清单必须保留`);
        assert.equal(res.config.waivers.ledgerPath, DEFAULT_CONFIG.waivers.ledgerPath);
        assert.equal(res.config.acceptance.filePath, DEFAULT_CONFIG.acceptance.filePath);
        assert.equal(res.config.secrets.nonCredentialAction, 'warn');
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('AGENTS.md 内嵌配置同样只能收紧：削弱配置被拒并回落默认', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(dir, 'AGENTS.md'),
        '<!-- dsh-hardgate:start -->\n```json\n{"mode":"team","fileGuard":{"enabled":false},"secrets":{"action":"warn","scanDirs":[]},"roles":{"lead":{"denyTools":[]}},"phraseLinter":{"absoluteClaims":{"triggers":[]}}}\n```\n<!-- dsh-hardgate:end -->',
      );
      const res = loadGateConfig(dir);
      assert.equal(res.source, 'AGENTS.md');
      assert.ok(res.errors.length >= 5);
      assert.equal(res.config.mode, 'solo');
      assert.equal(res.config.secrets.action, 'block');
      assert.equal(res.config.fileGuard.enabled, true);
      assert.deepEqual(res.config.secrets.scanDirs, DEFAULT_CONFIG.secrets.scanDirs);
      assert.deepEqual(res.config.roles.lead.denyTools, DEFAULT_CONFIG.roles.lead.denyTools);
      assert.deepEqual(
        res.config.phraseLinter.absoluteClaims,
        DEFAULT_CONFIG.phraseLinter.absoluteClaims,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('合法收紧全部放行：nonCredentialAction=block、humanApproval=deny、追加 pattern 与更严格上限', () => {
    const raw = {
      mode: 'team',
      secrets: {
        nonCredentialAction: 'block',
        scanDirs: [...DEFAULT_CONFIG.secrets.scanDirs, 'extra-evidence'],
        patterns: [...DEFAULT_CONFIG.secrets.patterns, 'CUSTOM_SECRET_[A-Z]+'],
        ignorePaths: ['.git'],
      },
      roles: {
        lead: {
          denyTools: [...DEFAULT_CONFIG.roles.lead.denyTools, 'view_image'],
          denyCommands: [...DEFAULT_CONFIG.roles.lead.denyCommands, 'git diff'],
        },
      },
      fileGuard: {
        humanApproval: 'deny',
        protectedPaths: [...DEFAULT_CONFIG.fileGuard.protectedPaths, 'extra/secret.txt'],
        immutablePaths: [...DEFAULT_CONFIG.fileGuard.immutablePaths, 'release/'],
        approvablePaths: [...DEFAULT_CONFIG.fileGuard.approvablePaths, 'docs/extra.md'],
      },
      phraseLinter: {
        action: 'block',
        scanFiles: ['reports/release.md'],
        ignoreCodeBlocks: false,
        absoluteClaims: {
          triggers: [...DEFAULT_CONFIG.phraseLinter.absoluteClaims.triggers, '永久零风险'],
          requiredFields: [...DEFAULT_CONFIG.phraseLinter.absoluteClaims.requiredFields, '附件'],
        },
        apologyCheck: {
          triggers: [...DEFAULT_CONFIG.phraseLinter.apologyCheck.triggers, '我的锅'],
          requiredFields: [...DEFAULT_CONFIG.phraseLinter.apologyCheck.requiredFields, '责任人'],
        },
      },
      antiFakeGreen: {
        testFilePatterns: [...DEFAULT_CONFIG.antiFakeGreen.testFilePatterns, '(^|/)tests/'],
      },
      memoryGuard: {
        maxLines: 100,
        maxBytes: 4096,
        files: [...DEFAULT_CONFIG.memoryGuard.files, 'CHANGELOG.md'],
        action: 'block',
      },
      semanticReview: {
        checklist: [...DEFAULT_CONFIG.semanticReview.checklist, 'LR-99-EXTRA'],
      },
      waivers: { ledgerPath: DEFAULT_CONFIG.waivers.ledgerPath, requireLedgerFile: true },
      acceptance: { filePath: DEFAULT_CONFIG.acceptance.filePath },
    };
    assert.deepEqual(validateGateConfig(raw), []);
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
      const res = loadGateConfig(dir);
      assert.deepEqual(res.errors, []);
      assert.equal(res.config.mode, 'team');
      assert.equal(res.config.secrets.action, 'block');
      assert.equal(res.config.secrets.nonCredentialAction, 'block');
      assert.ok(DEFAULT_CONFIG.secrets.patterns.every((p) => res.config.secrets.patterns.includes(p)));
      assert.ok(res.config.secrets.patterns.includes('CUSTOM_SECRET_[A-Z]+'));
      assert.deepEqual(res.config.secrets.ignorePaths, ['.git']);
      assert.deepEqual(res.config.secrets.scanDirs, [...DEFAULT_CONFIG.secrets.scanDirs, 'extra-evidence']);
      assert.deepEqual(res.config.roles.lead.denyTools, [...DEFAULT_CONFIG.roles.lead.denyTools, 'view_image']);
      assert.deepEqual(
        res.config.roles.lead.denyCommands,
        [...DEFAULT_CONFIG.roles.lead.denyCommands, 'git diff'],
      );
      assert.equal(res.config.fileGuard.humanApproval, 'deny');
      assert.ok(res.config.fileGuard.protectedPaths.includes('extra/secret.txt'));
      assert.ok(res.config.fileGuard.immutablePaths.includes('release/'));
      assert.ok(res.config.fileGuard.approvablePaths.includes('docs/extra.md'));
      assert.equal(res.config.phraseLinter.action, 'block');
      assert.equal(res.config.phraseLinter.ignoreCodeBlocks, false);
      assert.deepEqual(res.config.phraseLinter.scanFiles, ['reports/release.md']);
      assert.equal(res.config.phraseLinter.absoluteClaims.triggers.at(-1), '永久零风险');
      assert.equal(res.config.phraseLinter.absoluteClaims.requiredFields.at(-1), '附件');
      for (const category of ['absoluteClaims', 'apologyCheck']) {
        assert.ok(
          DEFAULT_CONFIG.phraseLinter[category].triggers.every((t) =>
            res.config.phraseLinter[category].triggers.includes(t),
          ),
        );
        assert.ok(
          DEFAULT_CONFIG.phraseLinter[category].requiredFields.every((f) =>
            res.config.phraseLinter[category].requiredFields.includes(f),
          ),
        );
      }
      assert.equal(res.config.phraseLinter.apologyCheck.triggers.at(-1), '我的锅');
      assert.equal(res.config.phraseLinter.apologyCheck.requiredFields.at(-1), '责任人');
      assert.ok(res.config.antiFakeGreen.testFilePatterns.includes('(^|/)tests/'));
      assert.ok(DEFAULT_CONFIG.antiFakeGreen.testFilePatterns.every((p) => res.config.antiFakeGreen.testFilePatterns.includes(p)));
      assert.equal(res.config.memoryGuard.maxLines, 100);
      assert.equal(res.config.memoryGuard.maxBytes, 4096);
      assert.deepEqual(
        res.config.memoryGuard.files,
        [...DEFAULT_CONFIG.memoryGuard.files, 'CHANGELOG.md'],
      );
      assert.equal(res.config.memoryGuard.action, 'block');
      assert.equal(res.config.waivers.requireLedgerFile, true);
      assert.equal(res.config.waivers.ledgerPath, DEFAULT_CONFIG.waivers.ledgerPath);
      assert.equal(res.config.acceptance.filePath, DEFAULT_CONFIG.acceptance.filePath);
      assert.ok(res.config.semanticReview.checklist.includes('LR-99-EXTRA'));
      assert.ok(DEFAULT_CONFIG.semanticReview.checklist.every((p) => res.config.semanticReview.checklist.includes(p)));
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
      assert.equal(res.config.mode, 'solo');
      assert.equal(res.config.projectVersion, '1.2.3');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('secrets.scanDirs 必须保留全部默认目录，[]、替换默认与空白项被拒，合法追加通过', () => {
    const defaults = DEFAULT_CONFIG.secrets.scanDirs;
    const weakCases = [
      ['空数组', [], /secrets\.scanDirs/],
      ['替换为 logs', ['logs'], /secrets\.scanDirs/],
      ['缺少 backups', defaults.filter((d) => d !== 'backups'), /secrets\.scanDirs/],
      ['追加空字符串', [...defaults, ''], /secrets\.scanDirs/],
      ['追加空白项', [...defaults, '   '], /secrets\.scanDirs/],
      ['非数组', 'logs', /secrets\.scanDirs/],
    ];
    for (const [label, value, pattern] of weakCases) {
      const raw = { mode: 'team', secrets: { scanDirs: value } };
      const errs = validateGateConfig(raw);
      assert.ok(errs.some((e) => pattern.test(e)), `${label} 应产生清晰的 secrets.scanDirs 校验错误: ${errs.join(' | ')}`);

      const dir = makeTempDir();
      try {
        fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
        const res = loadGateConfig(dir);
        assert.ok(res.errors.length > 0, `${label} 经 loadGateConfig 应拒绝整份配置`);
        assert.equal(res.config.mode, 'solo', `${label} 被拒后不得采用配置中的 mode=team`);
        assert.deepEqual(res.config.secrets.scanDirs, defaults, `${label} 被拒后必须回落默认扫描目录`);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    const raw = {
      mode: 'team',
      secrets: { scanDirs: [...defaults, 'docs/extra-release-notes'] },
    };
    assert.deepEqual(validateGateConfig(raw), []);
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
      const res = loadGateConfig(dir);
      assert.deepEqual(res.errors, []);
      assert.deepEqual(res.config.secrets.scanDirs, [...defaults, 'docs/extra-release-notes']);
      assert.equal(res.config.mode, 'team');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('roles.lead 默认 denyTools/denyCommands 不可清空或缩减，只允许追加更严格项', () => {
    const lead = DEFAULT_CONFIG.roles.lead;
    const weakCases = [
      ['denyTools 清空', { denyTools: [] }, /roles\.lead\.denyTools/],
      ['denyTools 缺少默认项', { denyTools: lead.denyTools.slice(1) }, /roles\.lead\.denyTools/],
      ['denyTools 追加空白项', { denyTools: [...lead.denyTools, '   '] }, /roles\.lead\.denyTools/],
      ['denyCommands 清空', { denyCommands: [] }, /roles\.lead\.denyCommands/],
      ['denyCommands 缺少默认项', { denyCommands: lead.denyCommands.slice(1) }, /roles\.lead\.denyCommands/],
      ['denyCommands 追加空项', { denyCommands: [...lead.denyCommands, ''] }, /roles\.lead\.denyCommands/],
    ];
    for (const [label, rule, pattern] of weakCases) {
      const raw = { mode: 'team', roles: { lead: rule } };
      const errs = validateGateConfig(raw);
      assert.ok(errs.some((e) => pattern.test(e)), `${label} 应被拒绝: ${errs.join(' | ')}`);

      const dir = makeTempDir();
      try {
        fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
        const res = loadGateConfig(dir);
        assert.ok(res.errors.length > 0, `${label} 应使整份配置回落默认`);
        assert.equal(res.config.mode, 'solo');
        assert.deepEqual(res.config.roles.lead.denyTools, lead.denyTools, `${label} 后主控默认禁用工具不得丢失`);
        assert.deepEqual(res.config.roles.lead.denyCommands, lead.denyCommands, `${label} 后主控默认禁用命令不得丢失`);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    const raw = {
      mode: 'team',
      roles: {
        lead: {
          denyTools: [...lead.denyTools, 'view_image'],
          denyCommands: [...lead.denyCommands, 'git diff'],
        },
      },
    };
    assert.deepEqual(validateGateConfig(raw), []);
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
      const res = loadGateConfig(dir);
      assert.deepEqual(res.errors, []);
      assert.equal(res.config.mode, 'team');
      assert.deepEqual(res.config.roles.lead.denyTools, [...lead.denyTools, 'view_image']);
      assert.deepEqual(res.config.roles.lead.denyCommands, [...lead.denyCommands, 'git diff']);
      assert.equal(evaluateRoleAction({ role: 'lead', toolName: 'write' }, res.config).allowed, false);
      assert.equal(
        evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: 'npm test' } }, res.config).allowed,
        false,
      );
      assert.equal(evaluateRoleAction({ role: 'lead', toolName: 'view_image' }, res.config).allowed, false);
      assert.equal(
        evaluateRoleAction({ role: 'lead', toolName: 'pwsh', args: { command: 'git diff' } }, res.config).allowed,
        false,
      );
      assert.equal(evaluateRoleAction({ role: 'lead', toolName: 'read' }, res.config).allowed, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('phraseLinter 默认识别词与必需要素数组不可清空或缩减，合法追加生效', () => {
    const P = DEFAULT_CONFIG.phraseLinter;
    const weakCases = [
      ['absoluteClaims 非对象', { absoluteClaims: null }, /phraseLinter\.absoluteClaims/],
      [
        'absoluteClaims.triggers 清空',
        { absoluteClaims: { triggers: [] } },
        /phraseLinter\.absoluteClaims\.triggers/,
      ],
      [
        'absoluteClaims.triggers 移除默认词',
        { absoluteClaims: { triggers: P.absoluteClaims.triggers.slice(1) } },
        /phraseLinter\.absoluteClaims\.triggers/,
      ],
      [
        'absoluteClaims.requiredFields 清空',
        { absoluteClaims: { requiredFields: [] } },
        /phraseLinter\.absoluteClaims\.requiredFields/,
      ],
      [
        'absoluteClaims.requiredFields 移除默认要素',
        { absoluteClaims: { requiredFields: P.absoluteClaims.requiredFields.slice(1) } },
        /phraseLinter\.absoluteClaims\.requiredFields/,
      ],
      ['apologyCheck 非对象', { apologyCheck: [] }, /phraseLinter\.apologyCheck/],
      ['apologyCheck.triggers 清空', { apologyCheck: { triggers: [] } }, /phraseLinter\.apologyCheck\.triggers/],
      [
        'apologyCheck.triggers 移除默认词',
        { apologyCheck: { triggers: P.apologyCheck.triggers.slice(1) } },
        /phraseLinter\.apologyCheck\.triggers/,
      ],
      [
        'apologyCheck.requiredFields 清空',
        { apologyCheck: { requiredFields: [] } },
        /phraseLinter\.apologyCheck\.requiredFields/,
      ],
      [
        'apologyCheck.requiredFields 移除默认要素',
        { apologyCheck: { requiredFields: P.apologyCheck.requiredFields.slice(1) } },
        /phraseLinter\.apologyCheck\.requiredFields/,
      ],
      ['触发器追加空白项', { absoluteClaims: { triggers: [...P.absoluteClaims.triggers, ''] } }, /absoluteClaims\.triggers/],
    ];
    for (const [label, phraseLinter, pattern] of weakCases) {
      const raw = { mode: 'team', phraseLinter };
      const errs = validateGateConfig(raw);
      assert.ok(errs.some((e) => pattern.test(e)), `${label} 应被拒绝: ${errs.join(' | ')}`);

      const dir = makeTempDir();
      try {
        fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
        const res = loadGateConfig(dir);
        assert.ok(res.errors.length > 0, `${label} 应使整份配置回落默认`);
        assert.deepEqual(res.config.phraseLinter, P, `${label} 后 phraseLinter 必须回落安全内置默认`);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    const raw = {
      mode: 'team',
      phraseLinter: {
        action: 'block',
        absoluteClaims: {
          triggers: [...P.absoluteClaims.triggers, '永久零风险'],
          requiredFields: [...P.absoluteClaims.requiredFields, '附件'],
        },
        apologyCheck: {
          triggers: [...P.apologyCheck.triggers, '我的锅'],
          requiredFields: [...P.apologyCheck.requiredFields, '责任人'],
        },
      },
    };
    assert.deepEqual(validateGateConfig(raw), []);
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
      const res = loadGateConfig(dir);
      assert.deepEqual(res.errors, []);
      assert.deepEqual(res.config.phraseLinter.absoluteClaims.triggers, [...P.absoluteClaims.triggers, '永久零风险']);
      assert.deepEqual(res.config.phraseLinter.absoluteClaims.requiredFields, [
        ...P.absoluteClaims.requiredFields,
        '附件',
      ]);
      assert.deepEqual(res.config.phraseLinter.apologyCheck.triggers, [...P.apologyCheck.triggers, '我的锅']);
      assert.deepEqual(res.config.phraseLinter.apologyCheck.requiredFields, [
        ...P.apologyCheck.requiredFields,
        '责任人',
      ]);
      const absolute = lintReportText('本次发布全仓清零', res.config.phraseLinter);
      assert.equal(absolute.status, 'BLOCK');
      assert.ok(absolute.violations.some((v) => v.category === 'absoluteClaims'));
      const appendedAbsolute = lintReportText('本次发布永久零风险', res.config.phraseLinter);
      assert.ok(appendedAbsolute.violations.some((v) => v.triggers.includes('永久零风险')));
      const apology = lintReportText('抱歉，这是我的问题', res.config.phraseLinter);
      assert.ok(apology.violations.some((v) => v.category === 'apologyCheck'));
      const appendedApology = lintReportText('我的锅', res.config.phraseLinter);
      assert.ok(appendedApology.violations.some((v) => v.triggers.includes('我的锅')));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('其余默认基线数组与路径不可清空或重定向：memoryGuard.files、semanticReview、waivers 与 acceptance', () => {
    const M = DEFAULT_CONFIG.memoryGuard;
    const R = DEFAULT_CONFIG.semanticReview;
    const weakCases = [
      ['memoryGuard.files=[]', { memoryGuard: { files: [] } }, /memoryGuard\.files/],
      ['memoryGuard.files 替换默认', { memoryGuard: { files: ['AGENTS.md'] } }, /memoryGuard\.files/],
      ['memoryGuard.files 追加空项', { memoryGuard: { files: [...M.files, ''] } }, /memoryGuard\.files/],
      ['memoryGuard.files 非数组', { memoryGuard: { files: 'AGENTS.md' } }, /memoryGuard\.files/],
      ['semanticReview.checklist=[]', { semanticReview: { checklist: [] } }, /semanticReview\.checklist/],
      [
        'semanticReview.checklist 移除默认',
        { semanticReview: { checklist: R.checklist.slice(1) } },
        /semanticReview\.checklist/,
      ],
      ['waivers.ledgerPath 重定向', { waivers: { ledgerPath: 'docs/other-waivers.json' } }, /waivers\.ledgerPath/],
      ['acceptance.filePath 重定向', { acceptance: { filePath: 'other-acceptance.json' } }, /acceptance\.filePath/],
      [
        'waivers.requireLedgerFile 非布尔',
        { waivers: { requireLedgerFile: 'yes' } },
        /waivers\.requireLedgerFile/,
      ],
      ['phraseLinter.scanFiles 非数组', { phraseLinter: { scanFiles: 'report.md' } }, /phraseLinter\.scanFiles/],
      [
        'phraseLinter.ignoreCodeBlocks 非布尔',
        { phraseLinter: { ignoreCodeBlocks: 'no' } },
        /phraseLinter\.ignoreCodeBlocks/,
      ],
    ];
    for (const [label, weakening, pattern] of weakCases) {
      const raw = { mode: 'team', ...weakening };
      const errs = validateGateConfig(raw);
      assert.ok(errs.some((e) => pattern.test(e)), `${label} 应被拒绝: ${errs.join(' | ')}`);

      const dir = makeTempDir();
      try {
        fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
        const res = loadGateConfig(dir);
        assert.ok(res.errors.length > 0, `${label} 应使整份配置回落默认`);
        assert.equal(res.config.mode, 'solo');
        assert.deepEqual(res.config.memoryGuard.files, M.files);
        assert.equal(res.config.memoryGuard.action, 'warn');
        assert.deepEqual(res.config.semanticReview.checklist, R.checklist);
        assert.equal(res.config.waivers.ledgerPath, DEFAULT_CONFIG.waivers.ledgerPath);
        assert.equal(res.config.acceptance.filePath, DEFAULT_CONFIG.acceptance.filePath);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    const raw = {
      mode: 'team',
      memoryGuard: { files: [...M.files, 'CHANGELOG.md'], action: 'block' },
      semanticReview: { checklist: [...R.checklist, 'LR-99-EXTRA'] },
      waivers: { ledgerPath: DEFAULT_CONFIG.waivers.ledgerPath, requireLedgerFile: true },
      acceptance: { filePath: DEFAULT_CONFIG.acceptance.filePath },
    };
    assert.deepEqual(validateGateConfig(raw), []);
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(raw));
      const res = loadGateConfig(dir);
      assert.deepEqual(res.errors, []);
      assert.deepEqual(res.config.memoryGuard.files, [...M.files, 'CHANGELOG.md']);
      assert.equal(res.config.memoryGuard.action, 'block');
      assert.deepEqual(res.config.semanticReview.checklist, [...R.checklist, 'LR-99-EXTRA']);
      assert.equal(res.config.waivers.requireLedgerFile, true);
      assert.equal(res.config.acceptance.filePath, DEFAULT_CONFIG.acceptance.filePath);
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

  it('DEFAULT_CONFIG.fileGuard、运行时保护集、init 生成配置与 Schema 默认值一致（v0.3.0 最小集，默认放行 package.json）', () => {
    assert.deepEqual(DEFAULT_CONFIG.fileGuard.protectedPaths, DEFAULT_PROTECTED_PATHS);
    assert.deepEqual(DEFAULT_CONFIG.fileGuard.approvablePaths, DEFAULT_APPROVABLE_PATHS);
    assert.deepEqual(DEFAULT_CONFIG.fileGuard.immutablePaths, DEFAULT_IMMUTABLE_PATHS);
    assert.deepEqual(DEFAULT_PROTECTED_PATHS, ['AGENTS.md', 'cordis.patch.yml', '.git', '.dsh/audit.jsonl']);
    assert.deepEqual(DEFAULT_APPROVABLE_PATHS, ['AGENTS.md']);
    assert.equal(DEFAULT_IMMUTABLE_PATHS.includes('package.json'), false);
    for (const file of ['package.json', '.dsh-gates.json', '.dsh-acceptance.json', 'docs/waivers.json']) {
      assert.equal(DEFAULT_PROTECTED_PATHS.includes(file), false, `${file} 已移出默认保护（L0 放行）`);
      assert.equal(DEFAULT_APPROVABLE_PATHS.includes(file), false, `${file} 已移出默认可审批（L0 放行）`);
    }
    for (const field of ['protectedPaths', 'approvablePaths', 'immutablePaths']) {
      assert.deepEqual(
        SCHEMA.properties.fileGuard.properties[field].default,
        DEFAULT_CONFIG.fileGuard[field],
        `Schema fileGuard.${field} 默认值应与运行时一致`,
      );
    }

    const dir = makeTempDir();
    try {
      const init = spawnSync(process.execPath, [CLI_PATH, 'init', '--root', dir], { encoding: 'utf8' });
      assert.equal(init.status, 0, init.stderr || init.stdout);
      const generated = JSON.parse(fs.readFileSync(path.join(dir, '.dsh-gates.json'), 'utf8'));
      assert.equal(generated.configVersion, 2);
      assert.deepEqual(generated.fileGuard, DEFAULT_CONFIG.fileGuard);
      assert.equal(generated.fileGuard.protectedPaths.includes('package.json'), false);
      assert.equal(generated.fileGuard.approvablePaths.includes('package.json'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Schema 与运行时在代表性收紧规则上均拒绝削弱：默认配置与合法收紧通过，warn/关闭开关/空数组/删默认项/越界均被拒', () => {
    assert.deepEqual(schemaErrors(SCHEMA, DEFAULT_CONFIG), []);

    const legalTightening = {
      mode: 'team',
      secrets: {
        action: 'block',
        nonCredentialAction: 'block',
        scanDirs: [...DEFAULT_CONFIG.secrets.scanDirs, 'extra-evidence'],
        patterns: [...DEFAULT_CONFIG.secrets.patterns, 'CUSTOM_SECRET_[A-Z]+'],
        ignorePaths: ['.git'],
        maxFileBytes: DEFAULT_CONFIG.secrets.maxFileBytes + 1,
      },
      roles: {
        lead: {
          denyTools: [...DEFAULT_CONFIG.roles.lead.denyTools, 'view_image'],
          denyCommands: [...DEFAULT_CONFIG.roles.lead.denyCommands, 'git diff'],
        },
      },
      fileGuard: {
        enabled: true,
        humanApproval: 'deny',
        protectedPaths: [...DEFAULT_CONFIG.fileGuard.protectedPaths, 'extra/secret.txt'],
        immutablePaths: [...DEFAULT_CONFIG.fileGuard.immutablePaths, 'release/'],
        approvablePaths: [...DEFAULT_CONFIG.fileGuard.approvablePaths, 'docs/extra.md'],
      },
      phraseLinter: {
        enabled: true,
        action: 'block',
        ignoreCodeBlocks: false,
        absoluteClaims: {
          triggers: [...DEFAULT_CONFIG.phraseLinter.absoluteClaims.triggers, '永久零风险'],
          requiredFields: [...DEFAULT_CONFIG.phraseLinter.absoluteClaims.requiredFields, '附件'],
        },
        apologyCheck: {
          triggers: [...DEFAULT_CONFIG.phraseLinter.apologyCheck.triggers, '我的锅'],
          requiredFields: [...DEFAULT_CONFIG.phraseLinter.apologyCheck.requiredFields, '责任人'],
        },
      },
      antiFakeGreen: {
        enabled: true,
        forbidTestAssertionRemoval: true,
        treatSkipAsFail: true,
        testFilePatterns: [...DEFAULT_CONFIG.antiFakeGreen.testFilePatterns, '(^|/)tests/'],
      },
      waivers: {
        enabled: true,
        ledgerPath: DEFAULT_CONFIG.waivers.ledgerPath,
        requireLedgerFile: true,
        forbidSilentCarryOver: true,
      },
      memoryGuard: {
        enabled: true,
        maxLines: DEFAULT_CONFIG.memoryGuard.maxLines - 1,
        maxBytes: DEFAULT_CONFIG.memoryGuard.maxBytes - 1,
        files: [...DEFAULT_CONFIG.memoryGuard.files, 'CHANGELOG.md'],
        action: 'block',
      },
      semanticReview: {
        enabled: true,
        checklist: [...DEFAULT_CONFIG.semanticReview.checklist, 'LR-99-EXTRA'],
      },
      acceptance: {
        enabled: true,
        filePath: DEFAULT_CONFIG.acceptance.filePath,
      },
    };
    assert.deepEqual(schemaErrors(SCHEMA, legalTightening), []);
    assert.deepEqual(validateGateConfig(legalTightening), []);

    const S = DEFAULT_CONFIG.secrets;
    const F = DEFAULT_CONFIG.fileGuard;
    const P = DEFAULT_CONFIG.phraseLinter;
    const badCases = [
      ['configVersion 非新版标记', { configVersion: 1 }],
      ['secrets.action=warn', { secrets: { action: 'warn' } }],
      ['secrets.enabled=false', { secrets: { enabled: false } }],
      ['secrets.checkPrivateIp=false', { secrets: { checkPrivateIp: false } }],
      ['secrets.checkPersonalPaths=false', { secrets: { checkPersonalPaths: false } }],
      ['secrets.maxFileBytes 低于默认', { secrets: { maxFileBytes: 1024 } }],
      ['secrets.scanDirs=[]', { secrets: { scanDirs: [] } }],
      ['secrets.scanDirs 少了 backups', { secrets: { scanDirs: S.scanDirs.filter((d) => d !== 'backups') } }],
      ['secrets.patterns=[]', { secrets: { patterns: [] } }],
      ['secrets.patterns 只留首个默认项', { secrets: { patterns: [S.patterns[0]] } }],
      ['roles.lead.denyTools=[]', { roles: { lead: { denyTools: [] } } }],
      ['roles.lead.denyTools 少了 write', { roles: { lead: { denyTools: ['edit', 'apply_patch', 'sh_write', 'sh_run'] } } }],
      ['roles.lead.denyCommands=[]', { roles: { lead: { denyCommands: [] } } }],
      ['roles.lead.denyCommands 少了 npm test', { roles: { lead: { denyCommands: ['npm run gate'] } } }],
      ['phraseLinter.enabled=false', { phraseLinter: { enabled: false } }],
      ['phraseLinter.absoluteClaims.triggers=[]', { phraseLinter: { absoluteClaims: { triggers: [] } } }],
      [
        'phraseLinter.absoluteClaims.requiredFields=[]',
        { phraseLinter: { absoluteClaims: { requiredFields: [] } } },
      ],
      ['phraseLinter.apologyCheck.triggers=[]', { phraseLinter: { apologyCheck: { triggers: [] } } }],
      [
        'phraseLinter.apologyCheck.requiredFields=[]',
        { phraseLinter: { apologyCheck: { requiredFields: [] } } },
      ],
      ['fileGuard.enabled=false', { fileGuard: { enabled: false } }],
      ['fileGuard.protectedPaths=[]', { fileGuard: { protectedPaths: [] } }],
      ['fileGuard.protectedPaths 删除 AGENTS.md', { fileGuard: { protectedPaths: F.protectedPaths.filter((p) => p !== 'AGENTS.md') } }],
      ['fileGuard.protectedPaths 删除 .git', { fileGuard: { protectedPaths: F.protectedPaths.filter((p) => p !== '.git') } }],
      ['fileGuard.immutablePaths=[]', { fileGuard: { immutablePaths: [] } }],
      ['fileGuard.approvablePaths=[]', { fileGuard: { approvablePaths: [] } }],
      ['fileGuard.approvablePaths 移除默认 AGENTS.md（仅留自定义项）', { fileGuard: { approvablePaths: ['other-rule.md'] } }],
      ['antiFakeGreen.enabled=false', { antiFakeGreen: { enabled: false } }],
      ['antiFakeGreen.forbidTestAssertionRemoval=false', { antiFakeGreen: { forbidTestAssertionRemoval: false } }],
      ['antiFakeGreen.treatSkipAsFail=false', { antiFakeGreen: { treatSkipAsFail: false } }],
      ['antiFakeGreen.testFilePatterns=[]', { antiFakeGreen: { testFilePatterns: [] } }],
      ['waivers.enabled=false', { waivers: { enabled: false } }],
      ['waivers.forbidSilentCarryOver=false', { waivers: { forbidSilentCarryOver: false } }],
      ['waivers.ledgerPath 重定向', { waivers: { ledgerPath: 'other-waivers.json' } }],
      ['memoryGuard.enabled=false', { memoryGuard: { enabled: false } }],
      ['memoryGuard.maxLines 放宽', { memoryGuard: { maxLines: DEFAULT_CONFIG.memoryGuard.maxLines + 1 } }],
      ['memoryGuard.maxBytes 放宽', { memoryGuard: { maxBytes: DEFAULT_CONFIG.memoryGuard.maxBytes + 1 } }],
      ['memoryGuard.files=[]', { memoryGuard: { files: [] } }],
      ['semanticReview.enabled=false', { semanticReview: { enabled: false } }],
      ['semanticReview.checklist=[]', { semanticReview: { checklist: [] } }],
      ['acceptance.enabled=false', { acceptance: { enabled: false } }],
      ['acceptance.filePath 重定向', { acceptance: { filePath: 'other-acceptance.json' } }],
    ];
    for (const [label, raw] of badCases) {
      assert.ok(schemaErrors(SCHEMA, raw).length > 0, `${label} 应被 Schema 拒绝`);
      assert.ok(validateGateConfig(raw).length > 0, `${label} 应同时被运行时校验拒绝`);
    }
    assert.ok(P.absoluteClaims.triggers.length > 0);
  });

  it('旧版 v0.2.0 init 默认配置自动迁移：标记 configVersion 2、errors 为空且不重新引入 package.json 拦截', () => {
    const dir = makeTempDir();
    try {
      const legacy = makeLegacyV020Config();
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(legacy, null, 2), 'utf8');
      const res = loadGateConfig(dir);
      assert.deepEqual(res.errors, []);
      assert.equal(res.config.configVersion, 2);
      assert.deepEqual(res.config.fileGuard.protectedPaths, [
        ...DEFAULT_CONFIG.fileGuard.protectedPaths,
        '.dsh-gates.json',
        '.dsh-acceptance.json',
        'docs/waivers.json',
      ]);
      assert.deepEqual(res.config.fileGuard.approvablePaths, [
        ...DEFAULT_CONFIG.fileGuard.approvablePaths,
        '.dsh-gates.json',
        '.dsh-acceptance.json',
        'docs/waivers.json',
      ]);
      assert.deepEqual(res.config.fileGuard.immutablePaths, DEFAULT_CONFIG.fileGuard.immutablePaths);
      assert.equal(res.config.fileGuard.protectedPaths.includes('package.json'), false);
      assert.equal(res.config.fileGuard.approvablePaths.includes('package.json'), false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('旧版配置中的合法用户收紧字段在迁移后完整保留', () => {
    const dir = makeTempDir();
    try {
      const legacy = makeLegacyV020Config();
      legacy.mode = 'team';
      legacy.projectVersion = '9.9.9';
      legacy.secrets.nonCredentialAction = 'block';
      legacy.secrets.scanDirs.push('extra-evidence');
      legacy.secrets.patterns.push('CUSTOM_SECRET_[A-Z]+');
      legacy.roles.lead.denyTools.push('view_image');
      legacy.phraseLinter.action = 'block';
      legacy.waivers.requireLedgerFile = true;
      legacy.antiFakeGreen.testFilePatterns.push('(^|/)tests/');
      legacy.fileGuard.humanApproval = 'deny';
      legacy.fileGuard.protectedPaths.push('extra/private.txt');
      legacy.fileGuard.approvablePaths.push('docs/extra.md');
      legacy.fileGuard.immutablePaths.push('release/');
      legacy.memoryGuard.maxLines = 200;
      legacy.memoryGuard.maxBytes = 16384;
      legacy.semanticReview.checklist.push('LR-99-EXTRA');
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(legacy, null, 2), 'utf8');

      const res = loadGateConfig(dir);
      assert.deepEqual(res.errors, []);
      assert.equal(res.config.mode, 'team');
      assert.equal(res.config.projectVersion, '9.9.9');
      assert.equal(res.config.configVersion, 2);
      assert.equal(res.config.secrets.nonCredentialAction, 'block');
      assert.deepEqual(res.config.secrets.scanDirs, [...DEFAULT_CONFIG.secrets.scanDirs, 'extra-evidence']);
      assert.deepEqual(res.config.secrets.patterns, [...DEFAULT_CONFIG.secrets.patterns, 'CUSTOM_SECRET_[A-Z]+']);
      assert.deepEqual(res.config.roles.lead.denyTools, [...DEFAULT_CONFIG.roles.lead.denyTools, 'view_image']);
      assert.equal(res.config.phraseLinter.action, 'block');
      assert.equal(res.config.waivers.requireLedgerFile, true);
      assert.deepEqual(res.config.antiFakeGreen.testFilePatterns, [
        ...DEFAULT_CONFIG.antiFakeGreen.testFilePatterns,
        '(^|/)tests/',
      ]);
      assert.equal(res.config.fileGuard.humanApproval, 'deny');
      assert.deepEqual(res.config.fileGuard.protectedPaths, [
        ...DEFAULT_CONFIG.fileGuard.protectedPaths,
        '.dsh-gates.json',
        '.dsh-acceptance.json',
        'docs/waivers.json',
        'extra/private.txt',
      ]);
      assert.deepEqual(res.config.fileGuard.approvablePaths, [
        ...DEFAULT_CONFIG.fileGuard.approvablePaths,
        '.dsh-gates.json',
        '.dsh-acceptance.json',
        'docs/waivers.json',
        'docs/extra.md',
      ]);
      assert.deepEqual(res.config.fileGuard.immutablePaths, [...DEFAULT_CONFIG.fileGuard.immutablePaths, 'release/']);
      assert.equal(res.config.memoryGuard.maxLines, 200);
      assert.equal(res.config.memoryGuard.maxBytes, 16384);
      assert.deepEqual(res.config.semanticReview.checklist, [...DEFAULT_CONFIG.semanticReview.checklist, 'LR-99-EXTRA']);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('新版配置删除必保基线（AGENTS.md）仍被拒绝并回落安全默认；package.json 不属必保项', () => {
    const dir = makeTempDir();
    try {
      // v0.3.0：package.json 不在默认保护内；显式列入后移除也合法（属 L0 放行）。
      const withPkg = JSON.parse(JSON.stringify(DEFAULT_CONFIG));
      withPkg.fileGuard.protectedPaths.push('package.json');
      withPkg.fileGuard.approvablePaths.push('package.json');
      assert.deepEqual(validateGateConfig(withPkg), []);
      assert.equal(migrateLegacyGateConfig(withPkg).migrated, false);
      const withoutPkg = JSON.parse(JSON.stringify(withPkg));
      withoutPkg.fileGuard.protectedPaths = withoutPkg.fileGuard.protectedPaths.filter((p) => p !== 'package.json');
      withoutPkg.fileGuard.approvablePaths = withoutPkg.fileGuard.approvablePaths.filter((p) => p !== 'package.json');
      assert.deepEqual(validateGateConfig(withoutPkg), []);

      // 必保基线仍不可删：新版配置删除 AGENTS.md 必须报错并回落安全默认。
      const modern = JSON.parse(JSON.stringify(DEFAULT_CONFIG));
      modern.fileGuard.protectedPaths = modern.fileGuard.protectedPaths.filter((p) => p !== 'AGENTS.md');
      modern.fileGuard.approvablePaths = modern.fileGuard.approvablePaths.filter((p) => p !== 'AGENTS.md');
      assert.equal(migrateLegacyGateConfig(modern).migrated, false);
      assert.ok(validateGateConfig(modern).some((e) => e.includes('fileGuard.protectedPaths') && e.includes('AGENTS.md')));
      assert.ok(validateGateConfig(modern).some((e) => e.includes('fileGuard.approvablePaths') && e.includes('AGENTS.md')));

      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(modern, null, 2), 'utf8');
      const res = loadGateConfig(dir);
      assert.ok(res.errors.some((e) => e.includes('fileGuard.protectedPaths') && e.includes('AGENTS.md')));
      assert.ok(res.errors.some((e) => e.includes('fileGuard.approvablePaths') && e.includes('AGENTS.md')));
      assert.deepEqual(res.config.fileGuard.protectedPaths, DEFAULT_PROTECTED_PATHS);
      assert.deepEqual(res.config.fileGuard.approvablePaths, DEFAULT_APPROVABLE_PATHS);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('非旧版 init 形状的缺项不会自动迁移，仍 fail-closed 回落安全默认', () => {
    const dir = makeTempDir();
    try {
      const broken = makeLegacyV020Config();
      broken.fileGuard.protectedPaths = broken.fileGuard.protectedPaths.filter((p) => p !== '.git');
      assert.equal(migrateLegacyGateConfig(broken).migrated, false);
      assert.deepEqual(migrateLegacyGateConfig(broken).config, broken);
      const brokenErrors = validateGateConfig(broken);
      assert.ok(brokenErrors.some((e) => e.includes('fileGuard.protectedPaths') && e.includes('.git')));
      assert.equal(brokenErrors.some((e) => e.includes('fileGuard.protectedPaths') && e.includes('package.json')), false);
      fs.writeFileSync(path.join(dir, '.dsh-gates.json'), JSON.stringify(broken, null, 2), 'utf8');
      const res = loadGateConfig(dir);
      assert.ok(res.errors.length >= 1);
      assert.deepEqual(res.config.fileGuard.protectedPaths, DEFAULT_PROTECTED_PATHS);
      assert.deepEqual(res.config.fileGuard.approvablePaths, DEFAULT_APPROVABLE_PATHS);

      // 单侧显式声明 package.json 属新版合法的收紧配置，不再被当作旧 init 自动迁移，也不影响校验通过。
      const asymmetric = makeLegacyV020Config();
      asymmetric.fileGuard.protectedPaths.push('package.json');
      assert.equal(migrateLegacyGateConfig(asymmetric).migrated, false);
      assert.deepEqual(validateGateConfig(asymmetric), []);

      // 真正的缺项（approvablePaths 少了必保的 AGENTS.md）仍不得自动补，fail-closed。
      const missingApprovable = makeLegacyV020Config();
      missingApprovable.fileGuard.approvablePaths = missingApprovable.fileGuard.approvablePaths.filter((p) => p !== 'AGENTS.md');
      assert.equal(migrateLegacyGateConfig(missingApprovable).migrated, false);
      assert.ok(
        validateGateConfig(missingApprovable).some(
          (e) => e.includes('fileGuard.approvablePaths') && e.includes('AGENTS.md'),
        ),
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
