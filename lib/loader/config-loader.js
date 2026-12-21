import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG = Object.freeze({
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
});

const ALLOWED_TOP_KEYS = new Set([
  'version',
  'mode',
  'projectVersion',
  'roles',
  'secrets',
  'phraseLinter',
  'waivers',
  'antiFakeGreen',
  'fileGuard',
  'acceptance',
  'memoryGuard',
  'semanticReview',
]);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function cloneDefault() {
  return JSON.parse(JSON.stringify(DEFAULT_CONFIG));
}

function mergeConfig(base, override) {
  const out = { ...base };
  for (const [k, v] of Object.entries(override || {})) {
    if (v === undefined) continue;
    if (isPlainObject(v) && isPlainObject(out[k])) {
      out[k] = mergeConfig(out[k], v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * 校验用户门禁配置，返回错误列表。
 * @param {unknown} raw
 * @returns {string[]}
 */
export function validateGateConfig(raw) {
  const errors = [];
  if (!isPlainObject(raw)) {
    return ['配置根节点必须为 JSON 对象'];
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_TOP_KEYS.has(key)) {
      errors.push(`未知顶层配置项: ${key}`);
    }
  }
  if (raw.mode !== undefined && raw.mode !== 'team' && raw.mode !== 'solo') {
    errors.push(`mode 必须为 "team" 或 "solo"，当前为: ${String(raw.mode)}`);
  }
  if (raw.roles !== undefined) {
    if (!isPlainObject(raw.roles)) {
      errors.push('roles 必须为对象');
    } else {
      for (const [roleName, rule] of Object.entries(raw.roles)) {
        if (!isPlainObject(rule)) {
          errors.push(`roles.${roleName} 必须为对象`);
          continue;
        }
        for (const field of ['denyTools', 'allowTools', 'denyCommands', 'allowCommands']) {
          if (rule[field] !== undefined && (!Array.isArray(rule[field]) || rule[field].some((x) => typeof x !== 'string'))) {
            errors.push(`roles.${roleName}.${field} 必须为字符串数组`);
          }
        }
      }
    }
  }
  if (raw.secrets !== undefined) {
    if (!isPlainObject(raw.secrets)) {
      errors.push('secrets 必须为对象');
    } else {
      if (raw.secrets.action !== undefined && raw.secrets.action !== 'block' && raw.secrets.action !== 'warn') {
        errors.push(`secrets.action 必须为 "block" 或 "warn"`);
      }
      if (
        raw.secrets.nonCredentialAction !== undefined &&
        raw.secrets.nonCredentialAction !== 'block' &&
        raw.secrets.nonCredentialAction !== 'warn'
      ) {
        errors.push(`secrets.nonCredentialAction 必须为 "block" 或 "warn"`);
      }
      if (Array.isArray(raw.secrets.patterns)) {
        for (const pat of raw.secrets.patterns) {
          if (typeof pat !== 'string') {
            errors.push('secrets.patterns 元素必须为字符串');
            continue;
          }
          try {
            new RegExp(pat);
          } catch (err) {
            errors.push(`secrets.patterns 非法正则 "${pat}": ${err.message}`);
          }
        }
      }
    }
  }
  if (raw.waivers !== undefined && !isPlainObject(raw.waivers)) {
    errors.push('waivers 必须为对象');
  }
  if (raw.phraseLinter !== undefined) {
    if (!isPlainObject(raw.phraseLinter)) {
      errors.push('phraseLinter 必须为对象');
    } else if (
      raw.phraseLinter.action !== undefined &&
      raw.phraseLinter.action !== 'block' &&
      raw.phraseLinter.action !== 'warn'
    ) {
      errors.push(`phraseLinter.action 必须为 "block" 或 "warn"`);
    }
  }
  if (raw.antiFakeGreen !== undefined && !isPlainObject(raw.antiFakeGreen)) {
    errors.push('antiFakeGreen 必须为对象');
  }
  if (raw.fileGuard !== undefined) {
    if (!isPlainObject(raw.fileGuard)) {
      errors.push('fileGuard 必须为对象');
    } else if (
      raw.fileGuard.humanApproval !== undefined &&
      raw.fileGuard.humanApproval !== 'ask' &&
      raw.fileGuard.humanApproval !== 'deny'
    ) {
      errors.push('fileGuard.humanApproval 必须为 "ask" 或 "deny"');
    }
  }
  if (raw.acceptance !== undefined) {
    if (!isPlainObject(raw.acceptance)) {
      errors.push('acceptance 必须为对象');
    } else {
      if (raw.acceptance.items !== undefined && !Array.isArray(raw.acceptance.items)) {
        errors.push('acceptance.items 必须为数组');
      }
      if (raw.acceptance.filePath !== undefined && typeof raw.acceptance.filePath !== 'string') {
        errors.push('acceptance.filePath 必须为字符串');
      }
    }
  }
  return errors;
}

/**
 * 从 AGENTS.md 提取结构化 dsh-hardgate JSON 区块。
 * 支持两种格式：
 * 1) <!-- dsh-hardgate:start --> ... ```json ... ``` ... <!-- dsh-hardgate:end -->
 * 2) ```json dsh-hardgate ... ```
 * @param {string} markdown
 * @returns {{ found: boolean, jsonText?: string, error?: string }}
 */
export function extractAgentsGateBlock(markdown) {
  const markerRe = /<!--\s*dsh-hardgate:start\s*-->([\s\S]*?)<!--\s*dsh-hardgate:end\s*-->/i;
  const markerMatch = markdown.match(markerRe);
  if (markerMatch) {
    const inner = markerMatch[1].trim();
    const fenced = inner.match(/```(?:json(?:\s+dsh-hardgate)?)?\s*([\s\S]*?)```/i);
    const jsonText = fenced ? fenced[1].trim() : inner;
    return { found: true, jsonText };
  }
  const fenceRe = /```json\s+dsh-hardgate\s*([\s\S]*?)```/i;
  const fenceMatch = markdown.match(fenceRe);
  if (fenceMatch) {
    return { found: true, jsonText: fenceMatch[1].trim() };
  }
  return { found: false };
}

function readPackageVersion(projectRoot) {
  try {
    const pkgPath = path.join(projectRoot, 'package.json');
    if (!fs.existsSync(pkgPath)) return '';
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return typeof pkg.version === 'string' ? pkg.version : '';
  } catch {
    return '';
  }
}

/**
 * 加载项目门禁配置：
 * 1) 优先读取 <projectRoot>/.dsh-gates.json
 * 2) 其次回退解析 <projectRoot>/AGENTS.md 的 dsh-hardgate 区块
 * 3) 均不存在时使用内置默认配置
 * @param {string} projectRoot
 * @param {{ modeOverride?: 'auto'|'team'|'solo' }} [opts]
 * @returns {{ config: object, source: 'dsh-gates.json'|'AGENTS.md'|'default', sourcePath: string|null, errors: string[] }}
 */
export function loadGateConfig(projectRoot, opts = {}) {
  const root = path.resolve(projectRoot || process.cwd());
  const gatesFile = path.join(root, '.dsh-gates.json');
  const agentsFile = path.join(root, 'AGENTS.md');

  let raw = null;
  let source = 'default';
  let sourcePath = null;
  const errors = [];

  if (fs.existsSync(gatesFile)) {
    source = 'dsh-gates.json';
    sourcePath = gatesFile;
    try {
      raw = JSON.parse(fs.readFileSync(gatesFile, 'utf8'));
    } catch (err) {
      errors.push(`.dsh-gates.json 解析失败: ${err.message}`);
    }
  } else if (fs.existsSync(agentsFile)) {
    try {
      const md = fs.readFileSync(agentsFile, 'utf8');
      const extracted = extractAgentsGateBlock(md);
      if (extracted.found) {
        source = 'AGENTS.md';
        sourcePath = agentsFile;
        try {
          raw = JSON.parse(extracted.jsonText);
        } catch (err) {
          errors.push(`AGENTS.md 中 dsh-hardgate 区块 JSON 解析失败: ${err.message}`);
        }
      }
    } catch (err) {
      errors.push(`读取 AGENTS.md 失败: ${err.message}`);
    }
  }

  let merged = cloneDefault();
  if (raw !== null) {
    const validationErrors = validateGateConfig(raw);
    errors.push(...validationErrors);
    if (validationErrors.length === 0) {
      merged = mergeConfig(merged, raw);
    }
  }

  if (opts.modeOverride && opts.modeOverride !== 'auto') {
    merged.mode = opts.modeOverride;
  }
  if (!merged.projectVersion) {
    merged.projectVersion = readPackageVersion(root);
  }

  return { config: merged, source, sourcePath, errors };
}
