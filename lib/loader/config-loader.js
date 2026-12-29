import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_APPROVABLE_PATHS,
  DEFAULT_IMMUTABLE_PATHS,
  DEFAULT_PROTECTED_PATHS,
} from '../guards/file-guard.js';

export const DEFAULT_CONFIG = Object.freeze({
  // 新版 init 生成的基线标记；用于与 v0.2.0 旧配置做形状受限的兼容迁移。
  configVersion: 2,
  version: '1.0',
  mode: 'solo',
  projectVersion: '',
  protectedContracts: [],
  protectedExclude: [],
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
    // 与运行时 file-guard 的真实默认共用同一来源（默认仅保护 AGENTS.md 等规则文件，package.json 属 L0 放行）。
    protectedPaths: [...DEFAULT_PROTECTED_PATHS],
    approvablePaths: [...DEFAULT_APPROVABLE_PATHS],
    immutablePaths: [...DEFAULT_IMMUTABLE_PATHS],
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
  'configVersion',
  'version',
  'mode',
  'projectVersion',
  'protectedContracts',
  'protectedExclude',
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

const GENERATED_CONFIG_VERSION = 2;
const LEGACY_GENERATED_CONFIG_VERSION = '1.0';
// 旧版 init 未写 configVersion 且不含 package.json；迁移形状要求当前必保基线齐全，
// 旧配置已有的额外保护与用户收紧字段由迁移原样保留。
const LEGACY_PROTECTED_PATHS = Object.freeze([...DEFAULT_PROTECTED_PATHS]);
const LEGACY_APPROVABLE_PATHS = Object.freeze([...DEFAULT_APPROVABLE_PATHS]);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function isStringArray(v) {
  return Array.isArray(v) && v.every((x) => typeof x === 'string');
}

const CONTRACT_WILDCARD_RE = /[*?[\]{}()]/;

function normalizeContractRule(raw) {
  return String(raw || '').trim().replace(/\\/g, '/').replace(/^\.\//, '');
}

function dedupeContractRules(list) {
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const norm = normalizeContractRule(item);
    const key = norm.toLowerCase();
    if (!norm || seen.has(key)) continue;
    seen.add(key);
    out.push(norm);
  }
  return out;
}

function validateContractRuleList(errors, label, value) {
  if (value === undefined) return;
  if (!isStringArray(value)) {
    errors.push(`${label} 必须为字符串数组`);
    return;
  }
  for (const item of value) {
    const trimmed = item.trim();
    if (!trimmed) {
      errors.push(`${label} 不得包含空字符串或空白项`);
      continue;
    }
    const norm = normalizeContractRule(trimmed);
    const stripped = norm.replace(/\/+$/, '');
    if (
      !norm ||
      !stripped ||
      stripped === '.' ||
      norm.startsWith('/') ||
      /^[a-z]:\//i.test(norm) ||
      norm.split('/').includes('..') ||
      CONTRACT_WILDCARD_RE.test(norm)
    ) {
      errors.push(
        `${label} 含非法路径规则 "${item}"：仅支持仓库相对精确文件路径或以 / 结尾的简单目录前缀（禁止绝对路径、.. 越界及通配符/正则）`,
      );
    }
  }
}

function normalizePathForCompare(raw) {
  return String(raw || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+$/, '')
    .toLowerCase();
}

function pathsOverlap(a, b) {
  const na = normalizePathForCompare(a);
  const nb = normalizePathForCompare(b);
  if (!na || !nb) return false;
  return na === nb || na.startsWith(`${nb}/`) || nb.startsWith(`${na}/`);
}

function checkLockedTrue(errors, label, value) {
  if (value === undefined) return;
  if (value !== true) {
    errors.push(`${label} 不得关闭或设为 false：内置安全基线要求保持启用（当前为 ${JSON.stringify(value)}）`);
  }
}

function checkRetainsDefaults(errors, label, list, defaults) {
  const missing = defaults.filter((item) => !list.includes(item));
  if (missing.length > 0) {
    errors.push(`${label} 不得移除默认安全基线项：缺少 ${missing.join('、')}`);
  }
}

function checkNonBlankStrings(errors, label, list) {
  if (list.some((item) => item.trim() === '')) {
    errors.push(`${label} 不得包含空字符串或空白项`);
  }
}

function checkRequiredStringArray(errors, label, value, defaults) {
  if (value === undefined) return;
  if (!isStringArray(value)) {
    errors.push(`${label} 必须为字符串数组`);
    return;
  }
  checkNonBlankStrings(errors, label, value);
  checkRetainsDefaults(errors, label, value, defaults);
}

function withRequiredDefaults(list, defaults) {
  const out = [...defaults];
  for (const item of list) {
    if (!out.includes(item)) out.push(item);
  }
  return out;
}

function isLegacyInitGateConfig(raw) {
  if (!isPlainObject(raw)) return false;
  if (raw.version !== LEGACY_GENERATED_CONFIG_VERSION) return false;
  if (Object.hasOwn(raw, 'configVersion')) return false;
  if (!isPlainObject(raw.fileGuard)) return false;
  const fg = raw.fileGuard;
  if (!isStringArray(fg.protectedPaths) || !isStringArray(fg.approvablePaths) || !isStringArray(fg.immutablePaths)) {
    return false;
  }
  // 旧 init 的两份数组都不含 package.json；新版显式声明 package.json 的不当作旧产物，按普通配置校验。
  if (fg.protectedPaths.includes('package.json') || fg.approvablePaths.includes('package.json')) return false;
  return (
    LEGACY_PROTECTED_PATHS.every((p) => fg.protectedPaths.includes(p)) &&
    LEGACY_APPROVABLE_PATHS.every((p) => fg.approvablePaths.includes(p)) &&
    DEFAULT_CONFIG.fileGuard.immutablePaths.every((p) => fg.immutablePaths.includes(p))
  );
}

/**
 * 对可识别的 v0.2.0 init 旧生成配置做最小兼容迁移：补写新版 configVersion 标记并保留原配置项。
 * v0.3.0 起 package.json 已移出默认保护，迁移不会给旧配置重新加上 package.json 拦截；
 * 旧配置里已有的额外保护项（含合法用户收紧字段）原样保留。
 * 不是旧形状的任意缺项不会自动补；显式带 configVersion 的新版配置也不会迁移。
 * @param {unknown} raw
 * @returns {{ config: unknown, migrated: boolean }}
 */
export function migrateLegacyGateConfig(raw) {
  if (!isLegacyInitGateConfig(raw)) return { config: raw, migrated: false };
  const out = JSON.parse(JSON.stringify(raw));
  out.configVersion = GENERATED_CONFIG_VERSION;
  out.fileGuard.protectedPaths = withRequiredDefaults(
    out.fileGuard.protectedPaths,
    DEFAULT_CONFIG.fileGuard.protectedPaths,
  );
  out.fileGuard.approvablePaths = withRequiredDefaults(
    out.fileGuard.approvablePaths,
    DEFAULT_CONFIG.fileGuard.approvablePaths,
  );
  return { config: out, migrated: true };
}

// 合法收紧配置中，基线数组统一归一化为「默认项在前 + 追加项在后」，防止等价绕过或顺序替换。
function normalizeAcceptedConfig(raw) {
  const out = JSON.parse(JSON.stringify(raw));
  for (const field of ['protectedContracts', 'protectedExclude']) {
    if (Array.isArray(out[field])) {
      out[field] = dedupeContractRules(out[field]);
    }
  }
  if (isPlainObject(out.secrets) && Array.isArray(out.secrets.patterns)) {
    out.secrets.patterns = withRequiredDefaults(out.secrets.patterns, DEFAULT_CONFIG.secrets.patterns);
  }
  if (isPlainObject(out.fileGuard)) {
    for (const field of ['protectedPaths', 'immutablePaths', 'approvablePaths']) {
      if (Array.isArray(out.fileGuard[field])) {
        out.fileGuard[field] = withRequiredDefaults(out.fileGuard[field], DEFAULT_CONFIG.fileGuard[field]);
      }
    }
  }
  if (isPlainObject(out.antiFakeGreen) && Array.isArray(out.antiFakeGreen.testFilePatterns)) {
    out.antiFakeGreen.testFilePatterns = withRequiredDefaults(
      out.antiFakeGreen.testFilePatterns,
      DEFAULT_CONFIG.antiFakeGreen.testFilePatterns,
    );
  }
  if (isPlainObject(out.semanticReview) && Array.isArray(out.semanticReview.checklist)) {
    out.semanticReview.checklist = withRequiredDefaults(out.semanticReview.checklist, DEFAULT_CONFIG.semanticReview.checklist);
  }
  if (isPlainObject(out.roles) && isPlainObject(out.roles.lead)) {
    for (const field of ['denyTools', 'denyCommands']) {
      if (Array.isArray(out.roles.lead[field])) {
        out.roles.lead[field] = withRequiredDefaults(out.roles.lead[field], DEFAULT_CONFIG.roles.lead[field]);
      }
    }
  }
  if (isPlainObject(out.secrets) && Array.isArray(out.secrets.scanDirs)) {
    out.secrets.scanDirs = withRequiredDefaults(out.secrets.scanDirs, DEFAULT_CONFIG.secrets.scanDirs);
  }
  if (isPlainObject(out.phraseLinter)) {
    for (const category of ['absoluteClaims', 'apologyCheck']) {
      if (!isPlainObject(out.phraseLinter[category])) continue;
      for (const field of ['triggers', 'requiredFields']) {
        if (Array.isArray(out.phraseLinter[category][field])) {
          out.phraseLinter[category][field] = withRequiredDefaults(
            out.phraseLinter[category][field],
            DEFAULT_CONFIG.phraseLinter[category][field],
          );
        }
      }
    }
  }
  if (isPlainObject(out.memoryGuard) && Array.isArray(out.memoryGuard.files)) {
    out.memoryGuard.files = withRequiredDefaults(out.memoryGuard.files, DEFAULT_CONFIG.memoryGuard.files);
  }
  return out;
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
  if (raw.configVersion !== undefined && raw.configVersion !== GENERATED_CONFIG_VERSION) {
    errors.push(`configVersion 必须为 ${GENERATED_CONFIG_VERSION}（当前为 ${JSON.stringify(raw.configVersion)}）`);
  }
  if (raw.mode !== undefined && raw.mode !== 'team' && raw.mode !== 'solo') {
    errors.push(`mode 必须为 "team" 或 "solo"，当前为: ${String(raw.mode)}`);
  }
  validateContractRuleList(errors, 'protectedContracts', raw.protectedContracts);
  validateContractRuleList(errors, 'protectedExclude', raw.protectedExclude);
  if (isStringArray(raw.protectedExclude)) {
    const hasContracts =
      isStringArray(raw.protectedContracts) && raw.protectedContracts.some((item) => item.trim() !== '');
    const baselineProtected = [
      ...DEFAULT_PROTECTED_PATHS,
      'AGENTS.local.md',
      ...(hasContracts ? ['.dsh-gates.json'] : []),
    ];
    for (const item of raw.protectedExclude) {
      const norm = normalizeContractRule(item);
      if (!norm) continue;
      const base = path.posix.basename(norm.replace(/\/+$/, '')).toLowerCase();
      if (base === 'agents.md' || base === 'agents.local.md') {
        errors.push(`protectedExclude 不得豁免必保规则文件：${item}`);
        continue;
      }
      const hit = baselineProtected.find((b) => pathsOverlap(norm, b));
      if (hit) {
        errors.push(`protectedExclude 不得豁免必保基线或自保护配置：${item} 与 ${hit} 重叠`);
      }
    }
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
          } else if (
            roleName === 'lead' &&
            (field === 'denyTools' || field === 'denyCommands') &&
            rule[field] !== undefined
          ) {
            checkRequiredStringArray(
              errors,
              `roles.lead.${field}`,
              rule[field],
              DEFAULT_CONFIG.roles.lead[field],
            );
          }
        }
      }
    }
  }
  if (raw.secrets !== undefined) {
    if (!isPlainObject(raw.secrets)) {
      errors.push('secrets 必须为对象');
    } else {
      const s = raw.secrets;
      checkLockedTrue(errors, 'secrets.enabled', s.enabled);
      checkLockedTrue(errors, 'secrets.checkPrivateIp', s.checkPrivateIp);
      checkLockedTrue(errors, 'secrets.checkPersonalPaths', s.checkPersonalPaths);
      if (s.action !== undefined && s.action !== 'block') {
        errors.push(
          s.action === 'warn'
            ? 'secrets.action 不得降级为 "warn"：凭据命中必须保持 BLOCK'
            : `secrets.action 必须为 "block"（当前为 ${JSON.stringify(s.action)}）`,
        );
      }
      if (
        s.nonCredentialAction !== undefined &&
        s.nonCredentialAction !== 'block' &&
        s.nonCredentialAction !== 'warn'
      ) {
        errors.push(`secrets.nonCredentialAction 必须为 "block" 或 "warn"`);
      }
      if (s.maxFileBytes !== undefined) {
        if (
          typeof s.maxFileBytes !== 'number' ||
          !Number.isFinite(s.maxFileBytes) ||
          s.maxFileBytes < DEFAULT_CONFIG.secrets.maxFileBytes
        ) {
          errors.push(
            `secrets.maxFileBytes 不得低于默认值 ${DEFAULT_CONFIG.secrets.maxFileBytes}（降低上限会跳过超大文件）`,
          );
        }
      }
      if (s.ignorePaths !== undefined) {
        if (!isStringArray(s.ignorePaths)) {
          errors.push('secrets.ignorePaths 必须为字符串数组');
        } else {
          const defaultIgnore = new Set(DEFAULT_CONFIG.secrets.ignorePaths);
          const additions = s.ignorePaths.filter((p) => !defaultIgnore.has(p));
          if (additions.length > 0) {
            errors.push(
              `secrets.ignorePaths 不得新增默认安全基线之外的忽略路径：${additions.join('、')}（只允许缩小忽略范围=更严格）`,
            );
          }
        }
      }
      checkRequiredStringArray(errors, 'secrets.scanDirs', s.scanDirs, DEFAULT_CONFIG.secrets.scanDirs);
      if (s.patterns !== undefined && !Array.isArray(s.patterns)) {
        errors.push('secrets.patterns 必须为数组');
      }
      if (Array.isArray(s.patterns)) {
        for (const pat of s.patterns) {
          if (typeof pat !== 'string') {
            errors.push('secrets.patterns 元素必须为字符串');
            continue;
          }
          if (pat.trim() === '') {
            errors.push('secrets.patterns 不得包含空字符串或空白项');
            continue;
          }
          try {
            new RegExp(pat);
          } catch (err) {
            errors.push(`secrets.patterns 非法正则 "${pat}": ${err.message}`);
          }
        }
        checkRetainsDefaults(errors, 'secrets.patterns', s.patterns, DEFAULT_CONFIG.secrets.patterns);
      }
    }
  }
  if (raw.waivers !== undefined) {
    if (!isPlainObject(raw.waivers)) {
      errors.push('waivers 必须为对象');
    } else {
      checkLockedTrue(errors, 'waivers.enabled', raw.waivers.enabled);
      checkLockedTrue(errors, 'waivers.forbidSilentCarryOver', raw.waivers.forbidSilentCarryOver);
      if (
        raw.waivers.ledgerPath !== undefined &&
        raw.waivers.ledgerPath !== DEFAULT_CONFIG.waivers.ledgerPath
      ) {
        errors.push(
          `waivers.ledgerPath 不得偏离默认豁免台账 ${DEFAULT_CONFIG.waivers.ledgerPath}：更改路径会绕过默认台账检查`,
        );
      }
      if (raw.waivers.requireLedgerFile !== undefined && typeof raw.waivers.requireLedgerFile !== 'boolean') {
        errors.push('waivers.requireLedgerFile 必须为布尔值');
      }
    }
  }
  if (raw.phraseLinter !== undefined) {
    if (!isPlainObject(raw.phraseLinter)) {
      errors.push('phraseLinter 必须为对象');
    } else {
      checkLockedTrue(errors, 'phraseLinter.enabled', raw.phraseLinter.enabled);
      if (
        raw.phraseLinter.action !== undefined &&
        raw.phraseLinter.action !== 'block' &&
        raw.phraseLinter.action !== 'warn'
      ) {
        errors.push(`phraseLinter.action 必须为 "block" 或 "warn"`);
      }
      if (raw.phraseLinter.scanFiles !== undefined && !isStringArray(raw.phraseLinter.scanFiles)) {
        errors.push('phraseLinter.scanFiles 必须为字符串数组');
      }
      if (
        raw.phraseLinter.ignoreCodeBlocks !== undefined &&
        typeof raw.phraseLinter.ignoreCodeBlocks !== 'boolean'
      ) {
        errors.push('phraseLinter.ignoreCodeBlocks 必须为布尔值');
      }
      for (const category of ['absoluteClaims', 'apologyCheck']) {
        const spec = raw.phraseLinter[category];
        if (spec === undefined) continue;
        if (!isPlainObject(spec)) {
          errors.push(`phraseLinter.${category} 必须为对象`);
          continue;
        }
        for (const field of ['triggers', 'requiredFields']) {
          checkRequiredStringArray(
            errors,
            `phraseLinter.${category}.${field}`,
            spec[field],
            DEFAULT_CONFIG.phraseLinter[category][field],
          );
        }
      }
    }
  }
  if (raw.antiFakeGreen !== undefined) {
    if (!isPlainObject(raw.antiFakeGreen)) {
      errors.push('antiFakeGreen 必须为对象');
    } else {
      const af = raw.antiFakeGreen;
      checkLockedTrue(errors, 'antiFakeGreen.enabled', af.enabled);
      checkLockedTrue(errors, 'antiFakeGreen.forbidTestAssertionRemoval', af.forbidTestAssertionRemoval);
      checkLockedTrue(errors, 'antiFakeGreen.treatSkipAsFail', af.treatSkipAsFail);
      if (af.testFilePatterns !== undefined) {
        if (!isStringArray(af.testFilePatterns)) {
          errors.push('antiFakeGreen.testFilePatterns 必须为字符串数组');
        } else {
          for (const pat of af.testFilePatterns) {
            if (pat.trim() === '') {
              errors.push('antiFakeGreen.testFilePatterns 不得包含空字符串或空白项');
              continue;
            }
            try {
              new RegExp(pat);
            } catch (err) {
              errors.push(`antiFakeGreen.testFilePatterns 非法正则 "${pat}": ${err.message}`);
            }
          }
          checkRetainsDefaults(
            errors,
            'antiFakeGreen.testFilePatterns',
            af.testFilePatterns,
            DEFAULT_CONFIG.antiFakeGreen.testFilePatterns,
          );
        }
      }
    }
  }
  if (raw.fileGuard !== undefined) {
    if (!isPlainObject(raw.fileGuard)) {
      errors.push('fileGuard 必须为对象');
    } else {
      const fg = raw.fileGuard;
      checkLockedTrue(errors, 'fileGuard.enabled', fg.enabled);
      if (
        fg.humanApproval !== undefined &&
        fg.humanApproval !== 'ask' &&
        fg.humanApproval !== 'deny'
      ) {
        errors.push('fileGuard.humanApproval 必须为 "ask" 或 "deny"');
      }
      for (const field of ['protectedPaths', 'immutablePaths', 'approvablePaths']) {
        if (fg[field] !== undefined && !isStringArray(fg[field])) {
          errors.push(`fileGuard.${field} 必须为字符串数组`);
        }
      }
      if (isStringArray(fg.protectedPaths)) {
        checkNonBlankStrings(errors, 'fileGuard.protectedPaths', fg.protectedPaths);
        checkRetainsDefaults(errors, 'fileGuard.protectedPaths', fg.protectedPaths, DEFAULT_CONFIG.fileGuard.protectedPaths);
      }
      if (isStringArray(fg.immutablePaths)) {
        checkNonBlankStrings(errors, 'fileGuard.immutablePaths', fg.immutablePaths);
        checkRetainsDefaults(errors, 'fileGuard.immutablePaths', fg.immutablePaths, DEFAULT_CONFIG.fileGuard.immutablePaths);
      }
      if (isStringArray(fg.approvablePaths)) {
        checkRetainsDefaults(errors, 'fileGuard.approvablePaths', fg.approvablePaths, DEFAULT_CONFIG.fileGuard.approvablePaths);
        const effectiveImmutable = [
          ...new Set([
            ...DEFAULT_CONFIG.fileGuard.immutablePaths,
            ...(isStringArray(fg.immutablePaths) ? fg.immutablePaths : []),
          ]),
        ];
        for (const approvable of fg.approvablePaths) {
          if (!approvable.trim()) {
            errors.push('fileGuard.approvablePaths 不得包含空路径');
            continue;
          }
          const hit = effectiveImmutable.find((immutable) => pathsOverlap(approvable, immutable));
          if (hit) {
            errors.push(`fileGuard.approvablePaths 不得把 immutable 路径变为可审批：${approvable} 与 ${hit} 重叠`);
          }
        }
      }
    }
  }
  if (raw.acceptance !== undefined) {
    if (!isPlainObject(raw.acceptance)) {
      errors.push('acceptance 必须为对象');
    } else {
      checkLockedTrue(errors, 'acceptance.enabled', raw.acceptance.enabled);
      if (raw.acceptance.items !== undefined && !Array.isArray(raw.acceptance.items)) {
        errors.push('acceptance.items 必须为数组');
      }
      if (
        raw.acceptance.filePath !== undefined &&
        raw.acceptance.filePath !== DEFAULT_CONFIG.acceptance.filePath
      ) {
        errors.push(
          `acceptance.filePath 不得偏离默认验收契约路径 ${DEFAULT_CONFIG.acceptance.filePath}：更改路径会绕过默认外部契约检查`,
        );
      }
    }
  }
  if (raw.memoryGuard !== undefined) {
    if (!isPlainObject(raw.memoryGuard)) {
      errors.push('memoryGuard 必须为对象');
    } else {
      const mg = raw.memoryGuard;
      checkLockedTrue(errors, 'memoryGuard.enabled', mg.enabled);
      for (const field of ['maxLines', 'maxBytes']) {
        if (mg[field] === undefined) continue;
        const defaultValue = DEFAULT_CONFIG.memoryGuard[field];
        if (
          typeof mg[field] !== 'number' ||
          !Number.isInteger(mg[field]) ||
          mg[field] < 1 ||
          mg[field] > defaultValue
        ) {
          errors.push(
            `memoryGuard.${field} 不得比默认值 ${defaultValue} 更宽松（当前为 ${JSON.stringify(mg[field])}，只允许调小）`,
          );
        }
      }
      checkRequiredStringArray(errors, 'memoryGuard.files', mg.files, DEFAULT_CONFIG.memoryGuard.files);
      if (mg.action !== undefined && mg.action !== 'warn' && mg.action !== 'block') {
        errors.push('memoryGuard.action 必须为 "warn" 或 "block"');
      }
    }
  }
  if (raw.semanticReview !== undefined) {
    if (!isPlainObject(raw.semanticReview)) {
      errors.push('semanticReview 必须为对象');
    } else {
      checkLockedTrue(errors, 'semanticReview.enabled', raw.semanticReview.enabled);
      if (raw.semanticReview.checklist !== undefined) {
        if (!isStringArray(raw.semanticReview.checklist)) {
          errors.push('semanticReview.checklist 必须为字符串数组');
        } else {
          checkNonBlankStrings(errors, 'semanticReview.checklist', raw.semanticReview.checklist);
          checkRetainsDefaults(
            errors,
            'semanticReview.checklist',
            raw.semanticReview.checklist,
            DEFAULT_CONFIG.semanticReview.checklist,
          );
        }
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
    const migration = migrateLegacyGateConfig(raw);
    const candidate = migration.config;
    const validationErrors = validateGateConfig(candidate);
    errors.push(...validationErrors);
    if (validationErrors.length === 0) {
      merged = mergeConfig(merged, normalizeAcceptedConfig(candidate));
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
