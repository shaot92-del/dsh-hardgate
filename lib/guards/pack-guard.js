// 发版打包防漏/防泄密检查器（check-pack）：
// 实际运行受信任系统 npm-cli.js 的 `npm pack --ignore-scripts` 生成真实 tarball 到临时目录，
// 用 Node 内置 zlib 安全解包（不执行任何包脚本、不跟随链接、拒绝越界路径），
// 校验解包后的 package/LICENSE 与 package.json/main/bin/exports 声明的入口存在且非空、
// 打包清单与解包内容一致、未误带内部/敏感产物（.dsh/、.env、*.key、docs/issues/ 等），
// 并检查解包内容中的本机绝对路径/凭据形态，以及版本号与 git tag 是否对齐
// （--tag/expectedTag 只做期望标签字符串核对；未显式传入时只读核对 HEAD 上的真实 git tag）。
// 任何校验/解包/npm 调用失败都 fail-closed 返回 BLOCK；版本/tag 未确认（无 tag、tag 不匹配、
// 非 git 目录或 git 读取失败/超时）仅返回 WARN，且未成功读取实际 tag 时 gitTagChecked=false。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const FORBIDDEN_PATTERNS = [
  { label: '.dsh/ 内部审计与报告目录', re: /(^|\/)\.dsh(\/|$)/i },
  { label: '.env 环境变量文件', re: /(^|\/)\.env(\.[^/]+)?$/i },
  { label: 'npm 凭据配置文件 .npmrc', re: /(^|\/)\.npmrc$/i },
  { label: '私钥或证书文件', re: /\.(pem|key|p12|pfx)$/i },
  { label: '.git 版本库目录', re: /(^|\/)\.git(\/|$)/i },
  { label: '内部问题单目录 docs/issues/', re: /(^|\/)docs\/issues(\/|$)/i },
  { label: '内部修复简报 HARDGATE_*BRIEF*', re: /(^|\/)HARDGATE_[^/]*BRIEF/i },
];

const EXAMPLE_MARKER_RE = /(?:hardgate-ignore|example|placeholder|<your[-_a-z0-9]*>|xxx{2,})/i;
const CONTENT_RULES = [
  { label: '本机用户目录绝对路径', re: /(?:[A-Za-z]:[\\/]Users[\\/][^\\/\s"'`<>|]+|\/(?:Users|home)\/[^/\s"'`<>|]+)/g },
  { label: '疑似 API 密钥/Token 明文', re: /\b(?:sk|nt|rk)_[A-Za-z0-9_-]{10,}\b/g },
  { label: '疑似 Authorization Bearer 凭据', re: /Authorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{12,}/gi },
  { label: '疑似 channelSecrets 明文赋值', re: /channelSecrets\s*[:=]\s*["'{\[]/g },
];

const PACK_TIMEOUT_MS = 60000;
const MAX_UNPACKED_BYTES = 64 * 1024 * 1024;
const MAX_ARCHIVE_FILES = 5000;
const MAX_SCAN_FILE_BYTES = 4 * 1024 * 1024;

function normalizePkgRel(raw) {
  return String(raw || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
}

function collectExportsPaths(exportsField, out = []) {
  if (!exportsField) return out;
  if (typeof exportsField === 'string') {
    out.push(normalizePkgRel(exportsField));
    return out;
  }
  if (typeof exportsField === 'object') {
    for (const val of Object.values(exportsField)) {
      collectExportsPaths(val, out);
    }
  }
  return out;
}

function collectDeclaredEntryPaths(pkg) {
  const entries = new Set();
  if (typeof pkg.main === 'string' && pkg.main.trim()) {
    entries.add(normalizePkgRel(pkg.main));
  }
  if (typeof pkg.bin === 'string' && pkg.bin.trim()) {
    entries.add(normalizePkgRel(pkg.bin));
  } else if (pkg.bin && typeof pkg.bin === 'object') {
    for (const v of Object.values(pkg.bin)) {
      if (typeof v === 'string' && v.trim()) entries.add(normalizePkgRel(v));
    }
  }
  for (const p of collectExportsPaths(pkg.exports)) {
    if (p && !p.includes('*')) entries.add(p);
  }
  return [...entries];
}

function parsePackResult(stdout) {
  const text = String(stdout || '').trim();
  if (!text) return null;
  const parsed = JSON.parse(text);
  const item = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!item || !Array.isArray(item.files)) return null;
  return {
    filename: typeof item.filename === 'string' ? item.filename : '',
    files: item.files
      .map((f) => ({
        path: normalizePkgRel(f && f.path),
        size: Number(f && f.size),
      }))
      .filter((f) => f.path),
  };
}

function readHeadTags(projectRoot) {
  const res = spawnSync('git', ['tag', '--points-at', 'HEAD'], {
    cwd: projectRoot,
    env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(projectRoot) },
    encoding: 'utf8',
    timeout: 10000,
    windowsHide: true,
  });
  if (res.error) {
    return { tags: [], error: res.error.code || '无法启动 git' };
  }
  if (res.status !== 0) {
    return { tags: [], error: `git tag 退出码 ${res.status === null ? '超时/被终止' : res.status}` };
  }
  const tags = [
    ...new Set(
      String(res.stdout || '')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  ].sort();
  return { tags, error: null };
}

function resolveTrustedNpmCli(projectRoot) {
  const absRoot = path.resolve(projectRoot || process.cwd());
  const candidates = [];
  const nodeDir = path.dirname(process.execPath);
  candidates.push(
    path.join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  );
  // Only trust npm_execpath when it really points at npm's own CLI entry (never npm.cmd/pnpm/yarn).
  const envExec = process.env.npm_execpath;
  if (typeof envExec === 'string' && /^npm-cli\.js$/i.test(path.basename(envExec))) {
    candidates.push(path.resolve(envExec));
  }
  for (const cand of candidates) {
    try {
      const relToRepo = path.relative(absRoot, cand);
      const insideRepo = relToRepo === '' || (!relToRepo.startsWith('..') && !path.isAbsolute(relToRepo));
      if (insideRepo) continue;
      if (fs.existsSync(cand) && fs.lstatSync(cand).isFile()) {
        return cand;
      }
    } catch {
      /* continue */
    }
  }
  return null;
}

function makeBaseResult(absRoot, pkg = {}) {
  return {
    tool: 'dsh-hardgate',
    command: 'check-pack',
    projectRoot: absRoot,
    packageName: typeof pkg.name === 'string' ? pkg.name : '',
    packageVersion: typeof pkg.version === 'string' ? pkg.version.trim() : '',
    status: 'PASS',
    skipped: false,
    reason: '',
    packedCount: 0,
    declaredEntries: [],
    missingEntries: [],
    forbiddenFiles: [],
    contentFindings: [],
    unpackMismatch: { onlyInPackList: [], onlyInTarball: [] },
    blockingReasons: [],
    licenseCheck: { status: 'UNVERIFIED', message: '未执行校验' },
    unpackedVerified: false,
    unpackMode: 'none',
    tarball: null,
    versionCheck: { status: 'PASS', message: '未完成打包校验' },
  };
}

function blockResult(base, reason, extra = {}) {
  return {
    ...base,
    ...extra,
    status: 'BLOCK',
    skipped: false,
    reason,
    blockingReasons: extra.blockingReasons || [reason],
  };
}

function computeVersionCheck(absRoot, pkg, options) {
  const pkgVersion = typeof pkg.version === 'string' ? pkg.version.trim() : '';
  const expectedTag = typeof options.expectedTag === 'string' ? options.expectedTag.trim() : '';
  if (expectedTag) {
    const normalizedTag = expectedTag.replace(/^v/i, '');
    if (normalizedTag !== pkgVersion) {
      return {
        status: 'BLOCK',
        mode: 'expected-tag',
        expectedTag,
        packageVersion: pkgVersion,
        gitTagChecked: false,
        headTags: null,
        message: `期望 tag ${expectedTag} 与 package.json 版本 ${pkgVersion} 不一致`,
      };
    }
    return {
      status: 'PASS',
      mode: 'expected-tag',
      expectedTag,
      packageVersion: pkgVersion,
      gitTagChecked: false,
      headTags: null,
      message: `期望 tag ${expectedTag} 与 package.json 版本 ${pkgVersion} 一致（仅字符串核对，不检查实际 git tag）`,
    };
  }
  const { tags: headTags, error } = readHeadTags(absRoot);
  const base = {
    mode: 'head-tag',
    expectedTag: null,
    packageVersion: pkgVersion,
    gitTagChecked: !error,
    headTags: error ? null : headTags,
  };
  if (error) {
    return {
      ...base,
      status: 'WARN',
      message: `无法读取当前 HEAD 的 git tag（${error}），未能确认 package.json 版本 ${pkgVersion || '<empty>'} 是否与发布标签一致（未阻塞）`,
    };
  }
  if (headTags.length === 0) {
    return {
      ...base,
      status: 'WARN',
      message: `当前 HEAD 没有 git tag，未能确认 package.json 版本 ${pkgVersion || '<empty>'} 是否与发布标签一致（未阻塞；打 tag 前属正常）`,
    };
  }
  const matched = headTags.filter((t) => t.replace(/^v/i, '') === pkgVersion);
  if (matched.length === 0) {
    return {
      ...base,
      status: 'WARN',
      message: `当前 HEAD 的 git tag（${headTags.join(', ')}）与 package.json 版本 ${pkgVersion || '<empty>'} 不一致（未阻塞）`,
    };
  }
  return {
    ...base,
    status: 'PASS',
    message: `当前 HEAD 的 git tag（${matched.join(', ')}）与 package.json 版本 ${pkgVersion} 一致（实际 git tag 核对）`,
  };
}

function collectForbidden(files) {
  const out = [];
  for (const file of files) {
    const hit = FORBIDDEN_PATTERNS.find((rule) => rule.re.test(file));
    if (hit) out.push({ file, rule: hit.label });
  }
  return out;
}

function evaluateVirtualPack(absRoot, pkg, options) {
  const base = makeBaseResult(absRoot, pkg);
  const packedFiles = options.packFilesOverride.map(normalizePkgRel).filter(Boolean);
  const packedSet = new Set(packedFiles);
  const declaredEntries = collectDeclaredEntryPaths(pkg);
  const missingEntries = declaredEntries.filter((entry) => !packedSet.has(entry));
  const licensePresent = packedSet.has('LICENSE');
  const licenseCheck = licensePresent
    ? { status: 'PASS', message: '打包文件清单包含 LICENSE' }
    : {
        status: 'BLOCK',
        exists: false,
        bytes: 0,
        message: '打包文件清单缺少 LICENSE（package.json files 白名单必须包含 LICENSE）',
      };
  const forbiddenFiles = collectForbidden(packedFiles);
  const versionCheck = computeVersionCheck(absRoot, pkg, options);
  const blockingReasons = [];
  if (missingEntries.length > 0) blockingReasons.push(`漏打入口文件：${missingEntries.join('、')}`);
  if (licenseCheck.status === 'BLOCK') blockingReasons.push(licenseCheck.message);
  if (forbiddenFiles.length > 0) blockingReasons.push(`误带禁止/敏感文件 ${forbiddenFiles.length} 个`);
  if (versionCheck.status === 'BLOCK') blockingReasons.push(versionCheck.message);
  const status = blockingReasons.length > 0 ? 'BLOCK' : versionCheck.status === 'WARN' ? 'WARN' : 'PASS';
  return {
    ...base,
    status,
    packedCount: packedFiles.length,
    declaredEntries,
    missingEntries,
    forbiddenFiles,
    licenseCheck,
    versionCheck,
    blockingReasons,
    unpackedVerified: false,
    unpackMode: 'virtual-override',
    unpackMismatch: { onlyInPackList: [], onlyInTarball: [], skipped: true },
  };
}

function readTarString(buf, start, length) {
  let end = start;
  const max = start + length;
  while (end < max && buf[end] !== 0) end++;
  return buf.subarray(start, end).toString('utf8');
}

function isZeroBlock(buf, offset) {
  for (let i = offset; i < offset + 512; i++) {
    if (buf[i] !== 0) return false;
  }
  return true;
}

function parseTarSize(raw) {
  const s = raw.replace(/\0.*$/, '').trim();
  if (!s) return 0;
  if (!/^[0-7]+$/.test(s)) throw new Error('不支持的 tar size 字段');
  const n = parseInt(s, 8);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('tar size 超出安全范围');
  return n;
}

function parsePaxRecords(data) {
  const out = {};
  const text = data.toString('utf8');
  let i = 0;
  while (i < text.length) {
    const sp = text.indexOf(' ', i);
    if (sp === -1) throw new Error('非法 PAX 记录');
    const len = Number(text.slice(i, sp));
    if (!Number.isInteger(len) || len <= 0 || i + len > text.length) throw new Error('非法 PAX 记录长度');
    const full = text.slice(i, i + len);
    const body = full.slice(sp - i + 1);
    const rec = body.endsWith('\n') ? body.slice(0, -1) : body;
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    i += len;
  }
  return out;
}

// Minimal, zero-dependency tar reader/extractor with strict path and type validation.
function parseTarArchive(tarBuf) {
  const entries = [];
  let offset = 0;
  let paxPath = null;
  let longName = null;
  while (offset + 512 <= tarBuf.length) {
    if (isZeroBlock(tarBuf, offset)) break;
    const header = tarBuf.subarray(offset, offset + 512);
    const rawName = readTarString(header, 0, 100);
    const prefix = readTarString(header, 345, 155);
    const size = parseTarSize(readTarString(header, 124, 12));
    const typeFlag = String.fromCharCode(header[156]);
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tarBuf.length) throw new Error('tar 归档数据截断');
    const data = tarBuf.subarray(dataStart, dataEnd);
    offset = dataStart + Math.ceil(size / 512) * 512;
    if (typeFlag === 'x' || typeFlag === 'g') {
      const records = parsePaxRecords(data);
      if (typeFlag === 'x' && typeof records.path === 'string') paxPath = records.path;
      continue;
    }
    if (typeFlag === 'L') {
      longName = data.toString('utf8').replace(/\0+$/g, '');
      continue;
    }
    if (typeFlag === 'K') continue;
    let name = prefix && !rawName.startsWith('/') ? `${prefix}/${rawName}` : rawName;
    if (paxPath) {
      name = paxPath;
      paxPath = null;
    }
    if (longName) {
      name = longName;
      longName = null;
    }
    entries.push({ name, typeFlag: typeFlag === '\0' ? '0' : typeFlag, size, data });
    if (entries.length > MAX_ARCHIVE_FILES) throw new Error(`tar 归档条目数超过上限 ${MAX_ARCHIVE_FILES}`);
  }
  return entries;
}

function extractTarArchive(tarBuf, extractRoot) {
  const entries = parseTarArchive(tarBuf);
  fs.mkdirSync(extractRoot, { recursive: true });
  const files = [];
  const seen = new Set();
  let totalBytes = 0;
  for (const entry of entries) {
    if (entry.typeFlag === '5') continue;
    if (entry.typeFlag !== '0') {
      throw new Error(`不支持的 tar 条目类型 "${entry.typeFlag}"：${entry.name.slice(0, 120)}`);
    }
    const name = entry.name;
    if (
      !name ||
      name.includes('\\') ||
      name.includes('\0') ||
      name.startsWith('/') ||
      /^[A-Za-z]:/.test(name)
    ) {
      throw new Error(`不安全的归档路径：${name.slice(0, 120)}`);
    }
    const parts = name.split('/');
    if (parts.some((p) => p === '' || p === '.' || p === '..')) {
      throw new Error(`不安全的归档路径：${name.slice(0, 120)}`);
    }
    if (parts[0] !== 'package' || parts.length < 2) {
      throw new Error(`归档条目不在 package/ 下：${name.slice(0, 120)}`);
    }
    const rel = parts.slice(1).join('/');
    if (seen.has(rel)) throw new Error(`归档包含重复条目：${rel}`);
    seen.add(rel);
    const dest = path.resolve(extractRoot, rel);
    const relCheck = path.relative(extractRoot, dest).replace(/\\/g, '/');
    if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck) || relCheck !== rel) {
      throw new Error(`归档路径越界：${name.slice(0, 120)}`);
    }
    totalBytes += entry.size;
    if (totalBytes > MAX_UNPACKED_BYTES) throw new Error(`解包内容超过大小上限 ${MAX_UNPACKED_BYTES} 字节`);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, entry.data, { flag: 'wx' });
    files.push(rel);
  }
  return files;
}

function scanUnpackedContent(extractRoot, files) {
  const findings = [];
  for (const rel of files) {
    const abs = path.join(extractRoot, rel);
    let buf;
    try {
      buf = fs.readFileSync(abs);
    } catch {
      continue;
    }
    if (buf.length === 0 || buf.length > MAX_SCAN_FILE_BYTES) continue;
    if (buf.subarray(0, Math.min(buf.length, 4096)).includes(0)) continue;
    const lines = buf.toString('utf8').split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (!line || EXAMPLE_MARKER_RE.test(line)) continue;
      for (const rule of CONTENT_RULES) {
        rule.re.lastIndex = 0;
        let match;
        while ((match = rule.re.exec(line)) !== null) {
          const raw = match[0];
          const redacted = raw.length <= 6 ? '***' : `${raw.slice(0, 4)}***${raw.slice(-2)}`;
          findings.push({ file: rel, line: idx + 1, rule: rule.label, redacted });
          if (match[0].length === 0) rule.re.lastIndex++;
          if (findings.length >= 100) return findings;
        }
      }
    }
  }
  return findings;
}

function evaluateRealPack(absRoot, pkg, options) {
  const base = makeBaseResult(absRoot, pkg);
  const npmCli = resolveTrustedNpmCli(absRoot);
  if (!npmCli) {
    return blockResult(
      base,
      '未找到受信任的系统 npm-cli.js（拒绝通过 shell 调用仓库本地 npm/npm.cmd 以防供应链 RCE）。',
      { versionCheck: { status: 'PASS', message: '未完成打包校验' } },
    );
  }
  let tmpDir = null;
  try {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hardgate-pack-'));
    const packRes = spawnSync(
      process.execPath,
      [npmCli, 'pack', '--json', '--ignore-scripts', '--pack-destination', tmpDir],
      {
        cwd: absRoot,
        env: { ...process.env, npm_config_ignore_scripts: 'true' },
        encoding: 'utf8',
        shell: false,
        timeout: PACK_TIMEOUT_MS,
        maxBuffer: 8 * 1024 * 1024,
        windowsHide: true,
      },
    );
    if (packRes.error || packRes.status !== 0) {
      const detail =
        (packRes.error && (packRes.error.code === 'ETIMEDOUT' ? `超时（${PACK_TIMEOUT_MS}ms）` : packRes.error.message)) ||
        packRes.stderr ||
        `exit ${packRes.status}`;
      return blockResult(base, `npm pack --ignore-scripts 执行失败：${detail}`, {
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }
    let parsed;
    try {
      parsed = parsePackResult(packRes.stdout);
    } catch (err) {
      return blockResult(base, `无法解析 npm pack 输出 JSON：${err.message}`, {
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }
    if (!parsed) {
      return blockResult(base, 'npm pack 未返回有效文件列表。', {
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }
    const filename = parsed.filename;
    if (
      !filename ||
      filename !== path.basename(filename) ||
      filename.includes('/') ||
      filename.includes('\\') ||
      !filename.endsWith('.tgz')
    ) {
      return blockResult(base, `npm pack 返回了不安全的 tarball 文件名：${String(filename).slice(0, 120)}`, {
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }
    const tarballPath = path.join(tmpDir, filename);
    let tarStat;
    try {
      tarStat = fs.lstatSync(tarballPath);
    } catch {
      return blockResult(base, `npm pack 未生成真实 tarball：${filename}`, {
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }
    if (!tarStat.isFile() || tarStat.size <= 0) {
      return blockResult(base, `npm pack 生成的 tarball 不是非空普通文件：${filename}`, {
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }
    const tgzBuf = fs.readFileSync(tarballPath);
    let tarBuf;
    try {
      tarBuf = zlib.gunzipSync(tgzBuf, { maxOutputLength: MAX_UNPACKED_BYTES + 2 * 1024 * 1024 });
    } catch (err) {
      return blockResult(base, `tarball 解压失败：${err.message}`, {
        tarball: { filename, sizeBytes: tgzBuf.length },
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }
    const extractRoot = path.join(tmpDir, 'extracted');
    let extractedFiles;
    try {
      extractedFiles = extractTarArchive(tarBuf, extractRoot);
    } catch (err) {
      return blockResult(base, `安全解包失败：${err.message}`, {
        tarball: { filename, sizeBytes: tgzBuf.length },
        versionCheck: { status: 'PASS', message: '未完成打包校验' },
      });
    }

    const packFiles = parsed.files.map((f) => f.path).filter(Boolean);
    const packSet = new Set(packFiles);
    const extractedSet = new Set(extractedFiles);
    const onlyInPackList = [...packSet].filter((f) => !extractedSet.has(f)).sort();
    const onlyInTarball = [...extractedSet].filter((f) => !packSet.has(f)).sort();
    const unpackMismatch = { onlyInPackList, onlyInTarball };
    const tarball = {
      filename,
      sizeBytes: tgzBuf.length,
      packListedFiles: packFiles.length,
      unpackedFiles: extractedFiles.length,
    };
    const blockingReasons = [];
    if (onlyInPackList.length > 0 || onlyInTarball.length > 0) {
      blockingReasons.push(
        `打包文件清单与解包内容不一致（仅清单 ${onlyInPackList.length} 个，仅 tarball ${onlyInTarball.length} 个）`,
      );
    }

    let packedPkg = null;
    try {
      const packedPkgPath = path.join(extractRoot, 'package.json');
      const pst = fs.lstatSync(packedPkgPath);
      if (!pst.isFile()) throw new Error('不是普通文件');
      packedPkg = JSON.parse(fs.readFileSync(packedPkgPath, 'utf8'));
    } catch (err) {
      blockingReasons.push(`解包后的 package/package.json 缺失或无法解析：${err.message}`);
    }
    if (
      packedPkg &&
      ((typeof packedPkg.name === 'string' ? packedPkg.name : '') !== (typeof pkg.name === 'string' ? pkg.name : '') ||
        String(packedPkg.version || '') !== String(pkg.version || ''))
    ) {
      blockingReasons.push('解包后的 package.json 的 name/version 与源 package.json 不一致');
    }

    let licenseCheck;
    try {
      const licensePath = path.join(extractRoot, 'LICENSE');
      const lst = fs.lstatSync(licensePath);
      if (!lst.isFile()) throw new Error('不是普通文件');
      const licenseText = fs.readFileSync(licensePath, 'utf8');
      if (lst.size <= 0 || licenseText.trim().length === 0) throw new Error('文件为空');
      licenseCheck = {
        status: 'PASS',
        exists: true,
        bytes: lst.size,
        message: `解包后的 package/LICENSE 存在且非空（${lst.size} 字节）`,
      };
    } catch (err) {
      licenseCheck = {
        status: 'BLOCK',
        exists: false,
        bytes: 0,
        message: `解包后的 package/LICENSE 缺失或为空：${err.message}`,
      };
      blockingReasons.push(licenseCheck.message);
    }

    const declaredEntries = collectDeclaredEntryPaths(packedPkg || pkg);
    const missingEntries = declaredEntries.filter((entry) => {
      if (!extractedSet.has(entry)) return true;
      try {
        return !fs.lstatSync(path.join(extractRoot, entry)).isFile();
      } catch {
        return true;
      }
    });
    if (missingEntries.length > 0) blockingReasons.push(`漏打入口文件：${missingEntries.join('、')}`);

    const allFilesForRules = [...new Set([...packFiles, ...extractedFiles])];
    const forbiddenFiles = collectForbidden(allFilesForRules);
    if (forbiddenFiles.length > 0) blockingReasons.push(`误带禁止/敏感文件 ${forbiddenFiles.length} 个`);
    const contentFindings = scanUnpackedContent(extractRoot, extractedFiles);
    if (contentFindings.length > 0) {
      blockingReasons.push(`解包内容中发现 ${contentFindings.length} 处本机路径/敏感信息形态（已打码）`);
    }

    if (onlyInPackList.length === 0 && onlyInTarball.length === 0) {
      const sizeMismatches = [];
      for (const f of parsed.files) {
        if (!f.path || !Number.isFinite(f.size) || f.size < 0) continue;
        try {
          const st = fs.lstatSync(path.join(extractRoot, f.path));
          if (st.size !== f.size) sizeMismatches.push(f.path);
        } catch {
          /* missing already reported */
        }
      }
      if (sizeMismatches.length > 0) {
        blockingReasons.push(`打包清单记录的文件大小与解包结果不一致：${sizeMismatches.slice(0, 5).join('、')}`);
      }
    }

    const versionCheck = computeVersionCheck(absRoot, pkg, options);
    if (versionCheck.status === 'BLOCK') blockingReasons.push(versionCheck.message);

    const status = blockingReasons.length > 0 ? 'BLOCK' : versionCheck.status === 'WARN' ? 'WARN' : 'PASS';
    return {
      ...base,
      status,
      packedCount: packFiles.length,
      declaredEntries,
      missingEntries,
      forbiddenFiles,
      contentFindings,
      unpackMismatch,
      licenseCheck,
      unpackedVerified: true,
      unpackMode: 'tarball',
      tarball,
      versionCheck,
      blockingReasons,
      reason: blockingReasons[0] || '',
    };
  } catch (err) {
    return blockResult(base, `check-pack 内部异常（fail-closed）：${err && err.message ? err.message : String(err)}`, {
      versionCheck: { status: 'PASS', message: '未完成打包校验' },
    });
  } finally {
    if (tmpDir) {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
      } catch {
        /* best-effort cleanup; never hide the check result */
      }
    }
  }
}

/**
 * 校验 npm pack 产物完整性、隐私安全性与版本/tag 对齐情况。
 * 默认真实执行 `npm pack --ignore-scripts` 到临时目录并解包逐项校验；
 * 传入 packFilesOverride 时保留旧接口，只做清单级校验（不生成/解包 tarball）。
 * @param {string} projectRoot
 * @param {{ expectedTag?: string, packFilesOverride?: string[] }} [options]
 */
export function checkPackIntegrity(projectRoot, options = {}) {
  const absRoot = path.resolve(projectRoot || process.cwd());
  const pkgPath = path.join(absRoot, 'package.json');
  if (!fs.existsSync(pkgPath)) {
    return {
      tool: 'dsh-hardgate',
      command: 'check-pack',
      projectRoot: absRoot,
      status: 'PASS',
      skipped: true,
      reason: '未检测到 package.json，跳过 npm 打包检查。',
      packedCount: 0,
      missingEntries: [],
      forbiddenFiles: [],
      versionCheck: { status: 'PASS', message: '无 package.json' },
    };
  }

  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  } catch (err) {
    return {
      ...makeBaseResult(absRoot, {}),
      status: 'BLOCK',
      skipped: false,
      reason: `package.json 解析失败：${err.message}`,
      versionCheck: { status: 'BLOCK', message: '无法读取版本号' },
      blockingReasons: [`package.json 解析失败：${err.message}`],
    };
  }

  if (Array.isArray(options.packFilesOverride)) {
    return evaluateVirtualPack(absRoot, pkg, options);
  }
  return evaluateRealPack(absRoot, pkg, options);
}

/**
 * 将 check-pack 结果渲染为大白话摘要。
 * @param {object} res
 * @returns {string}
 */
export function formatPackGuardMarkdown(res = {}) {
  if (res.skipped) {
    return `✅ ${res.reason}`;
  }
  const headline =
    res.status === 'BLOCK'
      ? '🛑 打包检查已拦下：发包前必须先修好以下问题'
      : res.status === 'WARN'
        ? '⚠️ 打包基本正常，但有版本提醒'
        : res.unpackedVerified
          ? `✅ 打包检查通过：真实 npm pack 生成 tarball 并解包校验，共 ${res.packedCount} 个文件，入口与 LICENSE 齐全、无敏感残留`
          : `✅ 打包检查通过：共 ${res.packedCount} 个文件，入口与 LICENSE 齐全、无敏感残留`;

  const lines = [headline];
  if (res.licenseCheck && res.licenseCheck.status === 'BLOCK') {
    lines.push(`- 🛑 LICENSE 检查：${res.licenseCheck.message}`);
  }
  if (
    res.unpackMismatch &&
    ((res.unpackMismatch.onlyInPackList && res.unpackMismatch.onlyInPackList.length > 0) ||
      (res.unpackMismatch.onlyInTarball && res.unpackMismatch.onlyInTarball.length > 0))
  ) {
    lines.push(
      `- 🛑 打包清单与解包内容不一致：仅清单 ${res.unpackMismatch.onlyInPackList.join('、') || '无'}；仅 tarball ${res.unpackMismatch.onlyInTarball.join('、') || '无'}`,
    );
  }
  if (res.missingEntries && res.missingEntries.length > 0) {
    lines.push(`- 🛑 漏打入口文件：${res.missingEntries.join('、')}（请检查 package.json 的 files 字段）`);
  }
  if (res.forbiddenFiles && res.forbiddenFiles.length > 0) {
    for (const f of res.forbiddenFiles) {
      lines.push(`- 🛑 误带敏感/内部文件：${f.file}（命中：${f.rule}）`);
    }
  }
  if (res.contentFindings && res.contentFindings.length > 0) {
    for (const f of res.contentFindings.slice(0, 10)) {
      lines.push(`- 🛑 解包内容含敏感信息形态：${f.file}:${f.line}（${f.rule}，已打码 ${f.redacted}）`);
    }
  }
  if (res.tarball) {
    lines.push(
      `- ✅ 真实 tarball 解包校验：${res.tarball.filename}（${res.tarball.sizeBytes} 字节；打包清单 ${res.tarball.packListedFiles} 个文件，解包 ${res.tarball.unpackedFiles} 个文件）`,
    );
  } else if (res.unpackedVerified === false) {
    lines.push('- ℹ️ 本次为 packFilesOverride 虚拟清单校验（未生成/解包真实 tarball）');
  }
  if (res.versionCheck && res.versionCheck.message) {
    const icon = res.versionCheck.status === 'BLOCK' ? '🛑' : res.versionCheck.status === 'WARN' ? '⚠️' : '✅';
    lines.push(`- ${icon} 版本对齐：${res.versionCheck.message}`);
  }
  if (res.reason) {
    lines.push(`- 说明：${res.reason}`);
  }
  return lines.join('\n');
}
