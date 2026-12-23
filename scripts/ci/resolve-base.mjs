#!/usr/bin/env node
// 解析 test-integrity 的受信任基线并验证它确实存在于 git 对象库（Fail-Closed）。
// 基线来源：
//   pull_request      -> github.event.pull_request.base.sha
//   push              -> github.event.before
//   workflow_dispatch -> 可选 inputs.base_ref；为空时用 origin/<default_branch>
// 空值、全 0 占位 SHA、格式非法、git cat-file -e 不存在或 git 异常均返回非零。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const GIT_TIMEOUT_MS = 15000;
const FULL_SHA_RE = /^[0-9a-f]{40}$/i;
const ALL_ZERO_RE = /^0+$/;
const UNSAFE_REF_RE = /[\s\x00-\x1f\x7f]/;

function failure(code, error) {
  return { ok: false, code, error };
}

/**
 * 纯函数：按事件类型解析基线引用（不访问 git）。
 * @param {{
 *   eventName?: string,
 *   pullRequestBaseSha?: string,
 *   pushBefore?: string,
 *   workflowDispatchInput?: string,
 *   defaultBranch?: string,
 * }} input
 * @returns {{ ok: true, eventName: string, baseRef: string, source: string } | { ok: false, code: string, error: string }}
 */
export function resolveBaseRef(input = {}) {
  const eventName = String(input.eventName ?? '').trim();

  if (eventName === 'pull_request') {
    const raw = String(input.pullRequestBaseSha ?? '').trim();
    if (!raw) return failure('EMPTY_BASE', 'pull_request 基线为空（github.event.pull_request.base.sha 缺失）');
    if (ALL_ZERO_RE.test(raw)) return failure('ZERO_BASE', 'pull_request 基线为全 0 占位 SHA，拒绝放行');
    if (!FULL_SHA_RE.test(raw)) return failure('INVALID_BASE_SHA', `pull_request 基线不是 40 位十六进制 SHA：${raw}`);
    return { ok: true, eventName, baseRef: raw.toLowerCase(), source: 'github.event.pull_request.base.sha' };
  }

  if (eventName === 'push') {
    const raw = String(input.pushBefore ?? '').trim();
    if (!raw) return failure('EMPTY_BASE', 'push 基线为空（github.event.before 缺失）');
    if (ALL_ZERO_RE.test(raw)) return failure('ZERO_BASE', 'push 基线为全 0（通常是新建分支或首次 push），拒绝跳过 diff 检查');
    if (!FULL_SHA_RE.test(raw)) return failure('INVALID_BASE_SHA', `push 基线不是 40 位十六进制 SHA：${raw}`);
    return { ok: true, eventName, baseRef: raw.toLowerCase(), source: 'github.event.before' };
  }

  if (eventName === 'workflow_dispatch') {
    const inputRef = String(input.workflowDispatchInput ?? '').trim();
    if (inputRef) {
      if (ALL_ZERO_RE.test(inputRef)) return failure('ZERO_BASE', 'workflow_dispatch 输入 base_ref 为全 0，拒绝放行');
      if (inputRef.startsWith('-') || UNSAFE_REF_RE.test(inputRef)) {
        return failure('INVALID_BASE_REF', `workflow_dispatch 输入 base_ref 含非法字符：${inputRef}`);
      }
      return { ok: true, eventName, baseRef: inputRef, source: 'workflow_dispatch.inputs.base_ref' };
    }
    const defaultBranch = String(input.defaultBranch ?? '').trim();
    if (!defaultBranch) {
      return failure('MISSING_DEFAULT_BRANCH', 'workflow_dispatch 未提供 base_ref，且默认分支为空，无法定位 origin/<default_branch>');
    }
    if (defaultBranch.startsWith('-') || UNSAFE_REF_RE.test(defaultBranch)) {
      return failure('INVALID_DEFAULT_BRANCH', `默认分支名非法：${defaultBranch}`);
    }
    return { ok: true, eventName, baseRef: `origin/${defaultBranch}`, source: 'origin/<default_branch>' };
  }

  return failure('UNSUPPORTED_EVENT', `不支持的事件类型 "${eventName || '<empty>'}"（仅支持 pull_request / push / workflow_dispatch）`);
}

/**
 * 用 git cat-file -e 验证基线存在且可解析为 commit，并返回完整 40 位 SHA。
 * @param {string} root 仓库目录
 * @param {string} baseRef 已解析的基线引用或 SHA
 * @param {{ env?: NodeJS.ProcessEnv }} [options]
 * @returns {{ ok: true, baseRef: string, commit: string } | { ok: false, code: string, error: string }}
 */
export function verifyBaseCommit(root, baseRef, options = {}) {
  const ref = typeof baseRef === 'string' ? baseRef.trim() : '';
  if (!ref) return failure('EMPTY_BASE', '解析后的基线为空，拒绝回退到默认 HEAD');
  if (ALL_ZERO_RE.test(ref)) return failure('ZERO_BASE', '解析后的基线为全 0 占位 SHA，拒绝放行');
  if (ref.startsWith('-') || UNSAFE_REF_RE.test(ref)) return failure('INVALID_BASE_REF', `基线引用含非法字符：${ref}`);

  const absRoot = path.resolve(root);
  const env = {
    ...process.env,
    ...(options.env || {}),
    GIT_CEILING_DIRECTORIES: path.dirname(absRoot),
  };
  const runGit = (args) =>
    spawnSync('git', args, {
      cwd: absRoot,
      env,
      encoding: 'utf8',
      maxBuffer: 1024 * 1024,
      timeout: GIT_TIMEOUT_MS,
    });

  const exists = runGit(['cat-file', '-e', `${ref}^{commit}`]);
  if (exists.error) {
    return failure('GIT_UNAVAILABLE', `git cat-file 执行失败：${exists.error.message}`);
  }
  if (exists.status !== 0) {
    return failure('BASE_NOT_FOUND', `基线 "${ref}" 不存在或不是 commit（git cat-file -e 退出码 ${String(exists.status)}），拒绝跳过检查`);
  }

  const resolved = runGit(['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`]);
  if (resolved.error) {
    return failure('GIT_UNAVAILABLE', `git rev-parse 执行失败：${resolved.error.message}`);
  }
  if (resolved.status !== 0) {
    return failure('BASE_RESOLVE_FAILED', `无法把基线 "${ref}" 解析为 commit SHA（git rev-parse 退出码 ${String(resolved.status)}）`);
  }
  const commit = String(resolved.stdout || '').trim().toLowerCase();
  if (!FULL_SHA_RE.test(commit)) {
    return failure('INVALID_RESOLVED_SHA', `git 返回的基线 SHA 非法：${commit || '<empty>'}`);
  }
  return { ok: true, baseRef: ref, commit };
}

/**
 * CLI 主流程：解析 + git 存在性校验 + 写入 GITHUB_OUTPUT。所有失败均折算为非零退出码。
 * @param {NodeJS.ProcessEnv} env
 * @param {string} [root]
 * @returns {{ ok: boolean, exitCode: number, code?: string, error?: string, summary: string, commit?: string }}
 */
export function runResolveBaseCli(env = process.env, root = process.cwd()) {
  const resolved = resolveBaseRef({
    eventName: env.GITHUB_EVENT_NAME,
    pullRequestBaseSha: env.PR_BASE_SHA,
    pushBefore: env.PUSH_BEFORE,
    workflowDispatchInput: env.DISPATCH_BASE_REF,
    defaultBranch: env.DEFAULT_BRANCH,
  });
  if (!resolved.ok) {
    return { ...resolved, exitCode: 1, summary: `::error::[test-integrity] ${resolved.code}: ${resolved.error}` };
  }

  const verified = verifyBaseCommit(root, resolved.baseRef);
  if (!verified.ok) {
    return { ...verified, exitCode: 1, summary: `::error::[test-integrity] ${verified.code}: ${verified.error}` };
  }

  let outputNote = '';
  if (env.GITHUB_OUTPUT) {
    try {
      fs.appendFileSync(env.GITHUB_OUTPUT, `base=${verified.commit}\n`, 'utf8');
      outputNote = ' (written to GITHUB_OUTPUT)';
    } catch (error) {
      return {
        ok: false,
        exitCode: 1,
        code: 'OUTPUT_WRITE_FAILED',
        error: `写入 GITHUB_OUTPUT 失败：${error && error.message ? error.message : String(error)}`,
        summary: `::error::[test-integrity] OUTPUT_WRITE_FAILED: 写入 GITHUB_OUTPUT 失败：${error && error.message ? error.message : String(error)}`,
      };
    }
  }

  return {
    ok: true,
    exitCode: 0,
    code: 'RESOLVED',
    commit: verified.commit,
    baseRef: verified.baseRef,
    source: resolved.source,
    summary: `[test-integrity] 受信任基线已解析并验证：event=${resolved.eventName} source=${resolved.source} base=${verified.commit}${outputNote}`,
  };
}

function isDirectInvocation() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectInvocation()) {
  try {
    const result = runResolveBaseCli(process.env, process.cwd());
    if (result.ok) {
      console.log(result.summary);
      process.exitCode = 0;
    } else {
      console.error(result.summary);
      process.exitCode = 1;
    }
  } catch (error) {
    console.error(`::error::[test-integrity] 基线解析脚本异常（Fail-Closed）：${error && error.message ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
