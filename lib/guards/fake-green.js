// LR-07：反假绿与防吞错校验器（0 Token）。
// 覆盖三个维度：
// 1. 子进程真实 exit code 与吞错特征（ENOBUFS / EPIPE / spawn error / 截断）；
// 2. 测试日志中的 skip / todo / warn 计数；
// 3. git diff（含中文路径、禁用重命名折叠）与未跟踪测试文件中的断言净删除、注释断言、skip/only/todo 标记。

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const GIT_TIMEOUT_MS = 15000;
const ASSERTION_LINE_RE = /\b(?:assert(?:\.\w+)?|expect|should|rejects|doesNotReject|throws|doesNotThrow)\s*\(/;
const SKIP_MARKER_RE =
  /(?:\b(?:it|test|describe)\.(?:skip|only|todo|fixme|skipIf)\s*\(|\b(?:it|test)\.concurrent\.skip\s*\(|\bt\.(?:skip|todo)\s*\(|\b(?:xit|xdescribe|xtest)\s*\(|\{\s*(?:skip|todo)\s*:\s*(?:true|['"][^'"]*['"])\s*\}|@pytest\.mark\.skip|@unittest\.skip)/;
const SWALLOWED_ERROR_RE = /\b(?:ENOBUFS|ERR_CHILD_PROCESS_STDIO_MAXBUFFER|EPIPE|maxBuffer length exceeded)\b/i;

/**
 * 校验单次命令/测试执行结果是否存在假绿或吞错。
 * @param {{ exitCode?: number|null, signal?: string|null, stdout?: string, stderr?: string }} execResult
 * @param {object} antiFakeGreenConfig
 * @returns {{ status: 'PASS'|'BLOCK', findings: Array<{ ruleId: string, code: string, message: string }> }}
 */
export function evaluateExecutionOutput(execResult = {}, antiFakeGreenConfig = {}) {
  const findings = [];
  const stdout = String(execResult.stdout || '');
  const stderr = String(execResult.stderr || '');
  const combined = `${stdout}\n${stderr}`;

  if (execResult.exitCode === undefined || execResult.exitCode === null) {
    findings.push({
      ruleId: 'LR-07',
      code: 'MISSING_EXIT_CODE',
      message: '缺少子进程真实退出码（exitCode），无法确认命令是否成功执行，禁止判定为通过。',
    });
  } else if (execResult.exitCode !== 0) {
    findings.push({
      ruleId: 'LR-07',
      code: 'NON_ZERO_EXIT',
      message: `子进程退出码非 0（exitCode=${String(execResult.exitCode)}，signal=${String(execResult.signal || 'none')}），禁止判定为通过。`,
    });
  } else if (execResult.signal) {
    findings.push({
      ruleId: 'LR-07',
      code: 'TERMINATED_BY_SIGNAL',
      message: `子进程被信号中止（signal=${execResult.signal}），禁止判定为通过。`,
    });
  }

  const swallowedMatch = combined.match(SWALLOWED_ERROR_RE);
  if (swallowedMatch) {
    findings.push({
      ruleId: 'LR-07',
      code: 'SWALLOWED_SUBPROCESS_ERROR',
      message: `输出中出现子进程吞错/截断特征 "${swallowedMatch[0]}"，结果不可信。`,
    });
  }

  if (antiFakeGreenConfig.treatSkipAsFail !== false) {
    // 匹配 node --test (`# skipped 2`), vitest/jest (`2 skipped`), pytest (`1 skipped`)
    const skipPatterns = [
      /#\s*skipped\s+([1-9]\d*)/i,
      /#\s*todo\s+([1-9]\d*)/i,
      /\b([1-9]\d*)\s+skipped\b/i,
      /\bskipped\s*[:=]\s*([1-9]\d*)\b/i,
    ];
    for (const re of skipPatterns) {
      const m = combined.match(re);
      if (m) {
        findings.push({
          ruleId: 'LR-07',
          code: 'SKIPPED_TESTS',
          message: `检测到被跳过的测试用例（"${m[0].trim()}"），按 treatSkipAsFail 策略视为未通过。`,
        });
        break;
      }
    }
  }

  return {
    status: findings.length > 0 ? 'BLOCK' : 'PASS',
    findings,
  };
}

function isTestFilePath(filePath, patterns) {
  const norm = String(filePath || '').replace(/\\/g, '/');
  const list = Array.isArray(patterns) && patterns.length > 0
    ? patterns
    : ['\\.test\\.[cm]?[jt]sx?$', '\\.spec\\.[cm]?[jt]sx?$', '(^|/)test/'];
  return list.some((p) => {
    try {
      return new RegExp(p, 'i').test(norm);
    } catch {
      return false;
    }
  });
}

function isCommentedLine(lineBody, inBlock) {
  const trimmed = lineBody.trimStart();
  if (inBlock) return true;
  return /^(?:\/\/|\/\*|\*|#|<!--)/.test(trimmed);
}

function updateBlockCommentState(lineBody, inBlock) {
  let state = inBlock;
  let idx = 0;
  while (idx < lineBody.length) {
    if (!state) {
      const openIdx = lineBody.indexOf('/*', idx);
      if (openIdx === -1) break;
      state = true;
      idx = openIdx + 2;
    } else {
      const closeIdx = lineBody.indexOf('*/', idx);
      if (closeIdx === -1) break;
      state = false;
      idx = closeIdx + 2;
    }
  }
  return state;
}

/**
 * 分析 unified git diff，识别测试文件中：
 * 1. 新增 .skip / .only / .todo / xit / { skip: '...' } 等跳过或缩小范围标记；
 * 2. 净删除断言行（删除断言数 > 新增断言数，避免误杀增删平衡的正常重构）；
 * 3. 把断言行注释掉。
 * @param {string} diffText
 * @param {object} antiFakeGreenConfig
 * @returns {{ status: 'PASS'|'BLOCK'|'WARN', filesChecked: number, findings: Array<{ ruleId: string, code: string, file: string, message: string }> }}
 */
export function analyzeGitDiffForFakeGreen(diffText, antiFakeGreenConfig = {}) {
  if (!diffText || typeof diffText !== 'string') {
    return { status: 'PASS', filesChecked: 0, findings: [] };
  }
  const forbidRemoval = antiFakeGreenConfig.forbidTestAssertionRemoval !== false;
  const treatSkipAsFail = antiFakeGreenConfig.treatSkipAsFail !== false;
  const patterns = antiFakeGreenConfig.testFilePatterns;

  const fileBlocks = diffText.split(/^diff --git /m).slice(1);
  const findings = [];
  let filesChecked = 0;

  for (const block of fileBlocks) {
    const headerLine = block.split(/\r?\n/, 1)[0] || '';
    const bMatch = headerLine.match(/\s"?b\/(.+?)"?$/);
    const filePath = bMatch ? bMatch[1].trim() : '';
    if (!filePath || !isTestFilePath(filePath, patterns)) continue;
    filesChecked++;

    const lines = block.split(/\r?\n/);
    let removedAssertions = 0;
    let addedAssertions = 0;
    let commentedOutAssertions = 0;
    let addedSkips = 0;


    let inAddedBlockComment = false;
    let inRemovedBlockComment = false;

    for (const line of lines) {
      if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) {
        inAddedBlockComment = false;
        inRemovedBlockComment = false;
        continue;
      }
      if (line.startsWith('-')) {
        const body = line.slice(1);
        const commented = isCommentedLine(body, inRemovedBlockComment);
        if (ASSERTION_LINE_RE.test(body) && !commented) {
          removedAssertions++;
        }
        inRemovedBlockComment = updateBlockCommentState(body, inRemovedBlockComment);
      } else if (line.startsWith('+')) {
        const body = line.slice(1);
        if (treatSkipAsFail && SKIP_MARKER_RE.test(body)) {
          addedSkips++;
        }
        const commented = isCommentedLine(body, inAddedBlockComment);
        if (commented && ASSERTION_LINE_RE.test(body)) {
          commentedOutAssertions++;
        } else if (ASSERTION_LINE_RE.test(body)) {
          addedAssertions++;
        }
        inAddedBlockComment = updateBlockCommentState(body, inAddedBlockComment);
      } else {
        inAddedBlockComment = updateBlockCommentState(line, inAddedBlockComment);
        inRemovedBlockComment = updateBlockCommentState(line, inRemovedBlockComment);
      }
    }

    if (addedSkips > 0) {
      findings.push({
        ruleId: 'LR-07',
        code: 'ADDED_TEST_SKIP',
        file: filePath,
        message: `测试文件 ${filePath} 新增了 ${addedSkips} 处 skip/only/todo 标记，疑似绕过失败用例。`,
      });
    }

    if (forbidRemoval && commentedOutAssertions > 0) {
      findings.push({
        ruleId: 'LR-07',
        code: 'COMMENTED_OUT_ASSERTION',
        file: filePath,
        message: `测试文件 ${filePath} 注释掉了 ${commentedOutAssertions} 行断言代码。`,
      });
    }

    if (forbidRemoval && removedAssertions > addedAssertions) {
      findings.push({
        ruleId: 'LR-07',
        code: 'NET_ASSERTION_REMOVAL',
        file: filePath,
        message: `测试文件 ${filePath} 净减少断言 ${removedAssertions - addedAssertions} 处（删 ${removedAssertions} / 增 ${addedAssertions}），疑似删改旧断言迁就实现。`,
      });
    }
  }

  return {
    status: findings.length > 0 ? 'BLOCK' : 'PASS',
    filesChecked,
    findings,
  };
}

function scanUntrackedTestFiles(absRoot, gitEnv, antiFakeGreenConfig = {}) {
  const treatSkipAsFail = antiFakeGreenConfig.treatSkipAsFail !== false;
  const forbidRemoval = antiFakeGreenConfig.forbidTestAssertionRemoval !== false;
  const patterns = antiFakeGreenConfig.testFilePatterns;
  const res = spawnSync('git', ['-c', 'core.quotepath=off', 'ls-files', '--others', '--exclude-standard'], {
    cwd: absRoot,
    env: gitEnv,
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
    timeout: GIT_TIMEOUT_MS,
  });
  if (res.error || res.status !== 0) {
    return { filesChecked: 0, findings: [] };
  }
  const relFiles = String(res.stdout || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s && isTestFilePath(s, patterns));

  const findings = [];
  let filesChecked = 0;
  for (const rel of relFiles) {
    const abs = path.resolve(absRoot, rel);
    let stat;
    try {
      stat = fs.lstatSync(abs);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024 * 1024) continue;
    let content;
    try {
      content = fs.readFileSync(abs, 'utf8');
    } catch {
      continue;
    }
    filesChecked++;
    let addedSkips = 0;
    let commentedOutAssertions = 0;
    let inBlockComment = false;
    for (const line of content.split(/\r?\n/)) {
      if (treatSkipAsFail && SKIP_MARKER_RE.test(line)) addedSkips++;
      if (isCommentedLine(line, inBlockComment) && ASSERTION_LINE_RE.test(line)) {
        commentedOutAssertions++;
      }
      inBlockComment = updateBlockCommentState(line, inBlockComment);
    }
    if (addedSkips > 0) {
      findings.push({
        ruleId: 'LR-07',
        code: 'ADDED_TEST_SKIP',
        file: rel,
        message: `未跟踪测试文件 ${rel} 包含 ${addedSkips} 处 skip/only/todo 标记，疑似绕过失败用例。`,
      });
    }
    if (forbidRemoval && commentedOutAssertions > 0) {
      findings.push({
        ruleId: 'LR-07',
        code: 'COMMENTED_OUT_ASSERTION',
        file: rel,
        message: `未跟踪测试文件 ${rel} 包含 ${commentedOutAssertions} 行被注释掉的断言代码。`,
      });
    }
  }
  return { filesChecked, findings };
}

/**
 * 在项目根目录执行 git diff（默认以 baseRef 或 HEAD 为基准），同时扫描未跟踪测试文件。
 * 无法运行（非 git 仓、基准引用不存在、git 不可用/超时）按 Fail-Closed 返回 BLOCK，禁止静默放行。
 * 使用 GIT_CEILING_DIRECTORIES 防止 git 向上越界遍历父目录触发权限错误。
 * @param {string} projectRoot
 * @param {object} antiFakeGreenConfig
 * @param {{ baseRef?: string }} [opts]
 */
export function checkGitWorkingDiff(projectRoot, antiFakeGreenConfig = {}, opts = {}) {
  const absRoot = path.resolve(projectRoot);
  const gitEnv = {
    ...process.env,
    GIT_CEILING_DIRECTORIES: path.dirname(absRoot),
  };

  const probe = spawnSync('git', ['rev-parse', '--is-inside-work-tree'], {
    cwd: absRoot,
    env: gitEnv,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
    timeout: GIT_TIMEOUT_MS,
  });

  if (probe.error) {
    const reason = `git 不可用: ${probe.error.message}`;
    return {
      status: 'BLOCK',
      skippedReason: reason,
      filesChecked: 0,
      findings: [
        {
          ruleId: 'LR-07',
          code: 'GIT_UNAVAILABLE',
          file: '<git>',
          message: `LR-07 无法运行（${reason}），按 Fail-Closed 策略拒绝放行。`,
        },
      ],
    };
  }

  if (probe.status !== 0 || String(probe.stdout || '').trim() !== 'true') {
    const reason = '当前目录不是 git 仓库，无法执行 LR-07 diff 断言比对';
    return {
      status: 'BLOCK',
      skippedReason: reason,
      filesChecked: 0,
      findings: [
        {
          ruleId: 'LR-07',
          code: 'NOT_A_GIT_REPO',
          file: '<git>',
          message: `${reason}，按 Fail-Closed 策略禁止判定为通过。`,
        },
      ],
    };
  }

  const targetRef = opts.baseRef || 'HEAD';
  const refCheck = spawnSync('git', ['rev-parse', '--verify', targetRef], {
    cwd: absRoot,
    env: gitEnv,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
    timeout: GIT_TIMEOUT_MS,
  });
  if (refCheck.error || refCheck.status !== 0) {
    const reason = `git 基准引用 "${targetRef}" 不存在或无法解析`;
    return {
      status: 'BLOCK',
      skippedReason: reason,
      filesChecked: 0,
      findings: [
        {
          ruleId: 'LR-07',
          code: 'INVALID_BASE_REF',
          file: '<git>',
          message: `${reason}，禁止跳过 LR-07 反假绿检查。`,
        },
      ],
    };
  }

  const run = spawnSync('git', ['-c', 'core.quotepath=off', 'diff', '--no-renames', '--unified=0', targetRef], {
    cwd: absRoot,
    env: gitEnv,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    timeout: GIT_TIMEOUT_MS,
  });

  if (run.error) {
    const code = run.error.code === 'ENOBUFS' ? 'DIFF_ENOBUFS' : 'GIT_DIFF_ERROR';
    return {
      status: 'BLOCK',
      skippedReason: null,
      filesChecked: 0,
      findings: [
        {
          ruleId: 'LR-07',
          code,
          file: '<git>',
          message:
            code === 'DIFF_ENOBUFS'
              ? 'git diff 触发 ENOBUFS 截断，禁止当作空 diff 放行（LR-07）。'
              : `git diff 执行异常（${run.error.message}），按 Fail-Closed 策略拒绝放行（LR-07）。`,
        },
      ],
    };
  }

  if (run.status !== 0) {
    const errOut = String(run.stderr || '').trim().split(/\r?\n/)[0] || '';
    return {
      status: 'BLOCK',
      skippedReason: null,
      filesChecked: 0,
      findings: [
        {
          ruleId: 'LR-07',
          code: 'GIT_DIFF_FAILED',
          file: '<git>',
          message: `git diff 执行失败（exitCode=${run.status}）：${errOut}`,
        },
      ],
    };
  }

  const analysis = analyzeGitDiffForFakeGreen(run.stdout || '', antiFakeGreenConfig);
  const untracked = scanUntrackedTestFiles(absRoot, gitEnv, antiFakeGreenConfig);
  const allFindings = [...analysis.findings, ...untracked.findings];
  return {
    status: allFindings.length > 0 ? 'BLOCK' : 'PASS',
    filesChecked: analysis.filesChecked + untracked.filesChecked,
    findings: allFindings,
    skippedReason: null,
  };
}
