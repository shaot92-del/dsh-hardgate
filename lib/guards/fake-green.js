// LR-07：反假绿与防吞错校验器（0 Token）。
// 覆盖三个维度：
// 1. 子进程真实 exit code 与吞错特征（ENOBUFS / EPIPE / spawn error / 截断）；
// 2. 测试日志中的 skip / todo / warn 计数；
// 3. git diff 中测试断言被净删除、注释掉或新增 .skip / t.skip() 的作弊行为。

import { spawnSync } from 'node:child_process';
import path from 'node:path';

const ASSERTION_LINE_RE = /\b(?:assert(?:\.\w+)?|expect|should|rejects|doesNotReject|throws|doesNotThrow)\s*\(/;
const SKIP_MARKER_RE = /(?:\b(?:it|test|describe)\.skip\s*\(|\bt\.skip\s*\(|\{\s*skip\s*:\s*true\s*\}|@pytest\.mark\.skip)/;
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

  if (execResult.exitCode !== undefined && execResult.exitCode !== 0) {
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

/**
 * 分析 unified git diff，识别测试文件中：
 * 1. 新增 .skip / t.skip() 跳过测试；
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
    const bMatch = headerLine.match(/\sb\/(.+)$/);
    const filePath = bMatch ? bMatch[1].trim() : '';
    if (!filePath || !isTestFilePath(filePath, patterns)) continue;
    filesChecked++;

    const lines = block.split(/\r?\n/);
    let removedAssertions = 0;
    let addedAssertions = 0;
    let commentedOutAssertions = 0;
    let addedSkips = 0;

    for (const line of lines) {
      if (line.startsWith('+++') || line.startsWith('---')) continue;
      if (line.startsWith('-')) {
        const body = line.slice(1);
        if (ASSERTION_LINE_RE.test(body) && !/^\s*\/\//.test(body)) {
          removedAssertions++;
        }
      } else if (line.startsWith('+')) {
        const body = line.slice(1);
        if (treatSkipAsFail && SKIP_MARKER_RE.test(body)) {
          addedSkips++;
        }
        if (/^\s*\/\//.test(body) && ASSERTION_LINE_RE.test(body)) {
          commentedOutAssertions++;
        } else if (ASSERTION_LINE_RE.test(body)) {
          addedAssertions++;
        }
      }
    }

    if (addedSkips > 0) {
      findings.push({
        ruleId: 'LR-07',
        code: 'ADDED_TEST_SKIP',
        file: filePath,
        message: `测试文件 ${filePath} 新增了 ${addedSkips} 处 skip 标记，疑似绕过失败用例。`,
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

/**
 * 在项目根目录执行 git diff（默认检查工作区 + 暂存区），显式处理非 git 仓与 ENOBUFS。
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
  });

  if (probe.error) {
    return {
      status: 'WARN',
      skippedReason: `git 不可用: ${probe.error.message}`,
      filesChecked: 0,
      findings: [],
    };
  }

  if (probe.status !== 0 || String(probe.stdout || '').trim() !== 'true') {
    return {
      status: 'WARN',
      skippedReason: '当前目录不是 git 仓库，已跳过 diff 断言比对',
      filesChecked: 0,
      findings: [],
    };
  }

  const targetRef = opts.baseRef || 'HEAD';
  const refCheck = spawnSync('git', ['rev-parse', '--verify', targetRef], {
    cwd: absRoot,
    env: gitEnv,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
  });
  if (refCheck.status !== 0) {
    return {
      status: 'WARN',
      skippedReason: `git 基准引用 ${targetRef} 尚不存在（可能尚未首次提交），已跳过 diff 断言比对`,
      filesChecked: 0,
      findings: [],
    };
  }

  const run = spawnSync('git', ['diff', '--unified=0', targetRef], {
    cwd: absRoot,
    env: gitEnv,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });

  if (run.error) {
    if (run.error.code === 'ENOBUFS') {
      return {
        status: 'BLOCK',
        skippedReason: null,
        filesChecked: 0,
        findings: [
          {
            ruleId: 'LR-07',
            code: 'DIFF_ENOBUFS',
            file: '<git>',
            message: 'git diff 触发 ENOBUFS 截断，禁止当作空 diff 放行（LR-07）。',
          },
        ],
      };
    }
    return {
      status: 'WARN',
      skippedReason: `git 不可用: ${run.error.message}`,
      filesChecked: 0,
      findings: [],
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
  return {
    ...analysis,
    skippedReason: null,
  };
}
