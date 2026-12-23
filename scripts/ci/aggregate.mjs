#!/usr/bin/env node
// CI 聚合门禁：仅以 GitHub Actions 的 needs 上下文（${{ toJSON(needs) }}）作为输入，
// 固定校验关键 job 清单；全部 success 才 exit 0，任何缺失/失败/取消/跳过/输入损坏都 Fail-Closed（exit 1）。

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** 分支保护唯一 required check 名称。 */
export const REQUIRED_CHECK_NAME = 'ci';

/** 关键 job 清单（test 的 result 已覆盖其全部矩阵 leg）。 */
export const CRITICAL_JOBS = Object.freeze(['test', 'test-integrity']);

function missingJobs() {
  return CRITICAL_JOBS.map((name) => ({ name, present: false, result: 'missing', ok: false }));
}

function invalid(code, error) {
  return { ok: false, code, error, jobs: missingJobs() };
}

/**
 * 判定 needs 上下文是否全部关键 job 成功。
 * @param {unknown} rawNeeds JSON 字符串或已解析对象
 * @returns {{ ok: boolean, code: string, error: string|null, jobs: Array<{ name: string, present: boolean, result: string, ok: boolean }> }}
 */
export function evaluateNeeds(rawNeeds) {
  let needs = rawNeeds;
  if (typeof rawNeeds === 'string') {
    if (rawNeeds.trim() === '') return invalid('EMPTY_NEEDS_JSON', 'needs JSON 为空字符串');
    try {
      needs = JSON.parse(rawNeeds);
    } catch (error) {
      return invalid('INVALID_NEEDS_JSON', `needs 不是合法 JSON：${error && error.message ? error.message : String(error)}`);
    }
  }
  if (needs === null || typeof needs !== 'object' || Array.isArray(needs)) {
    return invalid('INVALID_NEEDS_JSON', 'needs 必须是 JSON 对象');
  }
  if (Object.keys(needs).length === 0) {
    return invalid('EMPTY_NEEDS', 'needs 为空对象，没有任何可验证的关键 job');
  }

  const jobs = CRITICAL_JOBS.map((name) => {
    const entry = Object.prototype.hasOwnProperty.call(needs, name) ? needs[name] : undefined;
    const present = entry !== null && typeof entry === 'object' && !Array.isArray(entry);
    const rawResult = present ? entry.result : undefined;
    const result = typeof rawResult === 'string' && rawResult.length > 0 ? rawResult : 'missing';
    return { name, present, result, ok: present && result === 'success' };
  });
  const failed = jobs.filter((job) => !job.ok);
  return {
    ok: failed.length === 0,
    code: failed.length === 0 ? 'ALL_SUCCESS' : 'CRITICAL_JOB_NOT_SUCCESS',
    error: failed.length === 0 ? null : `关键 job 未全部 success：${failed.map((job) => `${job.name}=${job.result}`).join(', ')}`,
    jobs,
  };
}

/**
 * 生成同时输出到 stdout 与 $GITHUB_STEP_SUMMARY 的逐项汇总。
 * @param {{ ok: boolean, code?: string, error?: string|null, jobs?: Array<{ name: string, result: string, ok: boolean }> }} report
 * @returns {string}
 */
export function formatSummary(report) {
  const jobs = Array.isArray(report.jobs) && report.jobs.length > 0 ? report.jobs : missingJobs();
  const lines = [
    'CI aggregate gate',
    `Required check name: ${REQUIRED_CHECK_NAME} — 这是唯一的 required check 名称（分支保护只需要求 ${REQUIRED_CHECK_NAME}，不要单独要求各矩阵 leg）`,
  ];
  for (const job of jobs) {
    lines.push(`- ${job.name}: ${job.result} [${job.ok ? 'PASS' : 'FAIL'}]`);
  }
  if (report.error) lines.push(`Reason: ${report.code ? `${report.code} — ` : ''}${report.error}`);
  lines.push(`Result: ${report.ok ? 'PASS' : 'FAIL'}`);
  return lines.join('\n');
}

/**
 * CLI 主流程：永不抛出未捕获异常；任何输入/脚本异常都折算为非零退出码。
 * @param {NodeJS.ProcessEnv} env
 * @param {{ stdout?: (s: string) => void, stderr?: (s: string) => void }} [io]
 * @returns {{ report: object, summary: string, exitCode: number }}
 */
export function runCiAggregate(env = process.env, io = {}) {
  const writeStdout = io.stdout || ((line) => console.log(line));
  const writeStderr = io.stderr || ((line) => console.error(line));
  let report;
  try {
    report = evaluateNeeds(env.NEEDS_JSON);
  } catch (error) {
    report = {
      ok: false,
      code: 'AGGREGATE_EXCEPTION',
      error: `聚合判定异常：${error && error.message ? error.message : String(error)}`,
      jobs: missingJobs(),
    };
  }
  const summary = formatSummary(report);
  writeStdout(summary);

  let summaryWriteError = null;
  const summaryPath = env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    try {
      fs.appendFileSync(summaryPath, `${summary}\n`, 'utf8');
    } catch (error) {
      summaryWriteError = error;
      writeStderr(`::error::写入 GITHUB_STEP_SUMMARY 失败：${error && error.message ? error.message : String(error)}`);
    }
  }
  if (report.error) writeStderr(`::error::${report.error}`);

  return { report, summary, exitCode: report.ok && !summaryWriteError ? 0 : 1 };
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
    const { exitCode } = runCiAggregate(process.env);
    process.exitCode = exitCode;
  } catch (error) {
    console.error(`::error::CI 聚合门禁脚本异常（Fail-Closed）：${error && error.message ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
