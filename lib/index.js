// dsh-hardgate Cordis / DSH 0.3.0-rc.4+ 插件入口。
// 遵循零外部依赖纯 ESM 约定：不 import @deepseek-ai/*，不导出 schemastery schema。

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { subscribeEvent } from './event-ctx.js';
import { loadGateConfig } from './loader/config-loader.js';
import { resolveSessionRole } from './loader/role-resolver.js';
import { evaluateRoleAction, getRoleRestrictionPlan } from './guards/role-guard.js';
import { appendAuditEntry, readAuditSummary } from './guards/audit-log.js';
import {
  detectProtectedFileTampering,
  evaluateFileGuard,
  isExplicitAskCapableMode,
  isRedlineMutationTool,
  readFileHashState,
  snapshotProtectedFileHashes,
} from './guards/file-guard.js';
import {
  resolveSecretFindingsStatus,
  scanDirectoriesForSecrets,
  scanTextForSecrets,
} from './guards/secret-scanner.js';
import { lintReportText } from './guards/phrase-linter.js';
import { checkWaiverLedger } from './guards/waiver-guard.js';
import { runGateVerify } from './tools/gate-verify.js';
import { buildSemanticReviewPrompt } from './reviewer/semantic-prompt.js';

export const name = 'dsh-hardgate';

function toTextBlocks(lines) {
  return [{ type: 'text', text: lines.join('\n') }];
}

function renderSummary(toolName, value) {
  if (!value || typeof value !== 'object') return [`${toolName}: ${String(value)}`];
  if (toolName === 'hardgate_status') {
    const denyText = Array.isArray(value.lastAppliedDenyTools) ? value.lastAppliedDenyTools.join(',') : '';
    const overrideCount =
      value.humanOverrides && typeof value.humanOverrides.count === 'number' ? value.humanOverrides.count : 0;
    const overrideLabel =
      value.humanOverrides && value.humanOverrides.badge
        ? value.humanOverrides.badge
        : `HUMAN_OVERRIDE ×${overrideCount}`;
    const baseSha = value.sessionBaseSha || '<none>';
    const activeTeamCount = typeof value.activeTeamSessions === 'number' ? value.activeTeamSessions : 0;
    const cmdLabel = value.commandRegistered || 'disabled';
    const webLabel = value.webRoutesRegistered || 'disabled';
    return [
      `dsh-hardgate 状态：默认模式=${value.mode} | 配置来源=${value.configSource} | tamperDetected=${Boolean(value.tamperDetected)} | humanOverrides=${overrideCount}（${overrideLabel}）`,
      `sessionBaseSha=${baseSha} | 单会话 team 锁定数=${activeTeamCount} | 斜杠命令=${cmdLabel} | UI 路由=${webLabel}`,
      `agent/created 监听=${value.agentListenerCtx} | restrict 生效会话=${value.restrictedSessions} | 失败=${value.restrictFailures} | restrictBroken=${Boolean(value.restrictBroken)}${value.restrictBroken ? `（${value.restrictNote}）` : ''}`,
      `运行时 guard：supported=${Boolean(value.runtimeGuardSupported)} | 生效会话=${value.runtimeGuardedSessions ?? 0} | 失败=${value.runtimeGuardFailures ?? 0} | broken=${Boolean(value.runtimeGuardBroken)}${value.runtimeGuardBroken && value.runtimeGuardNote ? `（${value.runtimeGuardNote}）` : ''} | restrict 残留可见禁用工具=[${Array.isArray(value.restrictResidualVisibleTools) ? value.restrictResidualVisibleTools.join(',') : ''}]${value.restrictResidualProbeNote ? `（探测说明：${value.restrictResidualProbeNote}）` : ''}`,
      `lastAppliedDenyTools=[${denyText}] | 可选 pre-execute 钩子=${value.optionalHooks && value.optionalHooks.preExecute ? value.optionalHooks.preExecute : 'disabled'}`,
    ];
  }
  if (toolName === 'hardgate_verify') {
    const overrideSuffix =
      value.humanOverrides && value.humanOverrides.badge ? ` | ${value.humanOverrides.badge}` : '';
    const baseRef =
      value.checks && value.checks.antiFakeGreen && value.checks.antiFakeGreen.baseRef
        ? value.checks.antiFakeGreen.baseRef
        : '<none>';
    const lines = [
      `[dsh-hardgate] 体检结论：${value.verdict}${overrideSuffix}（模式=${value.mode}，规则=${value.configSource}，baseRef=${baseRef}）`,
    ];
    if (value.plainVerdict) {
      lines.push(`大白话结论：${value.plainVerdict}`);
    }
    const plain = value.plainReport;
    if (plain && Array.isArray(plain.items) && plain.items.length > 0) {
      lines.push(
        '逐项体检：',
        ...plain.items.map((item) => `- ${item.statusLabel} ${item.category}：${item.whatHappened}`),
      );
    } else if (Array.isArray(value.plainReasons) && value.plainReasons.length > 0) {
      lines.push('通俗说明：', ...value.plainReasons.map((r) => `- ${r}`));
    }
    if (plain && Array.isArray(plain.manualChecklist) && plain.manualChecklist.length > 0) {
      lines.push('待人工/第三方核对：', ...plain.manualChecklist.map((m) => `- [ ] ${m.title}`));
    }
    if (Array.isArray(value.blockingReasons) && value.blockingReasons.length > 0) {
      lines.push('阻断项：', ...value.blockingReasons.map((r) => `- ${r}`));
    }
    if (Array.isArray(value.warnings) && value.warnings.length > 0) {
      lines.push('告警项：', ...value.warnings.map((w) => `- ${w}`));
    }
    if (value.humanOverrides && value.humanOverrides.badge) {
      lines.push(`人工放行记录：${value.humanOverrides.badge}（审计日志：${value.humanOverrides.auditLogPath}）`);
    }
    if (plain && plain.copyToAiPrompt) {
      lines.push('可直接复制给干活 AI 的返工指令：', plain.copyToAiPrompt);
    }
    if (value.nextStep) lines.push(`下一步：${value.nextStep}`);
    return lines;
  }
  return [JSON.stringify(value, null, 2)];
}

function captureSessionBaseSha(projectRoot) {
  try {
    const res = spawnSync('git', ['rev-parse', 'HEAD'], {
      cwd: projectRoot,
      env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(projectRoot) },
      encoding: 'utf8',
      maxBuffer: 1024 * 1024,
      timeout: 15000,
    });
    if (!res.error && res.status === 0) {
      return String(res.stdout || '').trim() || null;
    }
  } catch {
    /* 非 git 仓或 git 不可用时返回 null，由 LR-07 Fail-Closed 兜底 */
  }
  return null;
}

/**
 * Cordis 插件激活入口。
 * @param {object} ctx
 * @param {object} [pluginConfig]
 */
export function apply(ctx, pluginConfig = {}) {
  const projectRoot = path.resolve(
    (typeof pluginConfig.projectRoot === 'string' && pluginConfig.projectRoot.trim()) || process.cwd(),
  );
  const modeOverride = pluginConfig.mode || 'auto';
  const subagentIdPattern = pluginConfig.subagentIdPattern || '';
  const enableOptionalHooks = pluginConfig.enableOptionalHooks !== false;
  const defaultReportPath = typeof pluginConfig.reportPath === 'string' ? pluginConfig.reportPath.trim() : '';
  const grantTtlMs =
    typeof pluginConfig.grantTtlMs === 'number' && Number.isFinite(pluginConfig.grantTtlMs) && pluginConfig.grantTtlMs > 0
      ? pluginConfig.grantTtlMs
      : 3 * 60 * 1000;
  const MAX_QUESTION_TIMEOUT_MS = 2147483647;
  const questionTimeoutMs =
    typeof pluginConfig.questionTimeoutMs === 'number' &&
    Number.isInteger(pluginConfig.questionTimeoutMs) &&
    pluginConfig.questionTimeoutMs > 0 &&
    pluginConfig.questionTimeoutMs <= MAX_QUESTION_TIMEOUT_MS
      ? pluginConfig.questionTimeoutMs
      : 120 * 1000;

  const disposers = [];
  const handledAgents = new Set();
  const rememberAgent = (key) => {
    handledAgents.add(key);
    if (handledAgents.size > 2000) {
      const oldest = handledAgents.values().next().value;
      if (oldest !== undefined) handledAgents.delete(oldest);
    }
  };
  const traceLog = [];
  const trace = (msg) => {
    const line = `${new Date().toISOString()} ${msg}`;
    traceLog.push(line);
    if (traceLog.length > 100) traceLog.shift();
  };

  let agentListenerCtx = 'none';
  let agentListenerError = '';
  let restrictedSessions = 0;
  let restrictFailures = 0;
  let restrictBroken = false;
  let restrictNote = '';
  let lastAppliedDenyTools = [];
  let preExecuteKind = 'disabled';
  // DSH 0.3.0-rc.5 的 tools.restrict 只遮蔽继承工具；作业板等插件在 agent.ctx 自有作用域注册的
  // sh_write/sh_run 仍可见。用同作用域的 tools.guard 做单调运行时拒绝（guard 无法被后续 hook 改回 allow）。
  let runtimeGuardSupported = Boolean(ctx && ctx.tools && typeof ctx.tools.guard === 'function');
  let runtimeGuardFailures = 0;
  let runtimeGuardBroken = false;
  let runtimeGuardNote = '';

  const markRestrictBroken = (reason) => {
    restrictFailures++;
    if (!restrictBroken) {
      restrictBroken = true;
      restrictNote = reason;
    }
    trace(`restrict broken: ${reason}`);
  };

  // P0-2：启动时拍配置快照并锁死，禁止每次 pre-execute 热加载导致运行期降级（team -> solo / 关守卫）；
  // 同时记录受保护文件 SHA-256 基线与会话启动时的 git HEAD（P0-3 防提交洗白）。
  const initialLoaded = loadGateConfig(projectRoot, { modeOverride });
  const lockedLoaded = Object.freeze({
    ...initialLoaded,
    config: JSON.parse(JSON.stringify(initialLoaded.config)),
    errors: [...initialLoaded.errors],
  });
  const sessionBaseSha = captureSessionBaseSha(projectRoot);
  const protectedBaseline = snapshotProtectedFileHashes(projectRoot, lockedLoaded.config);

  // 记录已发出一次性审批待核销表（key 为小写归一化绝对路径）
  const pendingHumanApprovals = new Map();
  // 记录通过 userQuestions 批准后的短时效放行令牌（key 为 `${sessionKey}::${normAbs}`，防连环追问）
  const sessionFileGrants = new Map();
  const clearSessionGrants = (sessionKey) => {
    if (!sessionKey) return;
    const prefix = `${sessionKey}::`;
    for (const k of [...sessionFileGrants.keys()]) {
      if (k.startsWith(prefix)) sessionFileGrants.delete(k);
    }
  };
  const APPROVE_LABEL = '允许本次修改';
  const REJECT_LABEL = '拒绝';
  const QUESTION_ID = 'hardgate-approve-agents-md';

  // 按单个会话维护 solo/team 覆写、活跃 agent 引用与动态 restrict disposer（仅允许人类通过斜杠命令或 UI 按钮切换，AI 工具无法调用）
  const sessionModes = new Map();
  const sessionRestrictDisposers = new Map();
  const sessionRuntimeGuarded = new Set();
  const sessionDenyTools = new Map();
  const liveAgents = new Map();
  let commandRegistered = 'disabled';
  let webRoutesRegistered = 'disabled';

  const rememberSessionMode = (sessionKey, targetMode) => {
    if (!sessionKey) return;
    sessionModes.set(sessionKey, targetMode);
    if (sessionModes.size > 2000) {
      const oldest = sessionModes.keys().next().value;
      if (oldest !== undefined && !sessionRestrictDisposers.has(oldest)) {
        sessionModes.delete(oldest);
      }
    }
  };

  const resolveSessionKey = (agent, event) => {
    const id = agent && agent.id;
    const sid =
      (agent && agent.session && agent.session.id) ||
      (event && event.session && event.session.id) ||
      (event && event.sessionId) ||
      '';
    return String(id || sid || '');
  };

  const getEffectiveSessionMode = (sessionKey) => {
    if (sessionKey && sessionModes.has(sessionKey)) {
      return sessionModes.get(sessionKey);
    }
    return lockedLoaded.config.mode;
  };

  const releaseSessionRestrict = (sessionKey) => {
    if (!sessionKey || !sessionRestrictDisposers.has(sessionKey)) return false;
    const lift = sessionRestrictDisposers.get(sessionKey);
    sessionRestrictDisposers.delete(sessionKey);
    sessionRuntimeGuarded.delete(sessionKey);
    sessionDenyTools.delete(sessionKey);
    try {
      if (typeof lift === 'function') lift();
    } catch {
      /* ignore */
    }
    return true;
  };

  // 构造绑定到单个受限会话的单调 guard：只在调用者就是该受限 lead、仍处 team 且工具命中 denyTools 时拒绝；
  // guard 注册在 lead 的 scope 会沿 scope chain 被后代继承，因此必须按 exec.agent 判断，不能拦到子代理。
  const makeRuntimeGuard = (sessionKey, denyTools) => {
    const denied = new Set(Array.isArray(denyTools) ? denyTools : []);
    return (exec) => {
      let toolName = '';
      try {
        toolName = exec && typeof exec.name === 'string' ? exec.name : '';
        if (!toolName || !denied.has(toolName)) return undefined;
        const execAgent = exec && exec.agent;
        if (!execAgent || resolveSessionKey(execAgent, null) !== sessionKey) return undefined;
        const effectiveMode = getEffectiveSessionMode(sessionKey);
        if (effectiveMode !== 'team') return undefined;
        const roleInfo = resolveSessionRole({ agent: execAgent }, { mode: effectiveMode, subagentIdPattern });
        if (roleInfo.role !== 'lead') return undefined;
        const loaded = getLoaded();
        const effectiveConfig = effectiveMode === loaded.config.mode ? loaded.config : { ...loaded.config, mode: effectiveMode };
        const args = exec && exec.arguments && typeof exec.arguments === 'object' ? exec.arguments : {};
        const decision = evaluateRoleAction({ role: roleInfo.role, toolName, args }, effectiveConfig);
        if (decision.allowed) return undefined;
        return `${decision.reason || `角色 ${roleInfo.role} 禁止直接调用 ${toolName}（LR-01）`}（运行时 guard 单调拒绝）`;
      } catch (err) {
        const msg = (err && err.message) || String(err);
        trace(`LR-01 runtime guard error session=${sessionKey} tool=${toolName}: ${msg}`);
        if (isRedlineMutationTool(toolName)) {
          return `[dsh-hardgate] 运行时守卫评估异常，红线写/执行工具 ${toolName} 按 Fail-Closed 策略拒绝：${msg}`;
        }
        return undefined;
      }
    };
  };

  const applySessionRestrict = (key, agent, plan, roleLabel) => {
    const actx = agent && agent.ctx;
    if (!actx || !actx.tools || typeof actx.tools.restrict !== 'function') {
      markRestrictBroken(`会话 ${key}（角色=${roleLabel}）缺少 actx.tools.restrict，无法实施 LR-01 工具隔离`);
      return { ok: false, error: '当前会话缺少 tools.restrict 接口，无法切换为 team 模式' };
    }

    if (sessionRestrictDisposers.has(key)) {
      return { ok: true, already: true, denyTools: [...plan.denyTools] };
    }

    let lift;
    try {
      lift = actx.tools.restrict({ deny: plan.denyTools });
    } catch (errFirst) {
      trace(`会话 ${key} restrict 首次失败，立刻重试一次：${(errFirst && errFirst.message) || errFirst}`);
      lift = actx.tools.restrict({ deny: plan.denyTools });
    }

    if (typeof lift !== 'function') {
      markRestrictBroken(`会话 ${key} restrict 返回非函数，无法确认工具已被遮断`);
      return { ok: false, error: '宿主 restrict 返回非函数，未能确认工具已隔离' };
    }

    let guardLift = null;
    const hasGuardApi = Boolean(actx.tools && typeof actx.tools.guard === 'function');
    if (hasGuardApi) {
      runtimeGuardSupported = true;
      let guardFailure = '';
      try {
        guardLift = actx.tools.guard(makeRuntimeGuard(key, plan.denyTools));
        if (typeof guardLift !== 'function') {
          guardFailure = `guard 返回非函数（${typeof guardLift}）`;
        }
      } catch (err) {
        guardFailure = (err && err.message) || String(err);
      }
      if (guardFailure) {
        runtimeGuardFailures++;
        runtimeGuardBroken = true;
        if (!runtimeGuardNote) runtimeGuardNote = `会话 ${key} 运行时 guard 注册失败：${guardFailure}`;
        trace(`LR-01 runtime guard failed session=${key}: ${guardFailure}; rolling back restrict`);
        try {
          lift();
        } catch {
          /* ignore */
        }
        return { ok: false, error: `运行时 guard 注册失败，已回滚 restrict，未进入 team 模式：${guardFailure}` };
      }
      trace(`LR-01 runtime guard armed session=${key} deny=[${plan.denyTools.join(',')}]`);
    } else {
      if (!runtimeGuardBroken) {
        runtimeGuardNote = '当前宿主未提供 actx.tools.guard；restrict 无法隐藏的自有作用域工具只能依赖 pre-execute 拦截';
      }
      trace(`actx.tools.guard unavailable session=${key}; rely on tools/pre-execute only`);
    }

    let lifted = false;
    const managedLift = () => {
      if (lifted) return;
      lifted = true;
      sessionRestrictDisposers.delete(key);
      sessionRuntimeGuarded.delete(key);
      sessionDenyTools.delete(key);
      if (typeof guardLift === 'function') {
        try {
          guardLift();
        } catch {
          /* ignore */
        }
      }
      try {
        lift();
      } catch {
        /* ignore */
      }
    };
    sessionRestrictDisposers.set(key, managedLift);
    sessionDenyTools.set(key, [...plan.denyTools]);
    if (typeof guardLift === 'function') sessionRuntimeGuarded.add(key);
    trackLiveAgent(key, agent);

    restrictedSessions++;
    lastAppliedDenyTools = [...plan.denyTools];
    trace(`LR-01 restricted session=${key} role=${roleLabel} deny=[${plan.denyTools.join(',')}]`);
    return { ok: true, already: false, denyTools: [...plan.denyTools] };
  };

  const setSessionMode = (agent, targetMode) => {
    if (targetMode !== 'solo' && targetMode !== 'team') {
      return { ok: false, error: '模式仅支持 solo 或 team' };
    }
    const key = resolveSessionKey(agent, null);
    if (!key) {
      return { ok: false, error: '无法识别当前会话 ID，请重试' };
    }
    if (targetMode === 'solo') {
      releaseSessionRestrict(key);
      rememberSessionMode(key, 'solo');
      trace(`session=${key} switched to solo via human command`);
      return { ok: true, mode: 'solo', sessionKey: key };
    }
    const loaded = getLoaded();
    const teamConfig = { ...loaded.config, mode: 'team' };
    const plan = getRoleRestrictionPlan('lead', teamConfig);
    const res = applySessionRestrict(key, agent, plan, 'lead');
    if (!res.ok) return res;
    rememberSessionMode(key, 'team');
    trace(`session=${key} switched to team via human command`);
    return { ok: true, mode: 'team', sessionKey: key, already: res.already, denyTools: res.denyTools };
  };

  const trackLiveAgent = (key, agent) => {
    if (!key || !agent) return;
    const alreadyTracked = liveAgents.has(key);
    liveAgents.set(key, agent);
    if (liveAgents.size > 2000) {
      const oldest = liveAgents.keys().next().value;
      if (oldest !== undefined && oldest !== key) liveAgents.delete(oldest);
    }
    if (!alreadyTracked && agent.ctx && typeof agent.ctx.effect === 'function') {
      try {
        agent.ctx.effect(() => () => {
          liveAgents.delete(key);
          sessionRestrictDisposers.delete(key);
          sessionRuntimeGuarded.delete(key);
          sessionDenyTools.delete(key);
          sessionModes.delete(key);
          clearSessionGrants(key);
        });
      } catch {
        /* ignore */
      }
    }
  };

  const setSessionModeById = (sessionId, targetMode) => {
    const key = String(sessionId || '').trim();
    if (!key) {
      return { ok: false, error: '缺少 sessionId' };
    }
    if (targetMode !== 'solo' && targetMode !== 'team') {
      return { ok: false, error: '模式仅支持 solo 或 team' };
    }
    const liveAgent = liveAgents.get(key);
    if (liveAgent) {
      return setSessionMode(liveAgent, targetMode);
    }
    // P1-2 安全加固：全局默认为 team 时，禁止对尚未创建的 sessionId 预武装降级为 solo；
    // 若全局默认本来就是 solo，允许取消此前预武装的 team 恢复为 solo（避免空白会话点成 team 后点不回来）。
    if (targetMode === 'solo') {
      if (getLoaded().config.mode === 'team') {
        return { ok: false, error: '未找到活跃会话，禁止提前将未来会话降级为 solo 模式' };
      }
      sessionModes.delete(key);
      releaseSessionRestrict(key);
      trace(`session=${key} pre-arm cleared back to default solo via UI route`);
      return { ok: true, mode: 'solo', sessionKey: key, deferred: true };
    }
    rememberSessionMode(key, targetMode);
    trace(`session=${key} pre-armed to ${targetMode} via UI route (deferred until agent/created)`);
    return { ok: true, mode: targetMode, sessionKey: key, deferred: true };
  };

  const normalizeKey = (relPath) => String(relPath || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase();
  const isInsideProjectRoot = (absPath) => {
    if (!absPath) return false;
    const rel = path.relative(path.resolve(projectRoot), path.resolve(absPath)).replace(/\\/g, '/');
    return Boolean(rel && rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel) && !/^[a-z]:\//i.test(rel));
  };

  /**
   * 核销已发出的 ask 一次性审批：
   * - 若对应文件哈希已相对 ask 前发生变化，说明人类在宿主弹窗点了“允许一次”且写入已落地：
   *   刷新该文件的受保护基线（避免误报 TAMPER_DETECTED），并写入 .dsh/audit.jsonl（HUMAN_OVERRIDE）；
   * - 若 clearUnchangedPending=true 且文件未变化，说明人类点了拒绝/取消，立即清理过期待核销项，
   *   防止后续外部绕过篡改借用旧的 ask 记录。
   */
  const reconcileProtectedIntegrity = ({ clearUnchangedPending = false } = {}) => {
    for (const [key, pending] of [...pendingHumanApprovals.entries()]) {
      const nowState = readFileHashState(pending.abs);
      const changed = nowState.existed !== pending.beforeExisted || nowState.sha256 !== pending.beforeSha256;
      if (changed) {
        pendingHumanApprovals.delete(key);
        const existingBaseline = protectedBaseline.find(
          (b) => normalizeKey(b.abs) === normalizeKey(pending.abs) || normalizeKey(b.rel) === normalizeKey(pending.rel),
        );
        if (existingBaseline) {
          existingBaseline.existed = nowState.existed;
          existingBaseline.sha256 = nowState.sha256;
        } else if (isInsideProjectRoot(pending.abs)) {
          protectedBaseline.push({
            rel: pending.rel,
            abs: pending.abs,
            existed: nowState.existed,
            sha256: nowState.sha256,
          });
        }
        appendAuditEntry(projectRoot, {
          event: 'HUMAN_OVERRIDE',
          source: pending.source || 'dsh-ask-once',
          file: pending.rel,
          toolName: pending.toolName,
          beforeSha256: pending.beforeSha256,
          afterSha256: nowState.sha256,
        });
        trace(`HUMAN_OVERRIDE recorded via ${pending.source || 'dsh-ask-once'}: ${pending.rel} (${pending.toolName})`);
      } else if (clearUnchangedPending) {
        pendingHumanApprovals.delete(key);
      }
    }
    return detectProtectedFileTampering(projectRoot, protectedBaseline);
  };

  const getLoaded = () => lockedLoaded;

  // 1. 挂载 root 级 agent/created 监听，落实 LR-01 工具级硬隔离（actx.tools.restrict）
  const agentBound = subscribeEvent(
    ctx,
    'agent/created',
    (event) => {
      try {
        const agent = event && event.agent;
        const key = resolveSessionKey(agent, event);
        if (!key) return;
        trackLiveAgent(key, agent);
        if (handledAgents.has(key)) return;

        const loaded = getLoaded();
        const effectiveMode = getEffectiveSessionMode(key);
        const effectiveConfig = effectiveMode === loaded.config.mode ? loaded.config : { ...loaded.config, mode: effectiveMode };
        const roleInfo = resolveSessionRole(event || {}, {
          mode: effectiveMode,
          subagentIdPattern,
        });
        const plan = getRoleRestrictionPlan(roleInfo.role, effectiveConfig);
        if (!plan.shouldRestrict) {
          rememberAgent(key);
          return;
        }

        const res = applySessionRestrict(key, agent, plan, roleInfo.role);
        if (res.ok) {
          rememberAgent(key);
        }
      } catch (err) {
        markRestrictBroken(`agent/created 处理异常：${(err && err.message) || err}`);
      }
    },
    { trace },
  );

  agentListenerCtx = agentBound.kind;
  agentListenerError = agentBound.error;
  if (agentBound.unsub) disposers.push(agentBound.unsub);
  if (agentListenerCtx !== 'root') {
    trace(`agent/created 未挂到 root ctx（当前=${agentListenerCtx}），DSH 0.3.0+ 跨作用域会话可能收不到事件`);
  }

  // 2. 可选探测挂载 tools/pre-execute（DSH 0.3.0-rc.4 真实 waterfall 契约：(exec, next) => Promise<PreToolDecision>）
  // 编排顺序：① 核销上一次 ask 审批结果 → ② FILE-GUARD 门禁自保护（硬底线 deny / 主对话改规则文件走原生 ask）→ ③ LR-01 角色与命令边界；
  // 异常处理：写/执行类红线工具 Fail-Closed（默认拒绝），只读/未知工具 Fail-Open（放行）。
  if (enableOptionalHooks) {
    const onPreExecute = async (exec, next) => {
      let deniedReason = '';
      let askDecision = null;
      let toolName = '';
      try {
        // 先核销上一轮 ask 审批（已落地则记入 audit.jsonl 并刷新基线；未变动说明已被拒，清掉旧待核销项）
        reconcileProtectedIntegrity({ clearUnchangedPending: true });

        toolName = exec && typeof exec.name === 'string' ? exec.name : '';
        const loaded = getLoaded();
        const rawArgs = exec && exec.arguments && typeof exec.arguments === 'object' ? exec.arguments : {};
        const agent = exec && typeof exec === 'object' ? exec.agent : null;
        const isSubagent = agent
          ? resolveSessionRole({ agent }, { mode: 'team', subagentIdPattern }).role !== 'lead'
          : false;

        const extractApprovalContext = (execObj, agentObj) => {
          const sources = [
            execObj,
            execObj && execObj.options,
            agentObj,
            agentObj && agentObj.options,
            agentObj && agentObj.config,
            agentObj && agentObj.session && agentObj.session.header,
          ].filter((s) => s && typeof s === 'object');
          const out = {};
          for (const src of sources) {
            if (out.permissionPreset === undefined && typeof src.permissionPreset === 'string') out.permissionPreset = src.permissionPreset;
            if (out.approvalPolicy === undefined && typeof src.approvalPolicy === 'string') out.approvalPolicy = src.approvalPolicy;
            if (out.permissionMode === undefined && typeof src.permissionMode === 'string') out.permissionMode = src.permissionMode;
            if (out.sandboxMode === undefined && typeof src.sandboxMode === 'string') out.sandboxMode = src.sandboxMode;
            if (out.sandboxPolicy === undefined && typeof src.sandboxPolicy === 'string') out.sandboxPolicy = src.sandboxPolicy;
            if (out.approvalMode === undefined && typeof src.approvalMode === 'string') out.approvalMode = src.approvalMode;
            if (out.approval === undefined && typeof src.approval === 'string') out.approval = src.approval;
            if (out.fullAccess === undefined && (typeof src.fullAccess === 'boolean' || typeof src.fullAccess === 'string')) out.fullAccess = src.fullAccess;
            if (out.autoApprove === undefined && (typeof src.autoApprove === 'boolean' || typeof src.autoApprove === 'string')) out.autoApprove = src.autoApprove;
          }
          // 直接读取 DSH 真实服务 permissionPresets / sandboxPolicy（ISSUE-002:233-236）
          const session = agentObj && agentObj.session;
          if (session) {
            for (const targetCtx of [agentObj && agentObj.ctx, ctx]) {
              if (!targetCtx || typeof targetCtx.get !== 'function') continue;
              if (out.permissionPreset === undefined) {
                try {
                  const preset = targetCtx.get('permissionPresets')?.current?.(session);
                  if (typeof preset === 'string' && preset.trim()) {
                    out.permissionPreset = preset.trim();
                  }
                } catch {
                  /* ignore */
                }
              }
              if (out.sandboxMode === undefined) {
                try {
                  const sb = targetCtx.get('sandboxPolicy')?.overrideOf?.(session);
                  if (typeof sb === 'string' && sb.trim()) {
                    out.sandboxMode = sb.trim();
                  }
                } catch {
                  /* ignore */
                }
              }
              if (out.approvalPolicy === undefined) {
                try {
                  const ap = targetCtx.get('approval')?.effectivePolicy?.(session);
                  if (typeof ap === 'string' && ap.trim()) {
                    out.approvalPolicy = ap.trim();
                  }
                } catch {
                  /* ignore */
                }
              }
            }
          }
          return out;
        };

        const extractSessionCwd = (execObj, agentObj) => {
          const candidates = [
            execObj && execObj.host && execObj.host.cwd,
            execObj && execObj.cwd,
            execObj && execObj.options && execObj.options.cwd,
            agentObj && agentObj.session && agentObj.session.header && agentObj.session.header.cwd,
            agentObj && agentObj.options && agentObj.options.cwd,
            agentObj && agentObj.cwd,
          ];
          for (const c of candidates) {
            if (typeof c === 'string' && c.trim()) {
              return path.resolve(c.trim());
            }
          }
          return '';
        };

        const resolveUserQuestionsService = (agentObj) => {
          const targets = [
            agentObj && agentObj.ctx,
            ctx,
            ctx && ctx[Symbol.for('cordis.root')],
          ];
          for (const targetCtx of targets) {
            if (!targetCtx || typeof targetCtx.get !== 'function') continue;
            try {
              const svc = targetCtx.get('userQuestions');
              if (svc && typeof svc.ask === 'function') {
                return svc;
              }
            } catch {
              /* ignore */
            }
          }
          return null;
        };

        const approvalContext = extractApprovalContext(exec, agent);
        const sessionCwd = extractSessionCwd(exec, agent);
        const userQuestionsSvc = resolveUserQuestionsService(agent);
        const isNativeAskMode = isExplicitAskCapableMode(approvalContext);
        const useUserQuestionsChannel = Boolean(userQuestionsSvc) && !isNativeAskMode;
        const fileDecision = evaluateFileGuard(
          {
            toolName,
            args: rawArgs,
            projectRoot,
            sessionCwd,
            isSubagent,
            requireExplicitAskMode: true,
            hasInteractiveQuestionChannel: useUserQuestionsChannel,
            ...approvalContext,
          },
          loaded.config,
        );
        const checkRoleBoundary = () => {
          const sessionKey = resolveSessionKey(agent, exec);
          if (sessionKey && agent) trackLiveAgent(sessionKey, agent);
          const effectiveMode = getEffectiveSessionMode(sessionKey);
          const effectiveConfig = effectiveMode === loaded.config.mode ? loaded.config : { ...loaded.config, mode: effectiveMode };
          const roleInfo = resolveSessionRole(agent ? { agent } : {}, {
            mode: effectiveMode,
            subagentIdPattern,
          });
          const decision = evaluateRoleAction({ role: roleInfo.role, toolName, args: rawArgs }, effectiveConfig);
          if (!decision.allowed) {
            deniedReason = decision.reason || 'LR-01 拒绝调用';
          }
        };
        if (!fileDecision.allowed) {
          if (fileDecision.decisionKind === 'ask') {
            const targetRel = fileDecision.targetRel || fileDecision.protectedPath;
            const targetAbs = fileDecision.targetAbs || path.resolve(projectRoot, targetRel);
            const sessionKey = resolveSessionKey(agent, exec);
            const grantKey = `${sessionKey || '<global>'}::${normalizeKey(targetAbs)}`;
            const existingGrant = sessionFileGrants.get(grantKey);
            const recordPendingApproval = (source) => {
              const approvalKey = normalizeKey(targetAbs);
              if (!pendingHumanApprovals.has(approvalKey)) {
                const beforeState = readFileHashState(targetAbs);
                pendingHumanApprovals.set(approvalKey, {
                  rel: targetRel,
                  abs: targetAbs,
                  toolName,
                  source,
                  protectedPath: fileDecision.protectedPath,
                  beforeExisted: beforeState.existed,
                  beforeSha256: beforeState.sha256,
                  requestedAt: new Date().toISOString(),
                });
              }
            };

            if (isNativeAskMode || !userQuestionsSvc) {
              // 普通审批档（workspace-write / read-only / ask）始终回退宿主原生审批，不得走插件确认卡或签发 grant
              recordPendingApproval('dsh-ask-once');
              trace(`FILE-GUARD ask human approval: file=${targetRel} tool=${toolName}`);
              askDecision = {
                kind: 'ask',
                reason: fileDecision.reason,
                displayReason: fileDecision.displayReason,
              };
            } else if (existingGrant && Date.now() < existingGrant.expiresAt) {
              recordPendingApproval('dsh-user-questions-grant');
              trace(`FILE-GUARD reused active userQuestions grant: file=${targetRel} tool=${toolName}`);
              checkRoleBoundary();
            } else {
              if (existingGrant) sessionFileGrants.delete(grantKey);
              let timeoutHandle = null;
              let removeOuterAbort = null;
              let removeLocalAbort = null;
              const localAbort = new AbortController();
              const outerSignal = exec && exec.signal ? exec.signal : null;
              if (outerSignal) {
                if (outerSignal.aborted) {
                  localAbort.abort(outerSignal.reason);
                } else {
                  const onOuterAbort = () => localAbort.abort(outerSignal.reason);
                  outerSignal.addEventListener('abort', onOuterAbort, { once: true });
                  removeOuterAbort = () => outerSignal.removeEventListener('abort', onOuterAbort);
                }
              }
              try {
                const timeoutSec = Math.max(1, Math.round(questionTimeoutMs / 1000));
                const timeoutPromise = new Promise((_resolve, reject) => {
                  const onAbort = () => {
                    const reason = localAbort.signal.reason;
                    if (reason instanceof Error && typeof reason.code === 'string' && reason.code) {
                      reject(reason);
                      return;
                    }
                    const msg = reason instanceof Error
                      ? reason.message || String(reason)
                      : reason ? String(reason) : 'user question aborted';
                    const err = new Error(msg);
                    err.code = 'ASK_ABORTED';
                    reject(err);
                  };
                  if (localAbort.signal.aborted) {
                    onAbort();
                    return;
                  }
                  localAbort.signal.addEventListener('abort', onAbort, { once: true });
                  removeLocalAbort = () => localAbort.signal.removeEventListener('abort', onAbort);
                  timeoutHandle = setTimeout(() => {
                    const err = new Error(`user question timed out after ${questionTimeoutMs}ms`);
                    err.code = 'ASK_TIMED_OUT';
                    localAbort.abort(err);
                    reject(err);
                  }, questionTimeoutMs);
                });
                const matchKind = fileDecision.matchKind || 'rule';
                const kindLabel =
                  matchKind === 'contract'
                    ? '受保护契约'
                    : matchKind === 'config'
                      ? '门禁配置文件'
                      : '规矩文件';
                const cardHeader =
                  matchKind === 'contract'
                    ? '修改受保护契约确认'
                    : matchKind === 'config'
                      ? '修改门禁配置文件确认'
                      : '修改规矩文件确认';
                const askPromise = Promise.resolve(userQuestionsSvc.ask({
                  agent,
                  timeoutMs: questionTimeoutMs,
                  questions: [
                    {
                      id: QUESTION_ID,
                      header: cardHeader,
                      question: `AI 想修改你的${kindLabel}「${targetRel}」，允许这次改动吗？`,
                      detail: `目标文件：${targetRel}\n目标类别：${kindLabel}\n使用工具：${toolName}\n说明：点「允许本次修改」后，3 分钟内对同一文件的连续修改不再重复弹窗，并自动留痕；超时未响应（${timeoutSec} 秒）将自动拒绝。`,
                      options: [
                        {
                          label: APPROVE_LABEL,
                          description: '仅放行这一波修改（3 分钟内同文件不再重复打扰），不会设为始终允许',
                        },
                        {
                          label: REJECT_LABEL,
                          description: '拒绝本次修改，保持当前内容不变',
                        },
                      ],
                      intent: { kind: 'approval', approve: APPROVE_LABEL, reject: REJECT_LABEL },
                    },
                  ],
                  signal: localAbort.signal,
                }));
                askPromise.catch(() => {});
                const uqResult = await Promise.race([askPromise, timeoutPromise]);
                const answers = uqResult && Array.isArray(uqResult.answers) ? uqResult.answers : [];
                const ans = answers.find((item) => item && item.id === QUESTION_ID);
                const selected = ans && Array.isArray(ans.selected) ? ans.selected : [];
                if (selected.includes(APPROVE_LABEL) && !selected.includes(REJECT_LABEL)) {
                  sessionFileGrants.set(grantKey, {
                    expiresAt: Date.now() + grantTtlMs,
                    grantedAt: Date.now(),
                    rel: targetRel,
                    abs: targetAbs,
                  });
                  recordPendingApproval('dsh-user-questions-once');
                  trace(`FILE-GUARD approved via userQuestions: file=${targetRel} tool=${toolName}`);
                  checkRoleBoundary();
                } else {
                  trace(`FILE-GUARD rejected via userQuestions: file=${targetRel} tool=${toolName}`);
                  deniedReason = `你已拒绝本次修改${kindLabel}「${targetRel}」的请求，原文件保持不变。`;
                }
              } catch (err) {
                const code = err && typeof err.code === 'string' && err.code ? err.code : 'ERROR';
                const msg = (err && err.message) || String(err);
                const matchKind = fileDecision.matchKind || 'rule';
                const kindLabel =
                  matchKind === 'contract'
                    ? '受保护契约'
                    : matchKind === 'config'
                      ? '门禁配置文件'
                      : '规矩文件';
                trace(`FILE-GUARD userQuestions.ask failed (${code}): ${msg}`);
                deniedReason = `无法弹出或完成确认窗口（${code}），已安全拦截对${kindLabel}「${targetRel}」的修改：${msg}`;
              } finally {
                if (timeoutHandle !== null) clearTimeout(timeoutHandle);
                if (removeLocalAbort) removeLocalAbort();
                if (removeOuterAbort) removeOuterAbort();
              }
            }
          } else {
            deniedReason = fileDecision.reason || 'FILE-GUARD 门禁自保护拒绝修改';
          }
        } else {
          checkRoleBoundary();
        }
      } catch (err) {
        const msg = (err && err.message) || String(err);
        trace(`tools/pre-execute error: ${msg}`);
        if (isRedlineMutationTool(toolName)) {
          deniedReason = `[dsh-hardgate] 红线写/执行工具 ${toolName} 安全评估异常，按 Fail-Closed 策略拒绝执行：${msg}`;
        }
      }
      if (askDecision) {
        return askDecision;
      }
      if (deniedReason) {
        return { kind: 'deny', reason: deniedReason };
      }
      return next();
    };
    const preBound = subscribeEvent(ctx, 'tools/pre-execute', onPreExecute, { trace });
    preExecuteKind = preBound.kind;
    if (preBound.unsub) disposers.push(preBound.unsub);
  }

  // 3. 通过 ctx.tools.register 注册 6 个机械门禁工具
  // 只读探测：当前受限会话的 getAll 工具清单里，还有哪些被禁止工具因「own-scope 注册」未能被 restrict 隐藏。
  // 探测失败不抛错；状态如实写进 note，不把「没探到」当成「没有残留」。
  const probeRestrictResidualVisibleTools = () => {
    const residual = new Set();
    let probedSessions = 0;
    let skippedSessions = 0;
    let note = '';
    for (const sessionKey of sessionRestrictDisposers.keys()) {
      const agent = liveAgents.get(sessionKey);
      const denied = sessionDenyTools.get(sessionKey) || [];
      if (!agent || denied.length === 0) {
        skippedSessions++;
        continue;
      }
      const services = [];
      if (agent.ctx && agent.ctx.tools) services.push(agent.ctx.tools);
      if (ctx && ctx.tools && !services.includes(ctx.tools)) services.push(ctx.tools);
      let defs = null;
      for (const svc of services) {
        if (!svc || typeof svc.getAll !== 'function') continue;
        try {
          const out = svc.getAll(agent);
          if (Array.isArray(out)) {
            defs = out;
            break;
          }
        } catch (err) {
          note = `getAll 探测失败：${(err && err.message) || err}`;
        }
      }
      if (!defs) {
        skippedSessions++;
        continue;
      }
      probedSessions++;
      for (const def of defs) {
        const name = def && typeof def.name === 'string' ? def.name : '';
        if (name && denied.includes(name)) residual.add(name);
      }
    }
    if (skippedSessions > 0) {
      note = `${note ? `${note}；` : ''}${skippedSessions} 个受限会话缺少可用的工具清单探测（getAll），残留可见工具未完整枚举`;
    }
    return {
      names: [...residual].sort(),
      probedSessions,
      skippedSessions,
      note,
    };
  };

  const toolDefs = [
    {
      name: 'hardgate_status',
      description: '查看 dsh-hardgate 当前运行模式、配置来源、root 监听绑定、篡改检测与人工放行审计状态',
      parameters: { type: 'object', properties: {}, additionalProperties: false },
      execute: async () => {
        const loaded = getLoaded();
        const tamper = reconcileProtectedIntegrity({ clearUnchangedPending: false });
        const auditSummary = readAuditSummary(projectRoot);
        const residualProbe = probeRestrictResidualVisibleTools();
        return {
          ok: true,
          plugin: name,
          projectRoot,
          mode: loaded.config.mode,
          configSource: loaded.source,
          configSourcePath: loaded.sourcePath,
          configErrors: loaded.errors,
          sessionBaseSha,
          tamperDetected: tamper.tampered,
          tamperFindings: tamper.findings,
          humanOverrides: {
            count: auditSummary.humanOverrideCount,
            badge: auditSummary.badge,
            auditLogPath: auditSummary.path,
          },
          activeTeamSessions: sessionRestrictDisposers.size,
          commandRegistered,
          webRoutesRegistered,
          agentListenerCtx,
          agentListenerError,
          restrictedSessions,
          restrictFailures,
          restrictBroken,
          restrictNote,
          runtimeGuardSupported,
          runtimeGuardedSessions: sessionRuntimeGuarded.size,
          runtimeGuardFailures,
          runtimeGuardBroken,
          runtimeGuardNote,
          restrictResidualVisibleTools: residualProbe.names,
          restrictResidualProbeNote: residualProbe.note,
          lastAppliedDenyTools,
          optionalHooks: {
            preExecute: preExecuteKind,
          },
          recentTrace: traceLog.slice(-10),
        };
      },
    },
    {
      name: 'hardgate_verify',
      description: '运行全量 0-Token 机械门禁（LR-04/05/06/07/08），返回 PASS/WARN/BLOCK（范围与基准由插件启动快照锁定）',
      parameters: {
        type: 'object',
        properties: {
          scanDirs: { type: 'array', items: { type: 'string' }, description: '可选，覆盖 LR-05 扫描目录列表' },
          reportFiles: { type: 'array', items: { type: 'string' }, description: '可选，待检查的汇报 Markdown 文件路径' },
          reportText: { type: 'string', description: '可选，直接校验一段汇报文本（LR-04/08）' },
        },
        additionalProperties: false,
      },
      execute: async (args = {}) => {
        const tamper = reconcileProtectedIntegrity({ clearUnchangedPending: false });
        return runGateVerify({
          projectRoot,
          modeOverride,
          configSnapshot: getLoaded(),
          tamperFindings: tamper.findings,
          scanDirs: args.scanDirs,
          reportFiles: args.reportFiles,
          reportText: args.reportText,
          baseRef: sessionBaseSha || undefined,
          writeReportPath: defaultReportPath || undefined,
        });
      },
    },
    {
      name: 'hardgate_scan_secrets',
      description: 'LR-05 定向防泄密扫描：检查指定目录或文本是否含 sk-/nt_/channelSecrets/内网IP/个人路径（命中已脱敏）',
      parameters: {
        type: 'object',
        properties: {
          dirs: { type: 'array', items: { type: 'string' }, description: '待扫描目录列表' },
          text: { type: 'string', description: '待扫描纯文本（与 dirs 二选一或同时提供）' },
        },
        additionalProperties: false,
      },
      execute: async (args = {}) => {
        const { config } = getLoaded();
        if (typeof args.text === 'string' && args.text.length > 0) {
          const findings = scanTextForSecrets(args.text, config.secrets, { fileLabel: '<inline-text>' });
          const summary = resolveSecretFindingsStatus(findings, config.secrets);
          return {
            status: summary.status,
            blockingCount: summary.blockingCount,
            warningCount: summary.warningCount,
            findings,
          };
        }
        return scanDirectoriesForSecrets(projectRoot, config.secrets, {
          explicitDirs: args.dirs,
        });
      },
    },
    {
      name: 'hardgate_check_text',
      description: 'LR-04/LR-08 话术要素校验：检查汇报文本是否含无依据绝对词或空口道歉',
      parameters: {
        type: 'object',
        properties: {
          text: { type: 'string', description: '待校验的汇报或复盘文本' },
          label: { type: 'string', description: '可选文本标签' },
        },
        required: ['text'],
        additionalProperties: false,
      },
      execute: async (args = {}) => {
        const { config } = getLoaded();
        return lintReportText(args.text || '', config.phraseLinter, { label: args.label || '<inline>' });
      },
    },
    {
      name: 'hardgate_check_waivers',
      description: 'LR-06 豁免台账校验：检查 waivers.json 是否存在过期、缺责任人或跨版本静默继承',
      parameters: {
        type: 'object',
        properties: {
          currentVersion: { type: 'string', description: '可选，覆盖当前项目版本号' },
        },
        additionalProperties: false,
      },
      execute: async (args = {}) => {
        const { config } = getLoaded();
        return checkWaiverLedger(projectRoot, config.waivers, {
          currentVersion: args.currentVersion || config.projectVersion,
        });
      },
    },
    {
      name: 'hardgate_semantic_prompt',
      description: 'Phase 3 语义终审入口：在机械门禁通过后，生成隔离只读审验子代理的 LR-02/LR-03 审验指令',
      parameters: {
        type: 'object',
        properties: {
          projectName: { type: 'string' },
          targetVersion: { type: 'string' },
          evidencePaths: { type: 'array', items: { type: 'string' } },
          externalAuditDiffPath: { type: 'string' },
          audience: { type: 'string', enum: ['dev', 'plain'], description: '可选，dev（开发版）或 plain（面向外行的大白话版）' },
        },
        additionalProperties: false,
      },
      execute: async (args = {}) => {
        const { config } = getLoaded();
        const tamper = reconcileProtectedIntegrity({ clearUnchangedPending: false });
        const report = runGateVerify({
          projectRoot,
          modeOverride,
          configSnapshot: getLoaded(),
          tamperFindings: tamper.findings,
          baseRef: sessionBaseSha || undefined,
        });
        return buildSemanticReviewPrompt({
          projectName: args.projectName || path.basename(projectRoot),
          targetVersion: args.targetVersion || config.projectVersion,
          gateReport: report,
          checklist: config.semanticReview && config.semanticReview.checklist,
          evidencePaths: args.evidencePaths,
          externalAuditDiffPath: args.externalAuditDiffPath,
          audience: args.audience,
        });
      },
    },
  ];

  if (ctx && ctx.tools && typeof ctx.tools.register === 'function') {
    for (const t of toolDefs) {
      try {
        const dispose = ctx.tools.register({
          name: t.name,
          description: t.description,
          parameters: t.parameters,
          output: {
            schema: { type: 'object', properties: {}, additionalProperties: true },
            render: (_args, value) => toTextBlocks(renderSummary(t.name, value)),
          },
          execute: async (args) => {
            const out = await t.execute(args);
            return out === undefined ? null : JSON.parse(JSON.stringify(out));
          },
        });
        if (typeof dispose === 'function') disposers.push(dispose);
      } catch (err) {
        trace(`register tool ${t.name} failed: ${(err && err.message) || err}`);
      }
    }
  }

  // 3.5 注册人类专用斜杠命令 /hardgate（仅支持当前会话 solo/team 动态切换与状态查询，AI 无法调用）
  // Cordis 4.2 规则：不在模块顶层 export inject（保持 cordis.patch.yml 的 inject: ['tools'] 必选生效），
  // 可选服务 commands 通过 ctx.inject(['commands'], cb) 子 fiber 注册，与已验证的线上插件保持一致。
  const registerSlashCommand = (commandsSvc, ownerCtx) => {
    if (!commandsSvc || typeof commandsSvc.register !== 'function' || commandRegistered !== 'disabled') {
      return false;
    }
    try {
      const disposeCmd = commandsSvc.register({
        name: 'hardgate',
        description: '查看或切换当前对话的 dsh-hardgate 门禁模式（solo | team | status）',
        input: { hint: 'solo | team | status' },
        handler: async ({ agent, rawInput } = {}) => {
          const arg = String(rawInput || '').trim().toLowerCase();
          const sessionKey = resolveSessionKey(agent, null);
          if (arg === '' || arg === 'status') {
            const currentMode = getEffectiveSessionMode(sessionKey);
            const auditSummary = readAuditSummary(projectRoot);
            const defaultMode = getLoaded().config.mode;
            return {
              kind: 'success',
              text: [
                `dsh-hardgate 当前对话模式：${currentMode}（全局默认：${defaultMode}，当前锁定 team 对话数：${sessionRestrictDisposers.size}）`,
                `sessionBaseSha=${sessionBaseSha || '<none>'} | 人工放行=${auditSummary.badge || `HUMAN_OVERRIDE ×${auditSummary.humanOverrideCount}`}`,
                '切换命令：/hardgate team（仅锁当前对话） | /hardgate solo（仅恢复当前对话）',
              ].join('\n'),
            };
          }
          if (arg === 'team') {
            const res = setSessionMode(agent, 'team');
            if (!res.ok) return { kind: 'error', text: res.error };
            return {
              kind: 'success',
              text: '当前对话已切换为 team 模式（仅影响本对话，其他并发对话不受影响）。主控已禁用写文件与跑测试工具，请通过子代理分工执行。',
            };
          }
          if (arg === 'solo') {
            const res = setSessionMode(agent, 'solo');
            if (!res.ok) return { kind: 'error', text: res.error };
            return {
              kind: 'success',
              text: '当前对话已切换为 solo 模式（仅影响本对话）。已恢复主对话写文件权限；反假绿、规则自保护与原生一次性审批弹窗依然生效。',
            };
          }
          return {
            kind: 'error',
            text: '用法：/hardgate solo | /hardgate team | /hardgate status',
          };
        },
      });
      let cmdDisposed = false;
      const wrappedDispose = () => {
        if (cmdDisposed) return;
        cmdDisposed = true;
        commandRegistered = 'disabled';
        if (typeof disposeCmd === 'function') {
          try {
            disposeCmd();
          } catch {
            /* ignore */
          }
        }
      };
      if (ownerCtx && typeof ownerCtx.effect === 'function') {
        ownerCtx.effect(() => wrappedDispose);
      } else {
        disposers.push(wrappedDispose);
      }
      commandRegistered = '/hardgate';
      trace('slash command /hardgate registered');
      return true;
    } catch (err) {
      trace(`register slash command /hardgate failed: ${(err && err.message) || err}`);
      return false;
    }
  };

  if (ctx && typeof ctx.inject === 'function') {
    try {
      const cmdFiber = ctx.inject(['commands'], (cmdCtx) => {
        registerSlashCommand(cmdCtx && cmdCtx.commands, cmdCtx);
      });
      if (cmdFiber && typeof cmdFiber.dispose === 'function') {
        disposers.push(() => cmdFiber.dispose());
      }
    } catch (err) {
      trace(`defer /hardgate command inject skipped: ${(err && err.message) || err}`);
    }
  } else if (ctx) {
    try {
      registerSlashCommand(ctx.commands, ctx);
    } catch (err) {
      trace(`direct /hardgate command lookup skipped: ${(err && err.message) || err}`);
    }
  }

  // 3.6 注册单会话 UI 开关后端路由 /api/hardgate/session-mode（仅接受同源 / 桌面端 dsh-app://app / 本机回环请求）
  const isAllowedUiOrigin = (req) => {
    const headers = (req && req.headers) || {};
    const origin = typeof headers.origin === 'string' ? headers.origin.trim() : '';
    if (!origin) return true;
    if (origin.toLowerCase() === 'null') return false;
    if (origin.toLowerCase().startsWith('dsh-app://')) return true;
    try {
      const parsed = new URL(origin);
      const host = parsed.hostname.toLowerCase();
      if (host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]') {
        return true;
      }
      const reqHost = typeof headers.host === 'string' ? headers.host.trim().toLowerCase() : '';
      if (reqHost && parsed.host.toLowerCase() === reqHost) {
        return true;
      }
    } catch {
      return false;
    }
    return false;
  };

  const sendJson = (res, statusCode, payload) => {
    const body = JSON.stringify(payload);
    const headers = {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    };
    if (typeof res.writeHead === 'function') {
      res.writeHead(statusCode, headers);
    } else {
      res.statusCode = statusCode;
      if (typeof res.setHeader === 'function') {
        res.setHeader('content-type', headers['content-type']);
        res.setHeader('cache-control', headers['cache-control']);
      }
    }
    res.end(body);
  };

  const readJsonBody = async (req, maxBytes = 4096) => {
    if (req && req.body !== undefined) {
      if (typeof req.body === 'object' && req.body !== null) {
        try {
          if (Buffer.byteLength(JSON.stringify(req.body), 'utf8') > maxBytes) {
            return { ok: false, status: 413, error: '请求体超过 4096 字节上限' };
          }
        } catch {
          return { ok: false, status: 400, error: 'JSON 请求体格式错误' };
        }
        return { ok: true, data: req.body };
      }
      if (typeof req.body === 'string') {
        if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
          return { ok: false, status: 413, error: '请求体超过 4096 字节上限' };
        }
        try {
          return { ok: true, data: JSON.parse(req.body || '{}') };
        } catch {
          return { ok: false, status: 400, error: 'JSON 请求体格式错误' };
        }
      }
    }
    if (!req || typeof req[Symbol.asyncIterator] !== 'function') {
      return { ok: true, data: {} };
    }
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      total += buf.length;
      if (total > maxBytes) {
        return { ok: false, status: 413, error: '请求体超过 4096 字节上限' };
      }
      chunks.push(buf);
    }
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw) return { ok: true, data: {} };
    try {
      return { ok: true, data: JSON.parse(raw) };
    } catch {
      return { ok: false, status: 400, error: 'JSON 请求体格式错误' };
    }
  };

  const registerWebRoutes = (webServerSvc, ownerCtx) => {
    if (!webServerSvc || typeof webServerSvc.register !== 'function' || webRoutesRegistered !== 'disabled') {
      return false;
    }
    try {
      const disposeRoute = webServerSvc.register({
        kind: 'exact',
        path: '/api/hardgate/session-mode',
        handler: async (req, res) => {
          try {
            if (!isAllowedUiOrigin(req)) {
              sendJson(res, 403, { ok: false, error: '禁止的请求来源' });
              return;
            }
            const method = String((req && req.method) || 'GET').toUpperCase();
            const headers = (req && req.headers) || {};
            const hasUiHeader = String(headers['x-dsh-hardgate-ui'] || '').trim() === '1';
            if (method === 'GET') {
              const parsedUrl = new URL((req && req.url) || '/api/hardgate/session-mode', 'http://127.0.0.1');
              const sessionId = (parsedUrl.searchParams.get('sessionId') || '').trim();
              if (!hasUiHeader) {
                sendJson(res, 200, {
                  ok: true,
                  sessionId,
                  mode: getEffectiveSessionMode(sessionId),
                });
                return;
              }
              sendJson(res, 200, {
                ok: true,
                sessionId,
                mode: getEffectiveSessionMode(sessionId),
                defaultMode: getLoaded().config.mode,
                activeTeamSessions: sessionRestrictDisposers.size,
                live: Boolean(sessionId && liveAgents.has(sessionId)),
              });
              return;
            }
            if (method === 'POST') {
              // 桌面端 Electron / __DSH_TRANSPORT__.fetch 在同源/IPC 转发时可能不带 Origin；
              // 若带了 Origin 则前面 isAllowedUiOrigin 已拦截非法来源，这里仍强制校验 x-dsh-hardgate-ui。
              if (!hasUiHeader) {
                sendJson(res, 403, { ok: false, error: '缺少 UI 校验头 x-dsh-hardgate-ui' });
                return;
              }
              const parsedBody = await readJsonBody(req, 4096);
              if (!parsedBody.ok) {
                sendJson(res, parsedBody.status, { ok: false, error: parsedBody.error });
                return;
              }
              const body = parsedBody.data || {};
              const result = setSessionModeById(body.sessionId, body.mode);
              if (!result.ok) {
                sendJson(res, 400, { ok: false, error: result.error });
                return;
              }
              sendJson(res, 200, {
                ok: true,
                sessionId: result.sessionKey,
                mode: result.mode,
                deferred: Boolean(result.deferred),
                already: Boolean(result.already),
                activeTeamSessions: sessionRestrictDisposers.size,
              });
              return;
            }
            sendJson(res, 405, { ok: false, error: '仅支持 GET 或 POST' });
          } catch (err) {
            trace(`/api/hardgate/session-mode error: ${(err && err.message) || err}`);
            sendJson(res, 500, { ok: false, error: '路由处理异常' });
          }
        },
      });
      let routeDisposed = false;
      const wrappedDispose = () => {
        if (routeDisposed) return;
        routeDisposed = true;
        webRoutesRegistered = 'disabled';
        if (typeof disposeRoute === 'function') {
          try {
            disposeRoute();
          } catch {
            /* ignore */
          }
        }
      };
      if (ownerCtx && typeof ownerCtx.effect === 'function') {
        ownerCtx.effect(() => wrappedDispose);
      } else {
        disposers.push(wrappedDispose);
      }
      webRoutesRegistered = '/api/hardgate/session-mode';
      trace('webServer route /api/hardgate/session-mode registered');
      return true;
    } catch (err) {
      trace(`register webServer route failed: ${(err && err.message) || err}`);
      return false;
    }
  };

  if (ctx && typeof ctx.inject === 'function') {
    try {
      const webFiber = ctx.inject(['webServer'], (webCtx) => {
        registerWebRoutes(webCtx && webCtx.webServer, webCtx);
      });
      if (webFiber && typeof webFiber.dispose === 'function') {
        disposers.push(() => webFiber.dispose());
      }
    } catch (err) {
      trace(`defer webServer route inject skipped: ${(err && err.message) || err}`);
    }
  } else if (ctx) {
    try {
      registerWebRoutes(ctx.webServer, ctx);
    } catch (err) {
      trace(`direct webServer route lookup skipped: ${(err && err.message) || err}`);
    }
  }

  // 4. 幂等 cleanup，防止插件热重载叠加监听与泄漏
  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    for (const lift of [...sessionRestrictDisposers.values()]) {
      try {
        if (typeof lift === 'function') lift();
      } catch {
        /* ignore */
      }
    }
    sessionRestrictDisposers.clear();
    sessionRuntimeGuarded.clear();
    sessionDenyTools.clear();
    sessionModes.clear();
    liveAgents.clear();
    while (disposers.length > 0) {
      const fn = disposers.pop();
      try {
        if (typeof fn === 'function') fn();
      } catch {
        /* ignore */
      }
    }
    handledAgents.clear();
    pendingHumanApprovals.clear();
    sessionFileGrants.clear();
  };

  if (ctx && typeof ctx.effect === 'function') {
    try {
      ctx.effect(() => cleanup);
    } catch {
      if (typeof ctx.on === 'function') ctx.on('dispose', cleanup);
    }
  } else if (ctx && typeof ctx.on === 'function') {
    ctx.on('dispose', cleanup);
  }

  return { cleanup };
}
