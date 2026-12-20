// 会话角色与运行模式解析器（solo / team: lead | coder | tester | reviewer | worker）。

const DEFAULT_SUBAGENT_RE = /^(worker|coder|tester|reviewer|subagent)[-_]/i;

const KNOWN_ROLES = new Set(['lead', 'coder', 'tester', 'reviewer', 'worker', 'solo']);

function normalizeRole(value) {
  if (typeof value !== 'string') return '';
  const v = value.trim().toLowerCase();
  if (!v) return '';
  if (KNOWN_ROLES.has(v)) return v;
  if (v.startsWith('coder')) return 'coder';
  if (v.startsWith('tester') || v.startsWith('qa')) return 'tester';
  if (v.startsWith('reviewer') || v.startsWith('audit')) return 'reviewer';
  if (v.startsWith('worker')) return 'worker';
  if (v === 'main' || v === 'orchestrator' || v === 'coordinator') return 'lead';
  return v;
}

function compileSubagentRegex(pattern) {
  if (typeof pattern === 'string' && pattern.trim()) {
    try {
      return new RegExp(pattern, 'i');
    } catch {
      return DEFAULT_SUBAGENT_RE;
    }
  }
  return DEFAULT_SUBAGENT_RE;
}

function inferSubagentRoleFromKey(sessionKey, subagentRe) {
  if (sessionKey && subagentRe.test(sessionKey)) {
    const prefix = sessionKey.split(/[-_]/)[0];
    return normalizeRole(prefix) || 'worker';
  }
  return 'worker';
}

/**
 * 解析当前会话的身份角色。
 * 优先级：
 * 1. solo 模式直接返回 solo（不启用 LR-01 角色边界拦截）
 * 2. 显式 role 兼容输入（context.role / agent.role / session.role / metadata.role；非 rc.4 宿主原生字段，仅保留兼容）
 * 3. DSH 0.3.0-rc.4 真实子代理结构字段：
 *    - agent.session.header.origin === 'subagent'
 *    - agent.session.header.parentSession 非空
 *    - agent.session.header.delegationDepth > 0
 *    - agent.options.subagentDepth > 0
 * 4. 会话/代理 ID 前缀正则（subagentIdPattern）与旧兼容标记（parentSessionId / parentId / isSubagent）
 * 5. 环境变量 DSH_HARDGATE_ROLE
 * 6. team 模式下默认视为 lead（主对话）
 *
 * @param {object} context
 * @param {{ mode?: 'team'|'solo', subagentIdPattern?: string, env?: object }} [opts]
 * @returns {{ mode: 'team'|'solo', role: string, source: string, sessionKey: string }}
 */
export function resolveSessionRole(context = {}, opts = {}) {
  const mode = opts.mode === 'solo' ? 'solo' : 'team';
  const ctxObj = context && typeof context === 'object' ? context : {};
  const agent = ctxObj.agent && typeof ctxObj.agent === 'object' ? ctxObj.agent : {};
  const session =
    (ctxObj.session && typeof ctxObj.session === 'object' ? ctxObj.session : null) ||
    (agent.session && typeof agent.session === 'object' ? agent.session : {});
  const sessionKey = String(agent.id || session.id || ctxObj.sessionId || ctxObj.id || '');

  if (mode === 'solo') {
    return { mode: 'solo', role: 'solo', source: 'mode:solo', sessionKey };
  }

  // 兼容旧集成与测试的显式 role 字段（注意：DSH 0.3.0-rc.4 宿主原生 agent 不提供这些字段）
  const explicitCandidates = [
    [ctxObj.role, 'compat:context.role'],
    [agent.role, 'compat:agent.role'],
    [session.role, 'compat:session.role'],
    [agent.metadata && agent.metadata.role, 'compat:agent.metadata.role'],
    [session.metadata && session.metadata.role, 'compat:session.metadata.role'],
  ];
  for (const [val, src] of explicitCandidates) {
    const norm = normalizeRole(val);
    if (norm) {
      return { mode, role: norm, source: src, sessionKey };
    }
  }

  const subagentRe = compileSubagentRegex(opts.subagentIdPattern);

  // DSH 0.3.0-rc.4 真实子代理结构字段判定（支持裸 UUID 子代理）
  const header = session.header && typeof session.header === 'object' ? session.header : null;
  const options = agent.options && typeof agent.options === 'object' ? agent.options : null;

  let structuralSource = '';
  if (header && header.origin === 'subagent') {
    structuralSource = 'session-header:subagent';
  } else if (header && typeof header.parentSession === 'string' && header.parentSession.trim()) {
    structuralSource = 'session-header:parentSession';
  } else if (header && Number(header.delegationDepth) > 0) {
    structuralSource = 'session-header:delegationDepth';
  } else if (options && Number(options.subagentDepth) > 0) {
    structuralSource = 'options:subagentDepth';
  }

  if (structuralSource) {
    return {
      mode,
      role: inferSubagentRoleFromKey(sessionKey, subagentRe),
      source: structuralSource,
      sessionKey,
    };
  }

  // 兼容兜底：按 ID 前缀正则或旧 parent/isSubagent 标记识别
  if (sessionKey && subagentRe.test(sessionKey)) {
    return {
      mode,
      role: inferSubagentRoleFromKey(sessionKey, subagentRe),
      source: 'session-id-pattern',
      sessionKey,
    };
  }

  if (session.parentSessionId || agent.parentId || ctxObj.isSubagent === true) {
    return { mode, role: 'worker', source: 'compat:parent-session', sessionKey };
  }

  const env = opts.env || process.env;
  const envRole = normalizeRole(env && env.DSH_HARDGATE_ROLE);
  if (envRole) {
    return { mode, role: envRole, source: 'env:DSH_HARDGATE_ROLE', sessionKey };
  }

  return { mode, role: 'lead', source: 'default:team-lead', sessionKey };
}
