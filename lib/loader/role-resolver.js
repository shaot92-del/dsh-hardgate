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

/**
 * 解析当前会话的身份角色。
 * 优先级：
 * 1. solo 模式直接返回 solo（不启用 LR-01 角色边界拦截）
 * 2. 事件/会话显式 role 字段（event.role / agent.role / session.role / metadata.role）
 * 3. 会话/代理 ID 前缀匹配（如 worker-xxx / coder-xxx / tester-xxx）或 parentSessionId 存在性
 * 4. 环境变量 DSH_HARDGATE_ROLE
 * 5. team 模式下默认视为 lead（主对话）
 *
 * @param {object} context
 * @param {{ mode?: 'team'|'solo', subagentIdPattern?: string, env?: object }} [opts]
 * @returns {{ mode: 'team'|'solo', role: string, source: string, sessionKey: string }}
 */
export function resolveSessionRole(context = {}, opts = {}) {
  const mode = opts.mode === 'solo' ? 'solo' : 'team';
  const agent = context.agent || {};
  const session = context.session || agent.session || {};
  const sessionKey = String(agent.id || session.id || context.sessionId || context.id || '');

  if (mode === 'solo') {
    return { mode: 'solo', role: 'solo', source: 'mode:solo', sessionKey };
  }

  const explicitCandidates = [
    [context.role, 'context.role'],
    [agent.role, 'agent.role'],
    [session.role, 'session.role'],
    [agent.metadata && agent.metadata.role, 'agent.metadata.role'],
    [session.metadata && session.metadata.role, 'session.metadata.role'],
  ];
  for (const [val, src] of explicitCandidates) {
    const norm = normalizeRole(val);
    if (norm) {
      return { mode, role: norm, source: src, sessionKey };
    }
  }

  let subagentRe = DEFAULT_SUBAGENT_RE;
  if (typeof opts.subagentIdPattern === 'string' && opts.subagentIdPattern.trim()) {
    try {
      subagentRe = new RegExp(opts.subagentIdPattern, 'i');
    } catch {
      subagentRe = DEFAULT_SUBAGENT_RE;
    }
  }

  if (sessionKey && subagentRe.test(sessionKey)) {
    const prefix = sessionKey.split(/[-_]/)[0];
    return {
      mode,
      role: normalizeRole(prefix) || 'worker',
      source: 'session-id-pattern',
      sessionKey,
    };
  }

  if (session.parentSessionId || agent.parentId || context.isSubagent === true) {
    return { mode, role: 'worker', source: 'parent-session', sessionKey };
  }

  const env = opts.env || process.env;
  const envRole = normalizeRole(env && env.DSH_HARDGATE_ROLE);
  if (envRole) {
    return { mode, role: envRole, source: 'env:DSH_HARDGATE_ROLE', sessionKey };
  }

  return { mode, role: 'lead', source: 'default:team-lead', sessionKey };
}
