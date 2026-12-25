// LR-01：角色边界防越权引擎（0 Token 纯机械判定）。
// 1. 为 DSH 0.3.0 原生 actx.tools.restrict({ deny }) 生成受限工具清单；
// 2. 在可选 pre-execute 钩子或 CLI 审计中，对工具名与拆解后的 Shell 命令链进行硬拦截。

/**
 * 计算某角色在当前模式下应被 tools.restrict({ deny }) 隐藏的工具清单。
 * @param {string} role
 * @param {object} config
 * @returns {{ shouldRestrict: boolean, denyTools: string[], allowTools: string[] }}
 */
export function getRoleRestrictionPlan(role, config) {
  if (!config || config.mode === 'solo' || role === 'solo') {
    return { shouldRestrict: false, denyTools: [], allowTools: [] };
  }
  const roleRule = config.roles && config.roles[role];
  if (!roleRule) {
    return { shouldRestrict: false, denyTools: [], allowTools: [] };
  }
  const denyTools = Array.isArray(roleRule.denyTools) ? [...new Set(roleRule.denyTools.filter(Boolean))] : [];
  const allowTools = Array.isArray(roleRule.allowTools) ? [...new Set(roleRule.allowTools.filter(Boolean))] : [];
  return {
    shouldRestrict: denyTools.length > 0,
    denyTools,
    allowTools,
  };
}

/**
 * 拆解复合 Shell 命令（处理 &&、||、;、|、$(...)、反引号命令替换，以及 cmd /c / powershell -c / bash -c 包装），
 * 防止通过拼接、子命令替换或子壳包装绕过 LR-01 规则。
 * @param {string} command
 * @returns {string[]}
 */
/**
 * 引号感知的 Shell 命令分段器：仅在单/双引号之外按 &&、||、;、|、换行符、单 & 切分，
 * 避免把 PowerShell/grep 正则参数（如 -match 'a|npm test|b'）里的 | 误切成独立命令。
 * @param {string} text
 * @returns {string[]}
 */
function splitOutsideQuotes(text) {
  const parts = [];
  let buf = '';
  let inSingle = false;
  let inDouble = false;

  const flush = () => {
    if (buf.trim()) parts.push(buf.trim());
    buf = '';
  };

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];

    if (inSingle) {
      buf += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      buf += ch;
      if (ch === '\\' && next !== undefined) {
        buf += next;
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      buf += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      buf += ch;
      continue;
    }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      flush();
      i++;
      continue;
    }
    if (ch === '\r' && next === '\n') {
      flush();
      i++;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&' || ch === '\n' || ch === '\r') {
      flush();
      continue;
    }
    buf += ch;
  }
  flush();
  return parts;
}

function unwrapCommandWrapper(command) {
  let text = String(command || '').trim();
  // 剥离多层子壳包装：cmd /d /s /c "..."、powershell/pwsh -NoLogo -NoProfile -Command "..."、bash -c "..."
  const wrapperRe =
    /^(?:cmd(?:\.exe)?\s+(?:\/[a-z]\s+)*\/c|(?:powershell|pwsh)(?:\.exe)?\s+(?:-(?:nologo|noprofile|noninteractive|mta|sta|executionpolicy\s+\S+|windowstyle\s+\S+)\s+)*-(?:c|command)|(?:ba|z)?sh\s+(?:-[a-z]+\s+)*-c)\s+(['"]?)([\s\S]+)\1$/i;
  for (let depth = 0; depth < 3; depth++) {
    const wrapped = text.match(wrapperRe);
    if (!wrapped) break;
    const inner = wrapped[2].trim();
    if (!inner || inner === text) break;
    text = inner;
  }
  return text;
}

export function splitAndNormalizeCommands(command) {
  if (typeof command !== 'string' || !command.trim()) return [];
  const text = unwrapCommandWrapper(command);

  // 提取 $(...) 与 `...` 内的子命令替换，一并纳入校验
  const embedded = [];
  const subshellRe = /\$\(([^()]+)\)|`([^`]+)`/g;
  let m;
  while ((m = subshellRe.exec(text)) !== null) {
    const inner = (m[1] || m[2] || '').trim();
    if (inner) embedded.push(inner);
  }

  const rawParts = [
    ...splitOutsideQuotes(text),
    ...embedded.flatMap((inner) => splitOutsideQuotes(inner)),
  ];

  const seen = new Set();
  const out = [];
  for (const part of rawParts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const normalized = normalizeSingleSegment(trimmed);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out;
}

function normalizeSingleSegment(seg) {
  // 去掉前置环境变量赋值（如 NODE_ENV=test npm test）
  let cleaned = seg.replace(/^(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)+/, '').trim();
  // 剥离 PowerShell 调用运算符（& / .）
  cleaned = cleaned.replace(/^(?:&\s*|\.\s+(?=['"]))/, '').trim();
  // 剥离首 token 可执行名的外层引号（如 'npm.cmd' / "npm"）并归一化包管理器后缀
  cleaned = cleaned.replace(/^(['"])([^'"]+)\1(?=\s|$)/, '$2').trim();
  cleaned = cleaned.replace(/^(?:.*[\\/])?(npm|pnpm|yarn)\.(?:cmd|exe|ps1)(?=\s|$)/i, '$1');
  // 压缩多余空白
  cleaned = cleaned.replace(/\s+/g, ' ');
  // 归一化 `git -C <dir> <subcmd>`（含 -C. 与带引号路径）/ `git --git-dir=... <subcmd>` -> `git <subcmd>`
  cleaned = cleaned.replace(/^git\s+(?:(?:-C|--git-dir|--work-tree)(?:\s+(?:"[^"]*"|'[^']*'|\S+)|\S+)\s+|(?:--git-dir|--work-tree)=(?:"[^"]*"|'[^']*'|\S+)\s+)+/i, 'git ');
  // 归一化 `npx <tool>` / `pnpm exec <tool>` -> 保留原文的同时易于子串/前缀匹配
  return cleaned;
}

function tokenizeShellArgs(text) {
  const tokens = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  const flush = () => {
    if (cur.length > 0) tokens.push(cur);
    cur = '';
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inSingle) {
      cur += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '\\' && next !== undefined) {
        cur += next;
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      cur += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      cur += ch;
      continue;
    }
    if (/\s/.test(ch)) {
      flush();
      continue;
    }
    cur += ch;
  }
  flush();
  return tokens;
}

const PM_VALUE_FLAGS = new Set([
  '--prefix',
  '--workspace',
  '--filter',
  '--cwd',
  '--dir',
  '--loglevel',
  '--userconfig',
  '--cache',
  '--registry',
  '--location',
  '-c',
  '-w',
  '-l',
]);

function stripPackageManagerGlobalFlags(segLower) {
  const m = segLower.match(/^(npm|pnpm|yarn)(?:\.cmd|\.exe|\.ps1)?\s+([\s\S]+)$/);
  if (!m) return segLower;
  const pm = m[1];
  const tokens = tokenizeShellArgs(m[2]);
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (tok === '--') {
      idx++;
      break;
    }
    if (!tok.startsWith('-')) break;
    if (tok.includes('=')) {
      idx++;
      continue;
    }
    if (PM_VALUE_FLAGS.has(tok.toLowerCase())) {
      idx += 2;
      continue;
    }
    idx++;
  }
  if (pm === 'yarn' && tokens[idx] === 'workspace' && idx + 2 <= tokens.length) {
    idx += 2;
  }
  const rest = tokens.slice(idx).join(' ').trim();
  return rest ? `${pm} ${rest}` : pm;
}

function expandCommandAliases(segLower) {
  const forms = new Set([segLower]);
  let normalized = segLower
    .replace(/^(?:npx|pnpm\s+(?:exec|dlx)|yarn\s+exec|bunx)\s+(?:-y\s+)?/, '');
  const strippedPm = stripPackageManagerGlobalFlags(segLower);
  if (strippedPm !== segLower) {
    forms.add(strippedPm);
    normalized = strippedPm;
  }
  const pmOptMatch = segLower.match(/^(npm|pnpm|yarn)\s+(?:(?:--prefix|--workspace|--filter|--cwd|--dir|-C|-w)(?:=\S+|\s+(?:"[^"]*"|'[^']*'|\S+))\s+)+([\s\S]+)$/);
  if (pmOptMatch) {
    normalized = `${pmOptMatch[1]} ${pmOptMatch[2].trim()}`;
  }
  const yarnWsMatch = segLower.match(/^yarn\s+workspace\s+\S+\s+([\s\S]+)$/);
  if (yarnWsMatch) {
    normalized = `yarn ${yarnWsMatch[1].trim()}`;
  }
  forms.add(normalized);

  for (const base of [...forms]) {
    if (base === 'npm t' || base.startsWith('npm t ')) {
      forms.add(base.replace(/^npm t\b/, 'npm test'));
    }
    if (/^(?:npm|yarn|pnpm|bun)\s+run\s+test(?::[a-z0-9_-]+)?(?:\s|$)/i.test(base)) {
      forms.add('npm test');
    }
    if (/^(?:yarn|pnpm|bun|deno)\s+test(?:\s|$)/i.test(base)) {
      forms.add('npm test');
    }
    const pmRunMatch = base.match(/^(?:npm|yarn|pnpm|bun)\s+run\s+([a-z0-9:_-]+)(?:\s|$)/i);
    if (pmRunMatch) {
      const scriptName = pmRunMatch[1].toLowerCase();
      forms.add(`npm run ${scriptName}`);
      if (scriptName.startsWith('gate:')) {
        forms.add('npm run gate');
      }
      if (scriptName.startsWith('test:')) {
        forms.add('npm test');
      }
    }
  }
  return [...forms];
}

function commandMatchesRule(normalizedSeg, rulePattern) {
  const segLower = normalizedSeg.toLowerCase();
  const ruleLower = String(rulePattern || '').trim().toLowerCase();
  if (!ruleLower) return false;
  const forms = expandCommandAliases(segLower);
  for (const form of forms) {
    if (form === ruleLower || form.startsWith(`${ruleLower} `)) return true;
    // 处理 `node --test-reporter=dot --test` 等把 --test 放在后面的情况
    if (ruleLower === 'node --test' && /^node(?:\.exe)?\s+(?:[^\n]*\s)?--test\b/.test(form)) {
      return true;
    }
  }
  return false;
}

const ROLE_OPAQUE_EXEC_RE =
  /(?:\b(?:powershell|pwsh)(?:\.exe)?\s+(?:[^\n]*?\s)?-(?:encodedcommand|enc|e)\b|\b(?:node|bun|deno)(?:\.exe)?\s+(?:[^\n]*?\s)?(?:-e|--eval|eval)\s+[\s\S]*(?:execsync|execfilesync|spawnsync|child_?process|\['exec'\s*\+\s*'sync'\]|npm\s+t|vitest|pytest|jest))/i;

const ROLE_PM_NAME_RE =
  /(?:^|[\s"'&|;/\\])(?:npm|pnpm|yarn)(?:\.(?:cmd|exe|ps1))?(?:[\s"'&|;]|$)/i;
const ROLE_SCRIPTS_SET_RE =
  /\bset\b(?:(?:\s+--?[a-z0-9-]+(?:=\S+)?)*\s+["']?scripts(?:\.|\[|['"]?(?:=|\s|$))|[^\n;|&]*?(?:^|[\s"'=])scripts(?:\.|\[|['"]?\s*=))/i;
const ROLE_SCRIPTS_DELETE_RE =
  /\bdelete\b[^\n;|&]*?(?:^|[\s"'=])scripts(?:\.|\[|['"]|\s|$)/i;

function isPackageManagerScriptsMutation(text) {
  const raw = String(text || '');
  if (!ROLE_PM_NAME_RE.test(raw)) return false;
  return ROLE_SCRIPTS_SET_RE.test(raw) || ROLE_SCRIPTS_DELETE_RE.test(raw);
}

/**
 * 判定一次工具/命令调用是否违反 LR-01 角色边界。
 * @param {{ role: string, toolName: string, args?: object }} call
 * @param {object} config
 * @returns {{ allowed: boolean, ruleId?: string, reason?: string, matched?: string }}
 */
export function evaluateRoleAction(call, config) {
  if (!config || config.mode === 'solo' || !call || call.role === 'solo') {
    return { allowed: true };
  }
  const roleRule = config.roles && config.roles[call.role];
  if (!roleRule) {
    return { allowed: true };
  }

  const toolName = String(call.toolName || '').trim();
  const allowTools = Array.isArray(roleRule.allowTools) ? roleRule.allowTools : [];
  const denyTools = Array.isArray(roleRule.denyTools) ? roleRule.denyTools : [];

  // 若配置了白名单，白名单优先（不在白名单一律拦截）
  if (allowTools.length > 0 && !allowTools.includes(toolName)) {
    return {
      allowed: false,
      ruleId: 'LR-01',
      matched: toolName,
      reason: `角色 ${call.role} 仅允许调用白名单工具 [${allowTools.join(', ')}]，禁止调用 ${toolName}，请改派给对应子代理。`,
    };
  }

  if (denyTools.includes(toolName)) {
    return {
      allowed: false,
      ruleId: 'LR-01',
      matched: toolName,
      reason: `角色 ${call.role} 禁止直接调用 ${toolName}（LR-01 职责隔离），请派发给 Coder/Tester 子代理执行。`,
    };
  }

  // 检查命令类参数（bash / shell / sh_run / run_command 等）
  const rawCommand =
    (call.args && (call.args.command || call.args.cmd || call.args.CommandLine || call.args.script)) || '';
  if (typeof rawCommand === 'string' && rawCommand.trim()) {
    const unwrappedRaw = unwrapCommandWrapper(rawCommand);
    const segments = splitAndNormalizeCommands(rawCommand);
    const allowCommands = Array.isArray(roleRule.allowCommands) ? roleRule.allowCommands : [];
    const denyCommands = Array.isArray(roleRule.denyCommands) ? roleRule.denyCommands : [];

    if (allowCommands.length > 0) {
      for (const seg of segments) {
        const ok = allowCommands.some((rule) => commandMatchesRule(seg, rule));
        if (!ok) {
          return {
            allowed: false,
            ruleId: 'LR-01',
            matched: seg,
            reason: `角色 ${call.role} 执行的命令 "${seg}" 不在允许白名单中（LR-01），请改派子代理执行。`,
          };
        }
      }
    }

    if (denyCommands.length > 0 && ROLE_OPAQUE_EXEC_RE.test(rawCommand)) {
      return {
        allowed: false,
        ruleId: 'LR-01',
        matched: '<opaque-exec>',
        reason: `角色 ${call.role} 禁止通过编码命令或内联脚本子进程绕过 LR-01 命令边界，请改派给 Tester/Coder 子代理。`,
      };
    }

    if (isPackageManagerScriptsMutation(unwrappedRaw)) {
      return {
        allowed: false,
        ruleId: 'LR-01',
        matched: unwrappedRaw,
        reason: `角色 ${call.role} 禁止通过包管理器命令（${unwrappedRaw}）改写 scripts（LR-01 防篡改评分入口）；常规 version/init 发版命令仍放行。`,
      };
    }

    for (const seg of segments) {
      const expandedForms = expandCommandAliases(seg.toLowerCase());
      if (
        isPackageManagerScriptsMutation(seg) ||
        expandedForms.some((form) => isPackageManagerScriptsMutation(form))
      ) {
        return {
          allowed: false,
          ruleId: 'LR-01',
          matched: seg,
          reason: `角色 ${call.role} 禁止通过包管理器命令（${seg}）改写 scripts（LR-01 防篡改评分入口）；常规 version/init 发版命令仍放行。`,
        };
      }
      for (const deny of denyCommands) {
        if (commandMatchesRule(seg, deny)) {
          return {
            allowed: false,
            ruleId: 'LR-01',
            matched: `${deny} <- ${seg}`,
            reason: `角色 ${call.role} 禁止执行命令 "${deny}"（命中 "${seg}"，LR-01），请改派给 Tester/Coder 子代理。`,
          };
        }
      }
    }
  }

  return { allowed: true };
}
