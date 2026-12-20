// DSH 0.3.0-rc.1+（Cordis 4.2 + dsh-scope）跨作用域事件订阅工具。
// 插件自身的 ctx 与 agent 载体是兄弟作用域，直接 ctx.on('agent/created', ...) 会静默收不到事件。
// 因此优先通过 Symbol.for('cordis.root') 取根上下文挂监听，失败再回退插件 ctx 并保留诊断信息。

const ROOT_SYMBOL = Symbol.for('cordis.root');

const errText = (err) => String((err && err.message) || err || 'unknown');

/**
 * 解析事件订阅目标，不实际订阅。
 * @param {object} ctx
 * @param {(msg: string) => void} [trace]
 * @returns {{ ctx: object, isRoot: boolean, rootLookupError: string }}
 */
export function eventCtxOf(ctx, trace) {
  let root = null;
  let lookupError = '';
  try {
    root = ctx ? ctx[ROOT_SYMBOL] : null;
  } catch (err) {
    lookupError = errText(err);
    if (typeof trace === 'function') trace(`root ctx lookup failed: ${lookupError}`);
  }
  try {
    if (root && typeof root.on === 'function') {
      return { ctx: root, isRoot: true, rootLookupError: lookupError };
    }
  } catch (err) {
    lookupError = errText(err);
    if (typeof trace === 'function') trace(`root ctx .on lookup failed: ${lookupError}`);
  }
  return { ctx, isRoot: false, rootLookupError: lookupError };
}

/**
 * 订阅事件：优先 root ctx，失败回退插件 ctx。
 * @param {object} ctx
 * @param {string} eventName
 * @param {Function} handler
 * @param {{ trace?: (msg: string) => void }} [opts]
 * @returns {{ unsub: null|Function, kind: 'root'|'plugin'|'none', isRoot: boolean, error: string }}
 */
export function subscribeEvent(ctx, eventName, handler, opts = {}) {
  const trace = typeof opts.trace === 'function' ? opts.trace : () => {};
  const resolved = eventCtxOf(ctx, trace);
  const attempts = [];
  if (resolved.isRoot) {
    attempts.push({ target: resolved.ctx, kind: 'root' });
    if (ctx && ctx !== resolved.ctx && typeof ctx.on === 'function') {
      attempts.push({ target: ctx, kind: 'plugin' });
    }
  } else if (ctx && typeof ctx.on === 'function') {
    attempts.push({ target: ctx, kind: 'plugin' });
  }

  let lastError = resolved.rootLookupError;
  for (const attempt of attempts) {
    try {
      const unsub = attempt.target.on(eventName, handler);
      if (attempt.kind === 'plugin' && resolved.isRoot) {
        trace(`${eventName} root 订阅失败，已回退插件 ctx（DSH 0.3.0+ 下可能收不到跨作用域事件）`);
      }
      return {
        unsub: typeof unsub === 'function' ? unsub : null,
        kind: attempt.kind,
        isRoot: attempt.kind === 'root',
        error: lastError || '',
      };
    } catch (err) {
      lastError = errText(err);
      trace(`${eventName} 订阅在 ${attempt.kind} ctx 上失败：${lastError}`);
    }
  }
  return {
    unsub: null,
    kind: 'none',
    isRoot: false,
    error: lastError || 'no event ctx available',
  };
}
