window.__ModuleLoader__.load({
  id: 'dsh-hardgate',
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;

    const React = require('react');
    const h = React.createElement;

    const API_PATH = '/api/hardgate/session-mode';
    const UI_HEADER = 'x-dsh-hardgate-ui';

    function resolveFetch() {
      if (
        typeof globalThis !== 'undefined' &&
        globalThis.__DSH_TRANSPORT__ &&
        typeof globalThis.__DSH_TRANSPORT__.fetch === 'function'
      ) {
        return globalThis.__DSH_TRANSPORT__.fetch.bind(globalThis.__DSH_TRANSPORT__);
      }
      if (typeof globalThis !== 'undefined' && typeof globalThis.fetch === 'function') {
        return globalThis.fetch.bind(globalThis);
      }
      return null;
    }

    function buildButtonStyle(mode, busy, offline) {
      const isTeam = mode === 'team';
      return {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '4px',
        height: '26px',
        padding: '0 9px',
        borderRadius: '999px',
        fontSize: '12px',
        lineHeight: '1',
        fontWeight: isTeam ? 600 : 500,
        cursor: busy ? 'wait' : 'pointer',
        userSelect: 'none',
        whiteSpace: 'nowrap',
        transition: 'background-color 120ms ease, border-color 120ms ease, opacity 120ms ease',
        opacity: busy ? 0.65 : offline ? 0.72 : 1,
        color: isTeam
          ? 'var(--dsw-alias-status-warning-fg, #92400e)'
          : 'var(--dsw-alias-label-secondary, inherit)',
        backgroundColor: isTeam
          ? 'var(--dsw-alias-status-warning-bg, rgba(245, 158, 11, 0.16))'
          : 'var(--dsw-alias-bg-subtle, rgba(127, 127, 127, 0.10))',
        border: isTeam
          ? '1px solid var(--dsw-alias-status-warning-border, rgba(245, 158, 11, 0.45))'
          : '1px solid var(--dsw-alias-border-subtle, rgba(127, 127, 127, 0.25))',
      };
    }

    function HardgateModeToggle(props) {
      const sessionId = props && typeof props.sessionId === 'string' ? props.sessionId : '';
      const [mode, setMode] = React.useState('solo');
      const [busy, setBusy] = React.useState(false);
      const [offline, setOffline] = React.useState(false);
      const [errorMsg, setErrorMsg] = React.useState('');
      const inFlightRef = React.useRef(false);

      React.useEffect(() => {
        let cancelled = false;
        if (!sessionId) {
          setMode('solo');
          setOffline(false);
          setErrorMsg('');
          return undefined;
        }
        const fetchFn = resolveFetch();
        if (!fetchFn) {
          setOffline(true);
          return undefined;
        }
        fetchFn(`${API_PATH}?sessionId=${encodeURIComponent(sessionId)}`, {
          method: 'GET',
          headers: { [UI_HEADER]: '1' },
        })
          .then((res) => (res && res.ok ? res.json() : Promise.reject(new Error(`HTTP ${res ? res.status : 'ERR'}`))))
          .then((data) => {
            if (cancelled) return;
            if (data && data.ok && (data.mode === 'solo' || data.mode === 'team')) {
              setMode(data.mode);
              setOffline(false);
              setErrorMsg('');
            } else {
              setOffline(true);
            }
          })
          .catch(() => {
            if (cancelled) return;
            setOffline(true);
          });
        return () => {
          cancelled = true;
        };
      }, [sessionId]);

      const onToggle = React.useCallback(() => {
        if (!sessionId || inFlightRef.current) return;
        const fetchFn = resolveFetch();
        if (!fetchFn) {
          setOffline(true);
          return;
        }
        const nextMode = mode === 'team' ? 'solo' : 'team';
        inFlightRef.current = true;
        setBusy(true);
        setErrorMsg('');
        fetchFn(API_PATH, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            [UI_HEADER]: '1',
          },
          body: JSON.stringify({ sessionId, mode: nextMode }),
        })
          .then((res) =>
            res
              ? res
                  .json()
                  .catch(() => ({ ok: false, error: `HTTP ${res.status}` }))
                  .then((data) => ({ ok: res.ok && data && data.ok, data }))
              : { ok: false, data: { error: 'no response' } },
          )
          .then(({ ok, data }) => {
            if (ok && (data.mode === 'solo' || data.mode === 'team')) {
              setMode(data.mode);
              setOffline(false);
              setErrorMsg('');
            } else {
              setErrorMsg((data && data.error) || '切换失败，可改用 /hardgate team|solo');
            }
          })
          .catch(() => {
            setOffline(true);
            setErrorMsg('暂无法连接宿主路由，可改用 /hardgate team|solo');
          })
          .finally(() => {
            inFlightRef.current = false;
            setBusy(false);
          });
      }, [sessionId, mode]);

      if (!sessionId) return null;

      let label = mode === 'team' ? '🔒 铁走廊: team' : '🛡️ 铁走廊: solo';
      if (busy) label = '⏳ 切换中...';
      else if (offline) label = '🛡️ 铁走廊';

      let title =
        mode === 'team'
          ? '当前对话已开启 team 监工隔离（仅影响本对话，主控禁用写文件与跑测）。点击切回 solo 模式。'
          : '当前对话为 solo 模式（保留反假绿与规则防篡改）。点击切换为 team 模式（仅锁当前对话）。';
      if (errorMsg) title = `${errorMsg}（${title}）`;
      else if (offline) title = '铁走廊 UI 通道暂不可用，可直接在输入框使用 /hardgate team 或 /hardgate solo。';

      return h(
        'button',
        {
          type: 'button',
          className: 'dsh-hardgate-mode-toggle',
          'data-hardgate-mode': mode,
          'aria-label': label,
          'aria-pressed': mode === 'team',
          disabled: busy,
          title,
          onClick: onToggle,
          style: buildButtonStyle(mode, busy, offline),
        },
        label,
      );
    }

    function SafeModeToggle(props) {
      try {
        return HardgateModeToggle(props);
      } catch {
        return h(
          'span',
          {
            className: 'dsh-hardgate-mode-fallback',
            title: '铁走廊按钮已安全降级，可使用 /hardgate team|solo',
            style: { fontSize: '12px', opacity: 0.7 },
          },
          '🛡️ 铁走廊',
        );
      }
    }

    exports.name = 'dsh-hardgate-client';
    exports.inject = ['slots'];
    exports.apply = function apply(ctx) {
      if (!ctx || !ctx.slots || typeof ctx.slots.inject !== 'function' || typeof ctx.slots.register !== 'function') {
        return;
      }
      ctx.slots.inject('conversation.input.left', () =>
        ctx.slots.register(
          {
            name: 'conversation.input.left',
            id: 'dsh-hardgate-mode-toggle',
            order: 45,
          },
          SafeModeToggle,
        ),
      );
    };

    return module.exports;
  },
});
