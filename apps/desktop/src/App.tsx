import { useCallback, useEffect, useRef, useState } from 'react';
import { call, initialView, onEvent } from './api.ts';
import type { AppState, View } from './types.ts';
import { Button, cx, ErrorNote, Modal, Note, useAction } from './ui.tsx';
import { ActivityView } from './views/Activity.tsx';
import { PermissionsView } from './views/Permissions.tsx';
import { RequestsView } from './views/Requests.tsx';
import { ServersView } from './views/Servers.tsx';
import { SettingsView } from './views/Settings.tsx';

const NAV: { id: View; label: string }[] = [
  { id: 'requests', label: 'Requests' },
  { id: 'servers', label: 'Servers' },
  { id: 'permissions', label: 'Permissions' },
  { id: 'activity', label: 'Activity' },
  { id: 'settings', label: 'Settings' },
];

function Logo() {
  return (
    <svg viewBox="0 0 32 32" className="h-7 w-7" aria-hidden="true">
      <rect width="32" height="32" rx="7" fill="#18181b" />
      <path d="M5 5l9 6.5L6.5 18zM27 5l-9 6.5 7.5 6.5z" fill="#f97316" />
      <path d="M6.5 13h19L16 28z" fill="#f97316" />
      <path d="M11.5 20h9L16 28z" fill="#fafaf9" />
    </svg>
  );
}

type PanicResult = { deniedPending: number; revokedPermissions: number; stopRequested: { requestId: string; host: string; command: string }[] };

export function App() {
  const [state, setState] = useState<AppState | null>(null);
  const [view, setView] = useState<View>('requests');
  const [tick, setTick] = useState(0);
  const [fatal, setFatal] = useState<unknown>(null);
  const [gone, setGone] = useState(false);
  const [confirmPanic, setConfirmPanic] = useState(false);
  const [panicResult, setPanicResult] = useState<PanicResult | null>(null);
  const refreshing = useRef(false);

  const refresh = useCallback(async () => {
    if (refreshing.current) return;
    refreshing.current = true;
    try {
      setState(await call<AppState>('state.get'));
      setFatal(null);
    } catch (e) {
      setFatal(e);
    } finally {
      refreshing.current = false;
    }
  }, []);

  useEffect(() => {
    const stop = onEvent((e) => {
      if (e.event === 'disconnected') return setGone(true);
      if (e.event === 'navigate') {
        const target = (e.data as { view?: string } | null)?.view;
        if (NAV.some((n) => n.id === target)) setView(target as View);
        return;
      }
      if (e.event === 'request' && (e.data as { pending?: boolean } | null)?.pending) setView('requests');
      setTick((t) => t + 1);
      void refresh();
    });
    void (async () => {
      try {
        await call('admin.subscribe');
        const nav = await initialView();
        if (nav && NAV.some((n) => n.id === nav.view)) setView(nav.view as View);
      } catch (e) {
        setFatal(e);
      }
      await refresh();
    })();
    return stop;
  }, [refresh]);

  const lock = useAction(async () => {
    await call('broker.lock', {});
    await refresh();
  });
  const unlock = useAction(async () => {
    await call('broker.unlock');
    await refresh();
  });
  const panic = useAction(async () => {
    setPanicResult(await call<PanicResult>('broker.panic'));
    setConfirmPanic(false);
    setTick((t) => t + 1);
    await refresh();
  });

  if (gone) {
    return (
      <div className="flex h-full items-center justify-center p-10">
        <Note tone="warn">The Sufox broker stopped. This window closes; start it again with “sufox daemon start”.</Note>
      </div>
    );
  }
  if (!state) {
    return (
      <div className="flex h-full items-center justify-center p-10">
        <div className="max-w-md">{fatal ? <ErrorNote error={fatal} /> : <p className="text-sm text-muted">Connecting to the Sufox broker…</p>}</div>
      </div>
    );
  }

  const { status } = state;
  const pending = status.pendingRequests;
  return (
    <div className="flex h-full">
      <aside className="flex w-52 shrink-0 flex-col border-r border-line bg-sunken/70 px-3 py-4">
        <div className="mb-5 flex items-center gap-2 px-2">
          <Logo />
          <span className="text-base font-semibold tracking-tight">Sufox</span>
        </div>
        <nav className="space-y-0.5" aria-label="Sections">
          {NAV.map((n) => (
            <button
              key={n.id}
              type="button"
              onClick={() => setView(n.id)}
              aria-current={view === n.id ? 'page' : undefined}
              className={cx(
                'flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-sm transition',
                view === n.id ? 'bg-panel font-medium shadow-sm' : 'text-muted hover:bg-panel/60 hover:text-ink',
              )}
            >
              {n.label}
              {n.id === 'requests' && pending > 0 ? <span className="attention rounded-full bg-accent px-1.5 text-[11px] font-semibold text-accent-ink tabular-nums">{pending}</span> : null}
            </button>
          ))}
        </nav>

        <div className="mt-auto space-y-2">
          {status.insecureDevMode ? <p className="rounded-lg bg-danger-soft px-2 py-1.5 text-[11px] font-medium text-danger">Development mode: not for real passwords</p> : null}
          {status.locked ? (
            <>
              <p className="px-1 text-xs text-warn">Locked{status.lockReason ? `: ${status.lockReason}` : ''}</p>
              <Button className="w-full" variant="primary" onClick={() => void unlock.run()} busy={unlock.busy}>
                Unlock
              </Button>
            </>
          ) : (
            <Button className="w-full" onClick={() => void lock.run()} busy={lock.busy} title="Refuse all requests until you unlock">
              Lock
            </Button>
          )}
          <Button className="w-full" variant="danger" onClick={() => setConfirmPanic(true)} title="Deny everything waiting, revoke all permissions, stop running commands and lock">
            Emergency stop
          </Button>
          <ErrorNote error={lock.error ?? unlock.error} />
        </div>
      </aside>

      <main className="min-w-0 flex-1 overflow-auto">
        <div className="mx-auto max-w-4xl px-8 py-7">
          {fatal ? (
            <div className="mb-4">
              <ErrorNote error={fatal} />
            </div>
          ) : null}
          {view === 'requests' ? <RequestsView state={state} tick={tick} /> : null}
          {view === 'servers' ? <ServersView state={state} tick={tick} /> : null}
          {view === 'permissions' ? <PermissionsView state={state} tick={tick} /> : null}
          {view === 'activity' ? <ActivityView tick={tick} /> : null}
          {view === 'settings' ? <SettingsView state={state} refresh={() => void refresh()} /> : null}
        </div>
      </main>

      {confirmPanic ? (
        <Modal title="Emergency stop" onClose={() => setConfirmPanic(false)}>
          <div className="space-y-3">
            <p className="text-sm">This denies every waiting request, revokes every permission, asks the servers to stop commands that are running now, and locks Sufox until you unlock it.</p>
            <p className="text-sm text-muted">A command that already changed something on a server is not undone.</p>
            <ErrorNote error={panic.error} />
            <div className="flex justify-end gap-2">
              <Button onClick={() => setConfirmPanic(false)}>Cancel</Button>
              <Button variant="danger" onClick={() => void panic.run()} busy={panic.busy}>
                Stop everything
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}
      {panicResult ? (
        <Modal title="Stopped" onClose={() => setPanicResult(null)}>
          <div className="space-y-2 text-sm">
            <p>
              Denied {panicResult.deniedPending} waiting request(s), revoked {panicResult.revokedPermissions} permission(s). Sufox is locked.
            </p>
            {panicResult.stopRequested.length > 0 ? (
              <>
                <p>Asked to stop {panicResult.stopRequested.length} running command(s). Check these servers: a stopped command may have done part of its work.</p>
                <ul className="selectable list-disc pl-5 font-mono text-xs">
                  {panicResult.stopRequested.map((r) => (
                    <li key={r.requestId}>
                      {r.host}: {r.command}
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <p className="text-muted">No command was running.</p>
            )}
            <div className="flex justify-end">
              <Button onClick={() => setPanicResult(null)}>Close</Button>
            </div>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}
