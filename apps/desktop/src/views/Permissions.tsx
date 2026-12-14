import { displayArg } from '@sufox/text';
import { useCallback, useEffect, useState } from 'react';
import { call } from '../api.ts';
import type { AdminHost, AppState, ArgConstraint, Permission, SessionInfo } from '../types.ts';
import { Badge, Button, Card, Empty, ErrorNote, Field, Input, Modal, Note, PageHeader, remaining, Select, timeAgo, useAction, useNow, visible } from '../ui.tsx';

function constraintText(c: ArgConstraint): string {
  if (c.eq !== undefined) return displayArg(c.eq);
  if (c.oneOf) return `{${c.oneOf.map(displayArg).join(' | ')}}`;
  return `/${c.pattern ?? ''}/`;
}

function NewPermission({ sessions, hosts, state, onClose, onCreated }: { sessions: SessionInfo[]; hosts: AdminHost[]; state: AppState; onClose: () => void; onCreated: () => void }) {
  const alive = sessions.filter((s) => s.alive);
  const [sessionId, setSessionId] = useState(alive[0]?.id ?? '');
  const [host, setHost] = useState(hosts[0]?.alias ?? '');
  const [kind, setKind] = useState<'sudo' | 'exec'>('sudo');
  const [command, setCommand] = useState('');
  const [ttl, setTtl] = useState(900);
  const [maxUses, setMaxUses] = useState('');
  const parts = command.trim().split(/\s+/).filter(Boolean);
  // `{a|b}` allows one of several words at that position; everything else must match exactly.
  const argv: ArgConstraint[] = parts.map((p) => (/^\{[^{}]+\}$/.test(p) ? { oneOf: p.slice(1, -1).split('|') } : { eq: p }));
  const env = hosts.find((h) => h.alias === host)?.environment;
  const create = useAction(async () => {
    await call('permissions.create', { sessionId, host, kind, argv, ttlSec: ttl, ...(maxUses ? { maxUses: Number(maxUses) } : {}) });
    onCreated();
    onClose();
  });
  return (
    <Modal title="Allow a command without asking" onClose={onClose}>
      <div className="space-y-3">
        <Note>
          A permission covers one agent session, one server and one command with exactly these arguments, for a limited time. Requests that match run without a dialog; anything else still asks you.
        </Note>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Agent session">
            <Select value={sessionId} onChange={(e) => setSessionId(e.target.value)}>
              {alive.length === 0 ? <option value="">No active sessions</option> : null}
              {alive.map((s) => (
                <option key={s.id} value={s.id}>
                  {visible(s.label)}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Server">
            <Select value={host} onChange={(e) => setHost(e.target.value)}>
              {hosts.map((h) => (
                <option key={h.id} value={h.alias}>
                  {h.alias}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <div className="grid grid-cols-[auto_1fr] gap-3">
          <Field label="Kind">
            <Select value={kind} onChange={(e) => setKind(e.target.value as 'sudo' | 'exec')}>
              <option value="sudo">sudo</option>
              <option value="exec">no sudo</option>
            </Select>
          </Field>
          <Field label="Command" hint="Words separated by spaces. {restart|reload} allows either word at that position.">
            <Input value={command} onChange={(e) => setCommand(e.target.value)} placeholder="systemctl {restart|reload} nginx" className="font-mono" />
          </Field>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="For how long">
            <Select value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
              <option value={300}>5 minutes</option>
              <option value={900}>15 minutes</option>
              <option value={3600}>1 hour</option>
              <option value={8 * 3600}>8 hours (the longest)</option>
            </Select>
          </Field>
          <Field label="At most this many times (optional)">
            <Input value={maxUses} onChange={(e) => setMaxUses(e.target.value.replace(/\D/g, ''))} inputMode="numeric" placeholder="no limit" />
          </Field>
        </div>
        {env && !state.settings.permissions[env] ? <Note tone="warn">Permissions are switched off for {env} servers (Settings → Approval).</Note> : null}
        <ErrorNote error={create.error} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" busy={create.busy} disabled={!sessionId || !host || argv.length === 0} onClick={() => void create.run()}>
            Allow
          </Button>
        </div>
      </div>
    </Modal>
  );
}

export function PermissionsView({ state, tick }: { state: AppState; tick: number }) {
  const now = useNow();
  const [perms, setPerms] = useState<Permission[]>([]);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [hosts, setHosts] = useState<AdminHost[]>([]);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const reload = useCallback(async () => {
    try {
      const [p, s, h] = await Promise.all([call<Permission[]>('permissions.list'), call<SessionInfo[]>('sessions.list'), call<AdminHost[]>('hosts.list')]);
      setPerms(p);
      setSessions(s);
      setHosts(h);
      setError(null);
    } catch (e) {
      setError(e);
    }
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: `tick` changes when the broker reports a change
  useEffect(() => {
    void reload();
  }, [reload, tick]);
  const revoke = useAction(async (id: string) => {
    await call('permissions.revoke', { id });
    await reload();
  });
  const active = perms.filter((p) => p.active);
  const past = perms.filter((p) => !p.active).slice(0, 30);

  return (
    <div>
      <PageHeader
        title="Permissions"
        subtitle="Commands you allowed to run without asking. Each one is narrow, ends on its own, and can be revoked here at any moment."
        actions={
          <Button variant="primary" onClick={() => setAdding(true)} disabled={hosts.length === 0}>
            Allow a command
          </Button>
        }
      />
      <ErrorNote error={error ?? revoke.error} />
      {active.length === 0 ? (
        <Empty title="No active permissions">Every request asks you. You can allow a repeated command for a while from its approval dialog.</Empty>
      ) : (
        <Card>
          <ul>
            {active.map((p) => (
              <li key={p.id} className="flex items-center gap-3 border-b border-line px-4 py-2.5 last:border-b-0">
                <span className="w-28 shrink-0 truncate font-medium">{p.host}</span>
                <span className="selectable min-w-0 flex-1 truncate font-mono text-xs">
                  {p.kind === 'sudo' ? `sudo${p.runAs && p.runAs !== 'root' ? ` -u ${p.runAs}` : ''} ` : ''}
                  {p.argv.map(constraintText).join(' ')}
                </span>
                <span className="shrink-0 text-xs text-muted">{visible(p.sessionLabel)}</span>
                <span className="shrink-0 text-xs text-muted tabular-nums">
                  used {p.usedCount}
                  {p.usageLimit ? ` of ${p.usageLimit}` : ''} · {remaining(p.expiresAt, now)} left
                </span>
                <Button onClick={() => void revoke.run(p.id)} busy={revoke.busy}>
                  Revoke
                </Button>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <h2 className="mt-8 mb-2 text-sm font-semibold text-muted">Agent sessions</h2>
      {sessions.length === 0 ? (
        <p className="text-sm text-muted">No agent has connected yet.</p>
      ) : (
        <Card>
          <ul>
            {sessions.map((s) => (
              <li key={s.id} className="flex items-center gap-3 border-b border-line px-4 py-2 last:border-b-0">
                <Badge tone={s.alive ? 'ok' : 'neutral'}>{s.alive ? 'active' : 'ended'}</Badge>
                <span className="w-56 shrink-0 truncate text-sm font-medium">{visible(s.label)}</span>
                <Badge tone={s.identity.status === 'observed' ? 'ok' : s.identity.status === 'self-reported' ? 'warn' : 'danger'}>{s.identity.status}</Badge>
                <span className="selectable min-w-0 flex-1 truncate font-mono text-xs text-muted">
                  {s.identity.process ? `pid ${s.identity.process.pid} · ${visible(s.identity.process.exe ?? s.identity.process.comm ?? '?')}` : ''}
                </span>
                <span className="shrink-0 text-xs text-muted">{timeAgo(s.lastSeenAt, now)}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {past.length > 0 ? (
        <>
          <h2 className="mt-8 mb-2 text-sm font-semibold text-muted">Ended permissions</h2>
          <Card>
            <ul>
              {past.map((p) => (
                <li key={p.id} className="flex items-center gap-3 border-b border-line px-4 py-2 text-muted last:border-b-0">
                  <span className="w-28 shrink-0 truncate">{p.host}</span>
                  <span className="selectable min-w-0 flex-1 truncate font-mono text-xs">{p.argv.map(constraintText).join(' ')}</span>
                  <span className="shrink-0 text-xs">
                    {p.revokedAt ? 'revoked' : 'expired'} · used {p.usedCount}
                  </span>
                </li>
              ))}
            </ul>
          </Card>
        </>
      ) : null}
      {adding ? <NewPermission sessions={sessions} hosts={hosts} state={state} onClose={() => setAdding(false)} onCreated={() => void reload()} /> : null}
    </div>
  );
}
