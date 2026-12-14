import { useCallback, useEffect, useState } from 'react';
import { call } from '../api.ts';
import type { AuditEvent } from '../types.ts';
import { Badge, Button, Card, clock, Empty, ErrorNote, Input, Note, PageHeader, useAction, visible } from '../ui.tsx';

const TONE: Record<string, 'ok' | 'warn' | 'danger' | 'neutral' | 'accent'> = {
  'request.approved': 'ok',
  'request.auto_approved': 'ok',
  'request.denied': 'neutral',
  'request.rejected': 'warn',
  'execution.unknown': 'danger',
  'execution.started': 'accent',
  'admin.refused': 'danger',
  'broker.panic': 'danger',
  'broker.locked': 'warn',
  'host.deleted': 'warn',
};

function tone(e: AuditEvent) {
  if (e.type === 'execution.finished') return e.details.status === 'succeeded' ? ('ok' as const) : ('danger' as const);
  const known = TONE[e.type];
  if (known) return known;
  if (e.type.startsWith('credential.') || e.type.startsWith('vault.')) return 'accent' as const;
  return 'neutral' as const;
}

function summary(e: AuditEvent): string {
  const d = e.details;
  const parts: string[] = [];
  if (typeof d.command === 'string') parts.push(d.command);
  else if (Array.isArray(d.argv)) parts.push((d.argv as string[]).join(' '));
  if (typeof d.path === 'string') parts.push(d.path);
  if (typeof d.status === 'string') parts.push(d.status);
  if (typeof d.code === 'string') parts.push(d.code);
  if (typeof d.exitCode === 'number') parts.push(`exit ${d.exitCode}`);
  if (typeof d.by === 'string') parts.push(`by ${d.by}`);
  if (typeof d.reason === 'string') parts.push(d.reason);
  return visible(parts.join(' · ')).slice(0, 300);
}

export function ActivityView({ tick }: { tick: number }) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [host, setHost] = useState('');
  const [type, setType] = useState('');
  const [open, setOpen] = useState<number | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [verdict, setVerdict] = useState<{ ok: boolean; events: number; brokenAt: number | null } | null>(null);

  const load = useCallback(
    async (beforeId?: number) => {
      try {
        const page = await call<AuditEvent[]>('audit.query', { limit: 150, ...(host ? { hostAlias: host } : {}), ...(type ? { type } : {}), ...(beforeId ? { beforeId } : {}) });
        setEvents((old) => (beforeId ? [...old, ...page] : page));
        setError(null);
      } catch (e) {
        setError(e);
      }
    },
    [host, type],
  );
  // biome-ignore lint/correctness/useExhaustiveDependencies: `tick` changes when the broker reports a change
  useEffect(() => {
    void load();
  }, [load, tick]);
  const verify = useAction(async () => setVerdict(await call('audit.verify')));
  const last = events[events.length - 1];

  return (
    <div>
      <PageHeader
        title="Activity"
        subtitle="Everything Sufox was asked, what you decided and what happened. Passwords and command output are never written here."
        actions={
          <Button onClick={() => void verify.run()} busy={verify.busy}>
            Check the log for tampering
          </Button>
        }
      />
      {verdict ? (
        <div className="mb-3">
          {verdict.ok ? (
            <Note tone="ok">
              All {verdict.events} records are linked in order: nothing was removed or edited in the middle. The newest records could still be cut off by someone with access to your files.
            </Note>
          ) : (
            <Note tone="danger">The log is broken at record {verdict.brokenAt}: records were changed or removed outside Sufox.</Note>
          )}
        </div>
      ) : null}
      <div className="mb-3 grid max-w-xl grid-cols-2 gap-3">
        <Input placeholder="Server name" value={host} onChange={(e) => setHost(e.target.value)} aria-label="Filter by server" />
        <Input placeholder="Event type, e.g. request.approved" value={type} onChange={(e) => setType(e.target.value)} aria-label="Filter by event type" />
      </div>
      <ErrorNote error={error ?? verify.error} />
      {events.length === 0 ? (
        <Empty title="No activity recorded" />
      ) : (
        <Card>
          <ul>
            {events.map((e) => (
              <li key={e.id} className="border-b border-line last:border-b-0">
                <button type="button" onClick={() => setOpen(open === e.id ? null : e.id)} className="flex w-full items-center gap-3 px-4 py-1.5 text-left hover:bg-sunken/60">
                  <span className="w-40 shrink-0 font-mono text-[11px] whitespace-nowrap text-muted tabular-nums">{clock(e.ts)}</span>
                  <span className="w-44 shrink-0">
                    <Badge tone={tone(e)}>{e.type}</Badge>
                  </span>
                  <span className="w-24 shrink-0 truncate text-sm font-medium">{e.hostAlias ?? ''}</span>
                  <span className="selectable min-w-0 flex-1 truncate font-mono text-xs text-muted">{summary(e)}</span>
                </button>
                {open === e.id ? (
                  <pre className="selectable overflow-auto bg-sunken/60 px-4 py-2 font-mono text-[11px] leading-5 whitespace-pre-wrap break-all">
                    {visible(JSON.stringify({ id: e.id, requestId: e.requestId, sessionId: e.sessionId, ...e.details }, null, 2)).replaceAll('\\n', '\n')}
                  </pre>
                ) : null}
              </li>
            ))}
          </ul>
        </Card>
      )}
      {last && events.length % 150 === 0 ? (
        <div className="mt-3 flex justify-center">
          <Button onClick={() => void load(last.id)}>Show older</Button>
        </div>
      ) : null}
    </div>
  );
}
