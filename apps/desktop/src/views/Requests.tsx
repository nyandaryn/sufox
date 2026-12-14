import { useCallback, useEffect, useMemo, useState } from 'react';
import { call } from '../api.ts';
import type { AdminBatch, AdminRequest, AppState } from '../types.ts';
import { Argv, Badge, Button, Card, Code, cx, Empty, EnvBadge, ErrorNote, Input, Note, PageHeader, RISK_TONE, remaining, timeAgo, useAction, useNow, visible } from '../ui.tsx';

const IDENTITY_TEXT: Record<string, { label: string; tone: 'ok' | 'warn' | 'danger'; hint: string }> = {
  observed: {
    label: 'observed process',
    tone: 'ok',
    hint: 'The operating system shows a known agent program above the client that asked. This is not proof of which agent is asking: any program of your user can start one.',
  },
  'self-reported': { label: 'self-reported name', tone: 'warn', hint: 'The name comes from the client itself. Nothing confirms it.' },
  unverified: { label: 'unverified client', tone: 'danger', hint: 'Sufox knows nothing reliable about who is asking.' },
};

function Who({ r }: { r: AdminRequest }) {
  const id = r.session.identity;
  const t = IDENTITY_TEXT[id.status] ?? IDENTITY_TEXT.unverified;
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="font-medium">{visible(id.displayName)}</span>
      {t ? (
        <Badge tone={t.tone} title={t.hint}>
          {t.label}
        </Badge>
      ) : null}
      <span className="selectable font-mono text-xs text-muted">{id.process ? `pid ${id.process.pid} · ${visible(id.process.exe ?? id.process.comm ?? '?')}` : 'no process information'}</span>
      {id.claimedName && id.claimedName !== id.displayName ? <span className="text-xs text-muted">says it is “{visible(id.claimedName)}”</span> : null}
      {!r.session.alive ? <Badge tone="warn">session ended</Badge> : null}
    </div>
  );
}

function HostLine({ r }: { r: AdminRequest }) {
  const h = r.hostDetail;
  // Port 0 is never a server: it is this computer, where commands run without SSH.
  const local = h.port === 0;
  // The broker lists every pinned key; ed25519 first when there is one.
  const keys = h.hostKeyFingerprint.split(', ').sort((a, b) => Number(b.startsWith('ssh-ed25519')) - Number(a.startsWith('ssh-ed25519')));
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <span className="text-lg font-semibold tracking-tight">{h.alias}</span>
      <EnvBadge env={h.environment} />
      {h.mode !== 'password' ? <Badge>{h.mode === 'restricted' ? 'restricted mode' : 'sufox remote'}</Badge> : null}
      {local ? <Badge tone="accent">this computer</Badge> : null}
      <span className="selectable font-mono text-xs text-muted">{local ? `${h.sshUser}@${h.hostname}` : `${h.sshUser}@${h.hostname}:${h.port}`}</span>
      {local ? null : (
        <span className="selectable basis-full font-mono text-[11px] text-muted" title="Host key pinned when you verified this server. Sufox connects only to a server that proves it.">
          {keys[0]}
          {keys.length > 1 ? ` (+${keys.length - 1} more pinned)` : ''}
        </span>
      )}
    </div>
  );
}

function Risk({ r }: { r: AdminRequest }) {
  if (r.risk.level === 'low' && r.risk.reasons.length === 0) return null;
  return (
    <Note tone={r.risk.level === 'low' ? 'neutral' : r.risk.level === 'medium' ? 'warn' : 'danger'}>
      <div className="flex items-start gap-2">
        <Badge tone={RISK_TONE[r.risk.level]}>{r.risk.level} risk</Badge>
        <ul className="list-none space-y-0.5">
          {r.risk.reasons.map((x) => (
            <li key={x}>{x}</li>
          ))}
        </ul>
      </div>
      <p className="mt-1 text-xs text-muted">An automatic hint. It can miss what a command really does.</p>
    </Note>
  );
}

/** Line diff, longest-common-subsequence based; enough for configuration files. */
function diffLines(a: string, b: string): { kind: ' ' | '+' | '-'; text: string }[] {
  const x = a.split('\n');
  const y = b.split('\n');
  if (x.length * y.length > 4_000_000) return [...x.map((text) => ({ kind: '-' as const, text })), ...y.map((text) => ({ kind: '+' as const, text }))];
  const n = x.length;
  const m = y.length;
  const lcs: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      (lcs[i] as Uint32Array)[j] = x[i] === y[j] ? ((lcs[i + 1] as Uint32Array)[j + 1] as number) + 1 : Math.max((lcs[i + 1] as Uint32Array)[j] as number, (lcs[i] as Uint32Array)[j + 1] as number);
    }
  }
  const out: { kind: ' ' | '+' | '-'; text: string }[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (x[i] === y[j]) {
      out.push({ kind: ' ', text: x[i] as string });
      i++;
      j++;
    } else if (((lcs[i + 1] as Uint32Array)[j] as number) >= ((lcs[i] as Uint32Array)[j + 1] as number)) out.push({ kind: '-', text: x[i++] as string });
    else out.push({ kind: '+', text: y[j++] as string });
  }
  while (i < n) out.push({ kind: '-', text: x[i++] as string });
  while (j < m) out.push({ kind: '+', text: y[j++] as string });
  return out;
}

function Diff({ before, after }: { before: string; after: string }) {
  const lines = useMemo(() => diffLines(before, after), [before, after]);
  const changed = lines.filter((l) => l.kind !== ' ').length;
  return (
    <div>
      <div className="selectable max-h-80 overflow-auto rounded-lg bg-code font-mono text-xs leading-5 text-code-ink">
        {lines.map((l, i) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: diff lines are positional
          <div key={i} className={cx('px-3 whitespace-pre-wrap break-all', l.kind === '+' && 'bg-ok/25', l.kind === '-' && 'bg-danger/25')}>
            <span className="mr-2 inline-block w-3 opacity-60">{l.kind}</span>
            {visible(l.text) || ' '}
          </div>
        ))}
      </div>
      <p className="mt-1 text-xs text-muted">{changed === 0 ? 'No difference: the file already has this content.' : `${changed} changed line(s).`}</p>
    </div>
  );
}

type Preview = { state: 'existing' | 'new' | 'unreadable' | 'not_text' | 'error'; content: string | null; sha256: string | null; error: { message: string } | null };

function FileReview({ r, onBase }: { r: AdminRequest; onBase: (base: { kind: 'existing'; sha256: string } | { kind: 'new' } | null) => void }) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [content, setContent] = useState<string | null>(r.file?.content ?? null);
  const load = useAction(async (privileged: boolean) => {
    const [p, full] = await Promise.all([call<Preview>('requests.filePreview', { id: r.requestId, privileged }), content === null ? call<AdminRequest>('requests.get', { id: r.requestId }) : null]);
    if (full) setContent(full.file?.content ?? '');
    setPreview(p);
    onBase(p.state === 'existing' && p.sha256 ? { kind: 'existing', sha256: p.sha256 } : p.state === 'new' ? { kind: 'new' } : null);
  });
  // biome-ignore lint/correctness/useExhaustiveDependencies: load once per request
  useEffect(() => {
    void load.run(false);
  }, [r.requestId]);
  const f = r.file;
  if (!f) return null;
  return (
    <div className="space-y-2">
      <div className="selectable flex flex-wrap items-center gap-2 rounded-lg bg-code p-3 font-mono text-[13px] text-code-ink">
        <span className="rounded bg-accent px-1.5 font-semibold text-accent-ink">write as root</span>
        <span className="break-all">{visible(f.path)}</span>
        <span className="opacity-60">
          {f.bytes} bytes{preview?.state === 'new' ? ` · new file, mode ${f.mode}` : ''}
        </span>
      </div>
      {load.busy && !preview ? <p className="text-sm text-muted">Reading the current file from the server…</p> : null}
      <ErrorNote error={load.error} />
      {preview?.state === 'existing' && content !== null ? <Diff before={preview.content ?? ''} after={content} /> : null}
      {preview?.state === 'new' && content !== null ? (
        <>
          <Note>The file does not exist yet. It will be created with this content, owned by root.</Note>
          <Code className="max-h-80">{visible(content).replaceAll('\\n', '\n')}</Code>
        </>
      ) : null}
      {preview?.state === 'unreadable' ? (
        <Note tone="warn">
          <p>The SSH user cannot read the current file, so there is nothing to compare with yet.</p>
          <Button className="mt-2" busy={load.busy} onClick={() => void load.run(true)}>
            Read it as root to compare
          </Button>
          <p className="mt-1 text-xs text-muted">Reading as root is itself a privileged action; it is recorded in the activity log.</p>
        </Note>
      ) : null}
      {preview?.state === 'not_text' ? <Note tone="danger">The current file is not text or is too large to compare. Sufox does not replace files it cannot show you.</Note> : null}
      {preview?.state === 'error' ? <Note tone="danger">{preview.error?.message ?? 'The current file could not be read.'}</Note> : null}
      {f.backup && preview?.state === 'existing' ? <p className="text-xs text-muted">A copy of the current file is kept on the server in /var/backups/sufox before it is replaced.</p> : null}
    </div>
  );
}

const TTL_CHOICES = [
  { label: '15 minutes', sec: 900 },
  { label: '1 hour', sec: 3600 },
  { label: '8 hours', sec: 8 * 3600 },
];

function RequestCard({ r, state, onDone }: { r: AdminRequest; state: AppState; onDone: () => void }) {
  const now = useNow();
  const [confirm, setConfirm] = useState('');
  const [remember, setRemember] = useState(0);
  const [fileBase, setFileBase] = useState<{ kind: 'existing'; sha256: string } | { kind: 'new' } | null>(null);
  const approve = useAction(async () => {
    await call('requests.approve', {
      id: r.requestId,
      specDigest: r.specDigest,
      ...(r.requiresTypedConfirmation ? { confirmText: confirm } : {}),
      ...(fileBase ? { fileBase } : {}),
      ...(remember > 0 ? { permission: { ttlSec: remember } } : {}),
    });
    onDone();
  });
  const deny = useAction(async () => {
    await call('requests.deny', { id: r.requestId });
    onDone();
  });
  const expired = Date.parse(r.deadline) <= now;
  const typedOk = !r.requiresTypedConfirmation || confirm === r.hostDetail.alias;
  const fileOk = r.kind !== 'file_write' || fileBase !== null;
  const critical = r.risk.level === 'critical' || (r.risk.level === 'high' && r.hostDetail.environment === 'production');
  return (
    <Card tone={critical ? 'danger' : 'accent'} className="overflow-hidden">
      <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-3">
        <HostLine r={r} />
        <span className={cx('shrink-0 font-mono text-sm tabular-nums', expired ? 'text-danger' : 'text-muted')} title="Time left to decide">
          {expired ? 'expired' : remaining(r.deadline, now)}
        </span>
      </div>
      <div className="space-y-3 px-5 py-4">
        <Who r={r} />
        {r.kind === 'file_write' ? <FileReview r={r} onBase={setFileBase} /> : <Argv argv={[r.command ?? '', ...r.args]} sudo={r.kind === 'sudo'} runAs={r.runAs} />}
        {r.kind === 'exec' ? <p className="text-xs text-muted">Runs as {r.hostDetail.sshUser}, without sudo.</p> : null}
        {r.reason ? (
          <p className="text-sm">
            <span className="text-muted">Reason given by the agent (unverified): </span>
            <span className="selectable">{visible(r.reason)}</span>
          </p>
        ) : null}
        <Risk r={r} />
        {r.requiresTypedConfirmation ? (
          <div className="max-w-sm">
            {/* biome-ignore lint/a11y/noLabelWithoutControl: wraps the Input below */}
            <label className="block text-sm">
              <span className="mb-1 block">
                Type the server name <span className="font-mono font-semibold">{r.hostDetail.alias}</span> to confirm
              </span>
              <Input value={confirm} onChange={(e) => setConfirm(e.target.value)} placeholder={r.hostDetail.alias} aria-label="Server name" />
            </label>
          </div>
        ) : null}
        {r.requiresOsAuth ? <p className="text-xs text-muted">Approving will ask for your password or fingerprint through the system dialog.</p> : null}
        <ErrorNote error={approve.error ?? deny.error} />
      </div>
      <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-sunken/60 px-5 py-3">
        <div className="flex items-center gap-2 text-sm">
          {r.permissionAllowed ? (
            <>
              <span className="text-muted">Also allow this exact command for this session:</span>
              <select value={remember} onChange={(e) => setRemember(Number(e.target.value))} className="rounded-lg border border-line bg-panel px-2 py-1 text-sm">
                <option value={0}>no, ask every time</option>
                {TTL_CHOICES.map((c) => (
                  <option key={c.sec} value={c.sec}>
                    for {c.label}
                  </option>
                ))}
              </select>
            </>
          ) : (
            <span className="text-xs text-muted">{state.status.locked ? 'Sufox is locked.' : 'This request needs its own approval every time.'}</span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Button onClick={() => void deny.run()} busy={deny.busy} disabled={approve.busy}>
            Deny
          </Button>
          <Button variant={critical ? 'danger' : 'primary'} onClick={() => void approve.run()} busy={approve.busy} disabled={expired || !typedOk || !fileOk || deny.busy}>
            {remember > 0 ? 'Approve and allow' : 'Approve once'}
          </Button>
        </div>
      </footer>
    </Card>
  );
}

function BatchCard({ batchId, onDone }: { batchId: string; onDone: () => void }) {
  const now = useNow();
  const [batch, setBatch] = useState<AdminBatch | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [confirm, setConfirm] = useState('');
  useEffect(() => {
    void call<AdminBatch>('batches.get', { id: batchId }).then((b) => {
      setBatch(b);
      setPicked(new Set(b.items.map((i) => i.requestId)));
    });
  }, [batchId]);
  const decide = useAction(async () => {
    if (!batch) return;
    await call('batches.decide', {
      id: batchId,
      digest: batch.digest,
      approve: batch.items.filter((i) => picked.has(i.requestId)).map((i) => i.requestId),
      ...(confirm ? { confirmText: confirm } : {}),
    });
    onDone();
  });
  const deny = useAction(async () => {
    await call('batches.deny', { id: batchId });
    onDone();
  });
  if (!batch) return null;
  const first = batch.items[0];
  if (!first) return null;
  const chosen = batch.items.filter((i) => picked.has(i.requestId));
  const needTyped = chosen.some((i) => i.requiresTypedConfirmation);
  const expired = Date.parse(first.deadline) <= now;
  return (
    <Card tone={needTyped ? 'danger' : 'accent'} className="overflow-hidden">
      <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-3">
        <HostLine r={first} />
        <span className={cx('shrink-0 font-mono text-sm tabular-nums', expired ? 'text-danger' : 'text-muted')}>{expired ? 'expired' : remaining(first.deadline, now)}</span>
      </div>
      <div className="space-y-3 px-5 py-4">
        <Who r={first} />
        <p className="text-sm">
          <span className="font-medium">{batch.items.length} commands, one decision.</span>{' '}
          <span className="text-muted">
            They run in this order{batch.batch.stopOnFailure ? '; the first failure stops the rest' : ''}. Nothing can be added to the list. Untick what you do not allow.
          </span>
        </p>
        <ol className="space-y-2">
          {batch.items.map((item, i) => (
            <li key={item.requestId} className="flex items-start gap-3">
              <input
                type="checkbox"
                className="mt-3.5 h-4 w-4 accent-[var(--color-accent)]"
                checked={picked.has(item.requestId)}
                aria-label={`Allow step ${i + 1}`}
                onChange={(e) => {
                  const next = new Set(picked);
                  if (e.target.checked) next.add(item.requestId);
                  else next.delete(item.requestId);
                  setPicked(next);
                }}
              />
              <div className={cx('min-w-0 flex-1 space-y-1', !picked.has(item.requestId) && 'opacity-45')}>
                <Argv argv={[item.command ?? '', ...item.args]} sudo runAs={item.runAs} />
                {item.risk.level !== 'low' ? (
                  <p className="text-xs">
                    <Badge tone={RISK_TONE[item.risk.level]}>{item.risk.level} risk</Badge> <span className="text-muted">{item.risk.reasons.join(' ')}</span>
                  </p>
                ) : null}
              </div>
            </li>
          ))}
        </ol>
        {batch.reason ? (
          <p className="text-sm">
            <span className="text-muted">Reason given by the agent (unverified): </span>
            <span className="selectable">{visible(batch.reason)}</span>
          </p>
        ) : null}
        {needTyped ? (
          // biome-ignore lint/a11y/noLabelWithoutControl: wraps the Input below
          <label className="block max-w-sm text-sm">
            <span className="mb-1 block">
              Type the server name <span className="font-mono font-semibold">{first.hostDetail.alias}</span> to confirm
            </span>
            <Input value={confirm} onChange={(e) => setConfirm(e.target.value)} placeholder={first.hostDetail.alias} aria-label="Server name" />
          </label>
        ) : null}
        <ErrorNote error={decide.error ?? deny.error} />
      </div>
      <footer className="flex items-center justify-end gap-2 border-t border-line bg-sunken/60 px-5 py-3">
        <Button onClick={() => void deny.run()} busy={deny.busy}>
          Deny all
        </Button>
        <Button
          variant={needTyped ? 'danger' : 'primary'}
          busy={decide.busy}
          disabled={expired || chosen.length === 0 || (needTyped && confirm !== first.hostDetail.alias)}
          onClick={() => void decide.run()}
        >
          {chosen.length === batch.items.length ? `Approve all ${chosen.length}` : `Approve ${chosen.length} of ${batch.items.length}`}
        </Button>
      </footer>
    </Card>
  );
}

const STATUS_TONE: Record<string, 'ok' | 'warn' | 'danger' | 'neutral' | 'accent'> = {
  succeeded: 'ok',
  failed: 'danger',
  unknown: 'danger',
  denied: 'neutral',
  rejected: 'warn',
  expired: 'neutral',
  cancelled: 'neutral',
  executing: 'accent',
  approved: 'accent',
  pending_approval: 'accent',
};

export function describeRequest(r: AdminRequest): string {
  return r.kind === 'file_write' ? `write ${visible(r.path ?? '')}` : `${r.kind === 'sudo' ? 'sudo ' : ''}${r.display}`;
}

function HistoryRow({ r, now }: { r: AdminRequest; now: number }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="border-b border-line last:border-b-0">
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-4 py-2 text-left hover:bg-sunken/60">
        <span className="w-24 shrink-0">
          <Badge tone={STATUS_TONE[r.status] ?? 'neutral'}>{r.status.replace('_', ' ')}</Badge>
        </span>
        <span className="w-28 shrink-0 truncate font-medium">{r.host}</span>
        <span className="selectable min-w-0 flex-1 truncate font-mono text-xs">{describeRequest(r)}</span>
        <span className="shrink-0 text-xs text-muted">{visible(r.session.identity.displayName)}</span>
        <span className="w-20 shrink-0 text-right text-xs text-muted">{timeAgo(r.createdAt, now)}</span>
      </button>
      {open ? (
        <div className="selectable space-y-1 bg-sunken/50 px-4 py-3 text-xs">
          <p>
            <span className="text-muted">Request</span> <span className="font-mono">{r.requestId}</span> · <span className="text-muted">session</span> {visible(r.session.label)}
          </p>
          {r.reason ? (
            <p>
              <span className="text-muted">Reason (agent):</span> {visible(r.reason)}
            </p>
          ) : null}
          <p>
            <span className="text-muted">Decision:</span>{' '}
            {r.decision
              ? r.decision.by === 'user'
                ? `you${r.decision.osAuth ? ', confirmed by the system' : ''}`
                : r.decision.by === 'permission'
                  ? 'a standing permission'
                  : 'host policy (exec allowed)'
              : 'none'}
            {typeof r.exitCode === 'number' ? ` · exit status ${r.exitCode}` : ''}
            {typeof r.durationMs === 'number' ? ` · ${r.durationMs} ms` : ''}
          </p>
          {r.error ? (
            <p className="text-danger">
              {r.error.code}: {r.error.message}
            </p>
          ) : null}
          {r.status === 'unknown' ? <p className="text-danger">The connection was lost while this ran. Check the server before running it again.</p> : null}
          <p className="text-muted">Arguments that look like secrets are replaced in history. Command output is never stored.</p>
        </div>
      ) : null}
    </li>
  );
}

export function RequestsView({ state, tick }: { state: AppState; tick: number }) {
  const now = useNow();
  const [pending, setPending] = useState<AdminRequest[]>([]);
  const [history, setHistory] = useState<AdminRequest[]>([]);
  const [error, setError] = useState<unknown>(null);
  const reload = useCallback(async () => {
    try {
      const [p, h] = await Promise.all([call<AdminRequest[]>('requests.list', { status: 'pending', limit: 100 }), call<AdminRequest[]>('requests.list', { status: 'history', limit: 60 })]);
      setPending(p);
      setHistory(h);
      setError(null);
    } catch (e) {
      setError(e);
    }
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: `tick` changes when the broker reports a change
  useEffect(() => {
    void reload();
  }, [reload, tick]);

  const waiting = pending.filter((r) => r.status === 'pending_approval').sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  const single = waiting.filter((r) => !r.batchId);
  const batches = [...new Set(waiting.filter((r) => r.batchId).map((r) => r.batchId as string))];
  const running = pending.filter((r) => r.status !== 'pending_approval');

  return (
    <div>
      <PageHeader title="Requests" subtitle="Nothing privileged runs until you approve it here. Read the server and the command; the reason is only what the agent says." />
      <ErrorNote error={error} />
      {state.status.locked ? (
        <Note tone="warn">Sufox is locked: new requests are refused and waiting ones were denied. Unlock it in the sidebar.</Note>
      ) : waiting.length === 0 ? (
        <Empty title="Nothing is waiting for you">Requests from your agents appear here. You can close this window; Sufox stays in the tray and shows up again when it is needed.</Empty>
      ) : (
        <div className="space-y-4">
          {batches.map((id) => (
            <BatchCard key={id} batchId={id} onDone={() => void reload()} />
          ))}
          {single.map((r) => (
            <RequestCard key={r.requestId} r={r} state={state} onDone={() => void reload()} />
          ))}
        </div>
      )}

      {running.length > 0 ? (
        <>
          <h2 className="mt-8 mb-2 text-sm font-semibold text-muted">Running now</h2>
          <Card>
            <ul>
              {running.map((r) => (
                <li key={r.requestId} className="flex items-center gap-3 border-b border-line px-4 py-2 last:border-b-0">
                  <span className="w-24 shrink-0">
                    <Badge tone="accent">{r.status}</Badge>
                  </span>
                  <span className="w-28 shrink-0 truncate font-medium">{r.host}</span>
                  <span className="selectable min-w-0 flex-1 truncate font-mono text-xs">{describeRequest(r)}</span>
                  <span className="text-xs text-muted">{timeAgo(r.createdAt, now)}</span>
                </li>
              ))}
            </ul>
          </Card>
          <p className="mt-1 text-xs text-muted">“Emergency stop” in the sidebar asks the servers to stop running commands.</p>
        </>
      ) : null}

      <h2 className="mt-8 mb-2 text-sm font-semibold text-muted">Recent</h2>
      {history.length === 0 ? (
        <p className="text-sm text-muted">No finished requests yet.</p>
      ) : (
        <Card>
          <ul>
            {history.map((r) => (
              <HistoryRow key={r.requestId} r={r} now={now} />
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}
