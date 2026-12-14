import { useCallback, useEffect, useState } from 'react';
import { call, isApiError } from '../api.ts';
import type { AdminHost, AppState, ArxItem, ArxSyncView, Environment, HostKey, Inspection } from '../types.ts';
import { Badge, Button, Card, Code, cx, Empty, EnvBadge, ErrorNote, Field, Input, Modal, Note, PageHeader, Select, Toggle, useAction, visible } from '../ui.tsx';

const ENVS: Environment[] = ['development', 'staging', 'production', 'other'];

function readiness(h: AdminHost): { tone: 'ok' | 'warn' | 'danger' | 'neutral'; text: string } {
  if (h.arx?.missing) return { tone: 'warn', text: 'removed from Arx' };
  if (!h.enabled) return { tone: 'neutral', text: 'disabled' };
  if (h.bound === false) return { tone: 'danger', text: 'changed outside Sufox' };
  if (!h.verifiedAt) return { tone: 'warn', text: 'not verified' };
  if (h.probe && h.probe.problems.length > 0) return { tone: 'danger', text: 'not supported' };
  if (h.mode === 'password') {
    if (h.credential.state === 'none') return { tone: 'warn', text: 'no sudo password' };
    if (h.credential.state === 'suspect') return { tone: 'danger', text: 'password rejected' };
    if (h.credential.state === 'untested') return { tone: 'warn', text: 'password not tested' };
  }
  if (h.mode === 'restricted' && !h.restrictedActions?.length) return { tone: 'warn', text: 'no actions allowed' };
  if (h.mode === 'remote' && !h.remote) return { tone: 'warn', text: 'gate not set up' };
  if (h.setUp === false) return { tone: 'warn', text: 'server not set up' };
  return { tone: 'ok', text: 'ready' };
}

// ---------------------------------------------------------------- add / re-verify

function KeyTable({ keys }: { keys: Inspection['keys'] }) {
  return (
    <div className="selectable overflow-hidden rounded-lg border border-line">
      {keys.map((k) => (
        <div key={k.type + k.fingerprint} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
          <span className="w-28 shrink-0 font-mono text-xs text-muted">{k.type}</span>
          <span className="min-w-0 flex-1 break-all font-mono text-xs">{k.fingerprint}</span>
          {k.known === 'match' ? (
            <Badge tone="ok" title="The same key is in your known_hosts file">
              in known_hosts
            </Badge>
          ) : k.known === 'conflict' ? (
            <Badge tone="danger" title="Your known_hosts file has a different key for this server">
              differs from known_hosts
            </Badge>
          ) : (
            <Badge tone="warn">new to this computer</Badge>
          )}
        </div>
      ))}
    </div>
  );
}

function AddLocal({ onClose, onAdded }: { onClose: () => void; onAdded: () => void }) {
  const [name, setName] = useState('local');
  const [env, setEnv] = useState<Environment>('development');
  const add = useAction(async () => {
    await call('hosts.registerLocal', { alias: name, environment: env });
    onAdded();
    onClose();
  });
  return (
    <div className="space-y-3">
      <Note>
        Agents can then ask for sudo on this computer, as on a server: you approve each command here, and Sufox gives sudo the password you store for this computer. The agent never sees it. Commands
        run as you, without SSH.
      </Note>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Name in Sufox" hint="Agents refer to this computer by this name.">
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="local" />
        </Field>
        <Field label="Environment" hint="Production asks you to type the name for risky commands.">
          <Select value={env} onChange={(e) => setEnv(e.target.value as Environment)}>
            {ENVS.map((x) => (
              <option key={x} value={x}>
                {x}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <p className="text-xs text-muted">After adding it, enter the sudo password of this computer (or link it to an Arx item) and press “Test”.</p>
      <ErrorNote error={add.error} />
      <div className="flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="primary" busy={add.busy} disabled={!/^[a-z0-9][a-z0-9._-]*$/i.test(name)} onClick={() => void add.run()}>
          Add this computer
        </Button>
      </div>
    </div>
  );
}

function AddServer({ onClose, onAdded, reverify }: { onClose: () => void; onAdded: () => void; reverify?: AdminHost }) {
  const [aliases, setAliases] = useState<{ alias: string; registered: boolean }[]>([]);
  const [notes, setNotes] = useState<{ kind: string; file: string; line: number; text: string }[]>([]);
  const [source, setSource] = useState<'config' | 'manual' | 'local'>(reverify && !reverify.sourceAlias ? 'manual' : 'config');
  const [alias, setAlias] = useState(reverify?.sourceAlias ?? '');
  const [name, setName] = useState(reverify?.alias ?? '');
  const [hostname, setHostname] = useState(reverify?.hostname ?? '');
  const [port, setPort] = useState(String(reverify?.port ?? 22));
  const [user, setUser] = useState(reverify?.sshUser ?? '');
  const [keyFile, setKeyFile] = useState(reverify?.identityFiles[0] ?? '');
  const [env, setEnv] = useState<Environment>(reverify?.environment ?? 'other');
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [matchExec, setMatchExec] = useState(false);
  const [confirmed, setConfirmed] = useState(false);

  useEffect(() => {
    void call<{ aliases: { alias: string; registered: boolean }[]; notes: { kind: string; file: string; line: number; text: string }[] }>('hosts.discover').then((d) => {
      setAliases(d.aliases);
      setNotes(d.notes);
      if (!reverify && d.aliases.length === 0) setSource('manual');
    });
  }, [reverify]);

  const inspect = useAction(async (allowMatchExec: boolean) => {
    setInspection(null);
    setConfirmed(false);
    try {
      const res = await call<Inspection>('hosts.inspect', source === 'config' ? { alias, allowMatchExec } : { hostname, port: Number(port) });
      setInspection(res);
      setMatchExec(false);
      if (!name && source === 'config') setName(alias);
    } catch (e) {
      if (isApiError(e) && e.details?.needsConfirmation === 'match-exec') setMatchExec(true);
      throw e;
    }
  });

  const save = useAction(async () => {
    if (!inspection) return;
    const eff = inspection.effective;
    const endpoint = {
      hostname: inspection.hostname,
      port: inspection.port,
      sshUser: eff?.user ?? user,
      identityFiles: eff ? eff.identityFiles : keyFile ? [keyFile] : [],
      ...(eff ? { certificateFiles: eff.certificateFiles, identityAgent: eff.identityAgent } : {}),
      hostKeys: inspection.keys.map((k): HostKey => ({ type: k.type, key: k.key, fingerprint: k.fingerprint })),
    };
    if (reverify) await call('hosts.reverify', { id: reverify.id, ...endpoint });
    else await call('hosts.register', { alias: name, environment: env, sourceAlias: source === 'config' ? alias : null, ...endpoint });
    onAdded();
    onClose();
  });

  const unsupported = inspection?.effective && !inspection.effective.supported;
  const conflict = inspection?.keys.some((k) => k.known === 'conflict');
  const ready = inspection && inspection.keys.length > 0 && !unsupported && (source === 'config' || user) && (reverify || /^[a-z0-9][a-z0-9._-]*$/i.test(name));

  return (
    <Modal title={reverify ? `Verify ${reverify.alias} again` : 'Add a server'} onClose={onClose} wide>
      <div className="space-y-4">
        {!reverify ? (
          <div className="flex gap-2">
            <Button variant={source === 'config' ? 'primary' : 'secondary'} onClick={() => setSource('config')} disabled={aliases.length === 0}>
              From my SSH config
            </Button>
            <Button variant={source === 'manual' ? 'primary' : 'secondary'} onClick={() => setSource('manual')}>
              Enter by hand
            </Button>
            <Button variant={source === 'local' ? 'primary' : 'secondary'} onClick={() => setSource('local')}>
              This computer
            </Button>
          </div>
        ) : null}

        {source === 'local' ? <AddLocal onClose={onClose} onAdded={onAdded} /> : null}

        {source === 'local' ? null : source === 'config' ? (
          <div className="grid grid-cols-[1fr_auto] items-end gap-3">
            <Field label="Host from ~/.ssh/config" hint="Sufox reads the settings once and stores its own copy. Later changes to the file do not change where Sufox connects.">
              <Select value={alias} onChange={(e) => setAlias(e.target.value)} disabled={!!reverify}>
                <option value="">Choose…</option>
                {aliases.map((a) => (
                  <option key={a.alias} value={a.alias}>
                    {a.alias}
                    {a.registered ? ' (already added)' : ''}
                  </option>
                ))}
              </Select>
            </Field>
            <Button onClick={() => void inspect.run(false)} busy={inspect.busy} disabled={!alias}>
              Read settings and host key
            </Button>
          </div>
        ) : (
          <div className="grid grid-cols-6 items-end gap-3">
            <div className="col-span-3">
              <Field label="Address">
                <Input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="server.example.com" />
              </Field>
            </div>
            <Field label="Port">
              <Input value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ''))} inputMode="numeric" />
            </Field>
            <div className="col-span-2">
              <Field label="SSH user">
                <Input value={user} onChange={(e) => setUser(e.target.value)} placeholder="deploy" />
              </Field>
            </div>
            <div className="col-span-4">
              <Field label="Private key file (optional)" hint="An absolute path. Leave empty to use your SSH agent.">
                <Input value={keyFile} onChange={(e) => setKeyFile(e.target.value)} placeholder="/home/you/.ssh/id_ed25519" />
              </Field>
            </div>
            <div className="col-span-2">
              <Button className="w-full" onClick={() => void inspect.run(false)} busy={inspect.busy} disabled={!hostname || !port}>
                Read host key
              </Button>
            </div>
          </div>
        )}

        {matchExec ? (
          <Note tone="warn">
            <p>Your SSH configuration contains “Match exec”: OpenSSH runs a local command whenever it reads these settings. Sufox does not run it without your say.</p>
            <Button className="mt-2" onClick={() => void inspect.run(true)} busy={inspect.busy}>
              Let OpenSSH evaluate it this once
            </Button>
          </Note>
        ) : (
          <ErrorNote error={inspect.error} />
        )}
        {notes.length > 0 && source === 'config' && !inspection ? (
          <p className="text-xs text-muted">
            {notes.length} line(s) of your SSH configuration use features Sufox treats with care ({[...new Set(notes.map((n) => n.kind))].join(', ')}). Each host shows what applies to it.
          </p>
        ) : null}

        {inspection ? (
          <div className="space-y-3">
            {inspection.effective ? (
              <div className="selectable rounded-lg border border-line p-3 text-sm">
                <p className="font-mono">
                  {inspection.effective.user}@{inspection.hostname}:{inspection.port}
                </p>
                <p className="mt-1 text-xs text-muted">
                  Keys: {inspection.effective.identityFiles.length > 0 ? inspection.effective.identityFiles.join(', ') : 'none listed'} · agent:{' '}
                  {inspection.effective.identityAgent === 'env' ? 'your SSH agent' : inspection.effective.identityAgent}
                </p>
                {inspection.effective.features.length > 0 ? (
                  <ul className="mt-2 space-y-1 text-xs">
                    {inspection.effective.features.map((f) => (
                      <li key={f.option + f.value} className="flex items-start gap-2">
                        <Badge tone={f.class === 'unsupported' ? 'danger' : f.class === 'ignored' ? 'warn' : 'ok'}>{f.class}</Badge>
                        <span>
                          <span className="font-mono">
                            {f.option} {visible(f.value)}
                          </span>{' '}
                          <span className="text-muted">{f.note}</span>
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}
            {unsupported ? <Note tone="danger">This host uses SSH settings Sufox cannot follow safely, so it cannot be added as it is.</Note> : null}
            {inspection.scanError ? <Note tone="danger">{inspection.scanError}</Note> : null}
            {inspection.keys.length > 0 ? (
              <>
                <div>
                  <p className="mb-1.5 text-sm font-medium">Host key of the server right now</p>
                  <KeyTable keys={inspection.keys} />
                </div>
                {conflict ? (
                  <Note tone="danger">
                    The server answers with a key that differs from the one in your known_hosts file. This is what an intercepted connection looks like. Add it only if you know why the key changed.
                  </Note>
                ) : (
                  <Note>
                    Compare a fingerprint with one from a source you trust: the hosting panel, or <span className="font-mono">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</span> on the server
                    console. Sufox will connect only to a server that proves one of these keys, and sends the sudo password nowhere else.
                  </Note>
                )}
                {!reverify ? (
                  <div className="grid grid-cols-2 gap-3">
                    <Field label="Name in Sufox" hint="Agents refer to the server by this name.">
                      <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="web-1" />
                    </Field>
                    <Field label="Environment" hint="Production servers get stricter confirmation.">
                      <Select value={env} onChange={(e) => setEnv(e.target.value as Environment)}>
                        {ENVS.map((x) => (
                          <option key={x} value={x}>
                            {x}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  </div>
                ) : null}
                <label className="flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-1 h-4 w-4 accent-[var(--color-accent)]" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
                  <span>I compared the fingerprint and this is my server.</span>
                </label>
              </>
            ) : null}
          </div>
        ) : null}

        {source === 'local' ? null : (
          <>
            <ErrorNote error={save.error} />
            <div className="flex justify-end gap-2">
              <Button onClick={onClose}>Cancel</Button>
              <Button variant="primary" busy={save.busy} disabled={!ready || !confirmed} onClick={() => void save.run()}>
                {reverify ? 'Pin these keys' : 'Add server'}
              </Button>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- credential

function CredentialPanel({ h, state, onChange }: { h: AdminHost; state: AppState; onChange: () => void }) {
  const arx = state.vaults.find((v) => v.id === 'arx');
  const file = state.vaults.find((v) => v.id === 'file');
  const keychain = state.vaults.find((v) => v.id === 'keychain');
  const [mode, setMode] = useState<null | 'type' | 'arx'>(null);
  const [provider, setProvider] = useState<'keychain' | 'file'>(keychain?.available ? 'keychain' : 'file');
  const [secret, setSecret] = useState('');
  const [query, setQuery] = useState(h.alias);
  const [items, setItems] = useState<ArxItem[] | null>(null);
  const [testResult, setTestResult] = useState<string | null>(null);

  const save = useAction(async () => {
    await call('credentials.set', { hostId: h.id, provider, secret });
    setSecret('');
    setMode(null);
    onChange();
  });
  const search = useAction(async () => setItems(await call<ArxItem[]>('vaults.arxSearch', { query })));
  const link = useAction(async (itemId: string, field: string | null) => {
    await call('credentials.linkArx', { hostId: h.id, itemId, field });
    setMode(null);
    onChange();
  });
  const test = useAction(async () => {
    setTestResult(null);
    const r = await call<{ ok: boolean; passwordNeeded: boolean; sharedCache: boolean; error: { message: string } | null }>('credentials.test', { hostId: h.id });
    setTestResult(
      r.ok
        ? r.passwordNeeded
          ? `The server accepted the password.${r.sharedCache ? ' Note: sudo on this server keeps authorisation across sessions of the same user; see the warning in the check results.' : ''}`
          : 'This user does not need a password for sudo on this server.'
        : (r.error?.message ?? 'The test failed.'),
    );
    onChange();
  });
  const remove = useAction(async () => {
    await call('credentials.delete', { hostId: h.id });
    onChange();
  });

  const c = h.credential;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {c.state === 'none' ? (
          <span className="text-muted">No sudo password is set. Privileged requests for this server are refused.</span>
        ) : (
          <>
            <span>
              Kept in <span className="font-medium">{c.provider === 'arx' ? 'Arx' : c.provider === 'file' ? 'the Sufox encrypted vault' : 'the system keychain'}</span>
              {c.provider === 'arx' && c.label ? <span className="text-muted"> · {visible(c.label)}</span> : null}
            </span>
            <Badge tone={c.state === 'ok' ? 'ok' : c.state === 'suspect' ? 'danger' : 'warn'}>{c.state === 'ok' ? 'works' : c.state === 'suspect' ? 'rejected by the server' : 'not tested'}</Badge>
          </>
        )}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button onClick={() => setMode(mode === 'type' ? null : 'type')}>{c.state === 'none' ? 'Enter the password' : 'Replace the password'}</Button>
        <Button onClick={() => setMode(mode === 'arx' ? null : 'arx')} disabled={!arx?.configured} title={arx?.configured ? undefined : 'Connect Arx in Settings first'}>
          Use an Arx item
        </Button>
        {c.state !== 'none' ? (
          <>
            <Button onClick={() => void test.run()} busy={test.busy}>
              Test on the server
            </Button>
            <Button variant="ghost" onClick={() => void remove.run()} busy={remove.busy}>
              Remove
            </Button>
          </>
        ) : null}
      </div>
      {testResult ? <Note>{testResult}</Note> : null}
      <ErrorNote error={test.error ?? remove.error} />

      {mode === 'type' ? (
        <div className="space-y-3 rounded-lg border border-line p-3">
          <div className="grid grid-cols-[2fr_1fr] gap-3">
            <Field label={`sudo password of ${h.sshUser} on ${h.alias}`} hint="Typed here, in the Sufox window, and stored encrypted. It is never shown again and never given to an agent.">
              <Input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoFocus />
            </Field>
            <Field label="Keep it in">
              <Select value={provider} onChange={(e) => setProvider(e.target.value as 'keychain' | 'file')}>
                <option value="keychain" disabled={!keychain?.available}>
                  System keychain{keychain?.available ? '' : ' (unavailable)'}
                </option>
                <option value="file" disabled={!file?.configured}>
                  Sufox encrypted vault{file?.configured ? (file.locked ? ' (locked)' : '') : ' (not set up)'}
                </option>
              </Select>
            </Field>
          </div>
          <p className="text-xs text-muted">{state.vaults.find((v) => v.id === provider)?.protection}</p>
          <ErrorNote error={save.error} />
          <Button variant="primary" busy={save.busy} disabled={!secret} onClick={() => void save.run()}>
            Save
          </Button>
        </div>
      ) : null}

      {mode === 'arx' ? (
        <div className="space-y-3 rounded-lg border border-line p-3">
          {arx?.locked ? <Note tone="warn">Arx is locked. Sign in under Settings → Secret storage, then search here.</Note> : null}
          <div className="grid grid-cols-[1fr_auto] items-end gap-3">
            <Field label="Find the item in Arx" hint="Sufox stores a link to the item, not the password. Change it in Arx and Sufox uses the new one.">
              <Input value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && void search.run()} />
            </Field>
            <Button onClick={() => void search.run()} busy={search.busy} disabled={arx?.locked}>
              Search
            </Button>
          </div>
          <ErrorNote error={search.error ?? link.error} />
          {items?.length === 0 ? <p className="text-sm text-muted">Nothing found.</p> : null}
          {items && items.length > 0 ? (
            <ul className="overflow-hidden rounded-lg border border-line">
              {items.map((it) => (
                <li key={it.id} className="flex items-center gap-3 border-b border-line px-3 py-2 last:border-b-0">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">{visible(it.name)}</p>
                    <p className="truncate text-xs text-muted">
                      {visible(it.username) || 'no user name'}
                      {it.uris[0] ? ` · ${visible(it.uris[0])}` : ''}
                    </p>
                  </div>
                  {it.hasPassword ? (
                    <Button onClick={() => void link.run(it.id, null)} busy={link.busy}>
                      Use its password
                    </Button>
                  ) : null}
                  {it.fields.map((f) => (
                    <Button key={f} onClick={() => void link.run(it.id, f)} busy={link.busy} title="A custom field of the item">
                      Use “{visible(f)}”
                    </Button>
                  ))}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------- access mode

function parseActions(text: string): string[][] {
  return text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => l.split(/\s+/));
}

type SetupIdentity = { kind: 'current' } | { kind: 'own' } | { kind: 'file'; path: string };

interface SetupOptions {
  mode: AdminHost['mode'];
  adopted: boolean;
  serviceUser: string;
  adminUser: string;
  identity: SetupIdentity;
  identities: { identity: SetupIdentity; label: string }[];
  storedPassword: boolean;
  gatePlatforms: string[];
}

interface SetupResult {
  ok: boolean;
  stage: 'connect' | 'upload' | 'install' | 'verify' | 'done';
  message: string;
  output: string;
}

const identityKey = (i: SetupIdentity) => (i.kind === 'file' ? `file:${i.path}` : i.kind);

/** Installs the account, key and sudo rule on the server: by Sufox with a login the owner lends once, or by hand. */
function ServerSetup({ h, onChange }: { h: AdminHost; onChange: () => void }) {
  const [opts, setOpts] = useState<SetupOptions | null>(null);
  const [serviceUser, setServiceUser] = useState('sufox');
  const [adminUser, setAdminUser] = useState('');
  const [identity, setIdentity] = useState('own');
  const [keyPath, setKeyPath] = useState('');
  const [password, setPassword] = useState('');
  const [result, setResult] = useState<SetupResult | null>(null);
  const [script, setScript] = useState<string | null>(null);

  const load = useAction(async () => {
    const o = await call<SetupOptions>('hosts.setupOptions', { id: h.id });
    setOpts(o);
    setServiceUser(o.serviceUser);
    setAdminUser(o.adminUser);
    setIdentity(identityKey(o.identity));
  });
  // biome-ignore lint/correctness/useExhaustiveDependencies: load once per host and mode (the component is keyed by both)
  useEffect(() => {
    void load.run();
  }, []);

  const chosen = (): SetupIdentity => {
    if (identity === 'other') return { kind: 'file', path: keyPath.trim() };
    return opts?.identities.find((i) => identityKey(i.identity) === identity)?.identity ?? { kind: 'own' };
  };
  const run = useAction(async () => {
    setResult(null);
    const r = await call<SetupResult>('hosts.runSetup', {
      id: h.id,
      serviceUser: serviceUser.trim(),
      adminUser: adminUser.trim(),
      identity: chosen(),
      ...(password ? { sudoPassword: password } : {}),
    });
    setPassword('');
    setResult(r);
    if (r.ok) await load.run();
    onChange();
  });
  const getScript = useAction(async () => setScript((await call<{ script: string }>('hosts.setupScript', { id: h.id, serviceUser: serviceUser.trim() })).script));
  const adopt = useAction(async () => {
    setResult(null);
    const r = await call<SetupResult>('hosts.adoptSetup', { id: h.id, serviceUser: serviceUser.trim() });
    setResult(r);
    if (r.ok) await load.run();
    onChange();
  });

  const remote = h.mode === 'remote';
  return (
    <div className="space-y-3 rounded-lg border border-line p-3">
      <div>
        <p className="text-sm font-medium">Set up the server</p>
        <p className="text-xs text-muted">
          Sufox gets an account of its own on the server, with a key only Sufox holds. That account can do one thing:{' '}
          {remote ? 'start the gate program, which runs a command only with a permit you approved' : 'run the commands listed above'}. Your own login and its keys are not touched.
        </p>
      </div>
      <ErrorNote error={load.error} />
      {opts?.adopted ? (
        <Note tone="ok">
          This server is set up: Sufox logs in as {h.sshUser} with its own key. Run the setup again after you change {remote ? 'the gate settings' : 'the list of commands'}.
        </Note>
      ) : null}

      <div className="max-w-xs">
        <Field label="Account for Sufox on the server" hint="Created if it does not exist. Not root, and not an account you log in with.">
          <Input value={serviceUser} onChange={(e) => setServiceUser(e.target.value)} />
        </Field>
      </div>

      <div className="space-y-2 rounded-lg bg-sunken p-3">
        <p className="text-sm font-medium">Let Sufox do it</p>
        <p className="text-xs text-muted">
          Sufox logs in once with your own access, {remote ? 'copies the gate program, ' : ''}installs everything as root, checks that the new account works and switches to it. Nothing from this form
          is stored except the login name.
        </p>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Log in as" hint="An account that is root or may use sudo.">
            <Input value={adminUser} onChange={(e) => setAdminUser(e.target.value)} />
          </Field>
          <Field label="With">
            <Select value={identity} onChange={(e) => setIdentity(e.target.value)}>
              {(opts?.identities ?? []).map((i) => (
                <option key={identityKey(i.identity)} value={identityKey(i.identity)}>
                  {i.label}
                </option>
              ))}
              <option value="other">Another key file…</option>
            </Select>
          </Field>
          {identity === 'other' ? (
            <Field label="Key file" hint="Full path. A key with a passphrase works only if your SSH agent holds it.">
              <Input value={keyPath} onChange={(e) => setKeyPath(e.target.value)} placeholder="/home/you/.ssh/id_ed25519" />
            </Field>
          ) : null}
          <Field
            label="sudo password"
            hint={
              opts?.storedPassword && !opts.adopted
                ? 'Leave empty to use the password stored for this server. Not needed for root.'
                : 'Used once, not stored. Leave empty for root or sudo without a password.'
            }
          >
            <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        </div>
        {remote && opts && opts.gatePlatforms.length === 0 ? (
          <Note tone="warn">This Sufox installation has no sufox-remote program to copy. Build it (bun tools/build.ts remote) and install Sufox again, or use the script below.</Note>
        ) : null}
        <ErrorNote error={run.error} />
        <Button variant="primary" onClick={() => void run.run()} busy={run.busy} disabled={!serviceUser.trim() || !adminUser.trim() || (identity === 'other' && !keyPath.trim())}>
          {run.busy ? 'Setting up… this can take a few minutes' : 'Set up the server'}
        </Button>
      </div>

      {result ? (
        <>
          <Note tone={result.ok ? 'ok' : 'danger'}>{result.message}</Note>
          {result.output ? <Code className="max-h-56">{result.output}</Code> : null}
        </>
      ) : null}

      <details className="text-sm">
        <summary className="cursor-pointer text-muted">Or run the script yourself</summary>
        <div className="mt-2 space-y-2">
          <p className="text-xs text-muted">Read the script, {remote ? 'copy the sufox-remote program next to it, ' : ''}run it as root on the server, then press “I ran it”.</p>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void getScript.run()} busy={getScript.busy}>
              Show the setup script
            </Button>
            <Button onClick={() => void adopt.run()} busy={adopt.busy} disabled={!serviceUser.trim()} title="Checks that the server accepts Sufox's key for this account, then switches to it">
              I ran it: check and switch
            </Button>
          </div>
          <ErrorNote error={getScript.error ?? adopt.error} />
          {script ? <Code className="max-h-72">{script}</Code> : null}
        </div>
      </details>
    </div>
  );
}

function ModePanel({ h, onChange }: { h: AdminHost; onChange: () => void }) {
  const [actions, setActions] = useState((h.restrictedActions ?? []).map((a) => a.join(' ')).join('\n'));
  const [audience, setAudience] = useState(h.remote?.audience ?? h.alias);
  const [gatePath, setGatePath] = useState(h.remote?.gatePath ?? '/usr/local/bin/sufox-remote');

  const setMode = useAction(async (mode: AdminHost['mode']) => {
    await call('hosts.update', { id: h.id, patch: { mode } });
    onChange();
  });
  const saveActions = useAction(async () => {
    await call('hosts.update', { id: h.id, patch: { restrictedActions: parseActions(actions) } });
    onChange();
  });
  const saveRemote = useAction(async () => {
    await call('hosts.update', { id: h.id, patch: { remote: { audience, gatePath } } });
    onChange();
  });

  const MODES: { id: AdminHost['mode']; title: string; text: string }[] = [
    { id: 'password', title: 'Password', text: 'Sufox enters your sudo password for each approved command. Works with any server; the account behind it has full sudo.' },
    { id: 'restricted', title: 'Restricted', text: 'A separate account on the server that may run only the exact commands you list. No password is used or stored.' },
    { id: 'remote', title: 'Sufox Remote', text: 'A small program on the server runs a command only with a short-lived permit signed by this computer for that exact command.' },
  ];

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-3 gap-2">
        {MODES.map((m) => (
          <button
            key={m.id}
            type="button"
            onClick={() => h.mode !== m.id && void setMode.run(m.id)}
            className={cx('flex flex-col justify-start rounded-lg border p-3 text-left transition', h.mode === m.id ? 'border-accent bg-accent/10' : 'border-line hover:bg-sunken')}
            aria-pressed={h.mode === m.id}
          >
            <span className="block text-sm font-medium">{m.title}</span>
            <span className="mt-0.5 block text-xs text-muted">{m.text}</span>
          </button>
        ))}
      </div>
      <ErrorNote error={setMode.error} />

      {h.mode === 'restricted' ? (
        <div className="space-y-2 rounded-lg border border-line p-3">
          <Field
            label="Allowed commands, one per line"
            hint="Full path and exact arguments, for example: /usr/bin/systemctl restart nginx. No wildcards: an agent can ask only for these, run as root."
          >
            <textarea value={actions} onChange={(e) => setActions(e.target.value)} rows={5} spellCheck={false} className="w-full rounded-lg border border-line bg-panel p-2 font-mono text-xs" />
          </Field>
          <ErrorNote error={saveActions.error} />
          <Button onClick={() => void saveActions.run()} busy={saveActions.busy}>
            Save the list
          </Button>
        </div>
      ) : null}

      {h.mode === 'remote' ? (
        <div className="space-y-2 rounded-lg border border-line p-3">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Server identifier in permits" hint="Must match the gate's configuration on the server.">
              <Input value={audience} onChange={(e) => setAudience(e.target.value)} />
            </Field>
            <Field label="Gate program on the server">
              <Input value={gatePath} onChange={(e) => setGatePath(e.target.value)} />
            </Field>
          </div>
          <ErrorNote error={saveRemote.error} />
          <Button onClick={() => void saveRemote.run()} busy={saveRemote.busy}>
            Save
          </Button>
        </div>
      ) : null}

      {h.mode !== 'password' && (h.mode === 'restricted' ? (h.restrictedActions?.length ?? 0) > 0 : h.remote !== null) ? <ServerSetup key={`${h.id}:${h.mode}`} h={h} onChange={onChange} /> : null}
    </div>
  );
}

// ---------------------------------------------------------------- host card

function HostCard({ h, state, onChange }: { h: AdminHost; state: AppState; onChange: () => void }) {
  const [open, setOpen] = useState(false);
  const [reverify, setReverify] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const r = readiness(h);
  const update = useAction(async (patch: Record<string, unknown>) => {
    await call('hosts.update', { id: h.id, patch });
    onChange();
  });
  const probe = useAction(async () => {
    await call('hosts.probe', { id: h.id });
    onChange();
  });
  const remove = useAction(async () => {
    await call('hosts.delete', { id: h.id });
    onChange();
  });

  return (
    <Card tone={r.tone === 'danger' ? 'danger' : undefined}>
      <button type="button" onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-5 py-3.5 text-left" aria-expanded={open}>
        <span className="text-base font-semibold tracking-tight">{h.alias}</span>
        <EnvBadge env={h.environment} />
        {h.mode !== 'password' ? <Badge>{h.mode === 'restricted' ? 'restricted' : 'remote'}</Badge> : null}
        {h.arx ? (
          <Badge tone="accent" title="Kept in step with a server item in Arx">
            Arx
          </Badge>
        ) : null}
        {h.kind === 'local' ? <Badge tone="accent">this computer</Badge> : null}
        <span className="selectable min-w-0 flex-1 truncate font-mono text-xs text-muted">{h.kind === 'local' ? `${h.sshUser}@${h.hostname}` : `${h.sshUser}@${h.hostname}:${h.port}`}</span>
        <Badge tone={r.tone}>{r.text}</Badge>
        <span className="text-muted">{open ? '▾' : '▸'}</span>
      </button>

      {open ? (
        <div className="space-y-5 border-t border-line px-5 py-4">
          {h.arx?.missing ? <Note tone="warn">This server was removed from Arx, so Sufox disabled it. Restore the item in Arx to use it again, or remove the server here.</Note> : null}
          {!h.verifiedAt && h.bound !== false && h.kind === 'ssh' ? (
            <Note tone="warn">
              {h.arx ? 'Added from Arx. ' : ''}Sufox does not connect to this server until you compare its host key fingerprint with a source you trust.
              <div className="mt-2">
                <Button variant="primary" onClick={() => setReverify(true)}>
                  Compare the fingerprint
                </Button>
              </div>
            </Note>
          ) : null}
          {h.bound === false ? (
            <Note tone="danger">
              The stored settings of this server no longer match what you verified: something changed them outside Sufox. Requests are refused until you verify the server again.
              <div className="mt-2">
                <Button onClick={() => setReverify(true)}>Verify again</Button>
              </div>
            </Note>
          ) : null}

          <section>
            <h3 className="mb-2 text-sm font-semibold">{h.kind === 'local' ? 'This computer' : 'Identity'}</h3>
            {h.kind === 'local' ? (
              <p className="text-xs text-muted">Commands run here as {h.sshUser}, without SSH. sudo gets the password straight from Sufox; no other program of yours sees it.</p>
            ) : (
              <div className="selectable space-y-1 text-xs">
                {h.hostKeys.map((k) => (
                  <p key={k.fingerprint} className="font-mono">
                    <span className="text-muted">{k.type}</span> {k.fingerprint}
                  </p>
                ))}
                <p className="text-muted">
                  Verified {h.verifiedAt ? new Date(h.verifiedAt).toLocaleString() : 'never'} · SSH keys: {h.identityFiles.length > 0 ? h.identityFiles.join(', ') : 'from your SSH agent'}
                  {h.sourceAlias ? ` · imported from “${h.sourceAlias}”` : ''}
                </p>
              </div>
            )}
            <div className="mt-2 flex gap-2">
              {h.kind === 'ssh' ? <Button onClick={() => setReverify(true)}>Verify again</Button> : null}
              <Button onClick={() => void probe.run()} busy={probe.busy}>
                {h.kind === 'local' ? 'Check sudo here' : 'Check the server'}
              </Button>
            </div>
            <ErrorNote error={probe.error} />
            {h.probe ? (
              <div className="mt-2 space-y-1 text-xs">
                <p className="text-muted">
                  {h.probe.os ?? 'unknown system'} · {h.probe.sudoVersion ? `sudo ${h.probe.sudoVersion.replace(/^sudo version\s*/i, '')}` : 'sudo not found'} · checked{' '}
                  {new Date(h.probe.probedAt).toLocaleString()}
                </p>
                {h.probe.problems.map((p) => (
                  <p key={p} className="text-danger">
                    ✕ {p}
                  </p>
                ))}
                {h.probe.warnings.map((p) => (
                  <p key={p} className="text-warn">
                    ! {p}
                  </p>
                ))}
              </div>
            ) : null}
          </section>

          {h.kind === 'ssh' ? (
            <section>
              <h3 className="mb-2 text-sm font-semibold">How Sufox gets root</h3>
              <ModePanel h={h} onChange={onChange} />
            </section>
          ) : null}

          {h.mode === 'password' ? (
            <section>
              <h3 className="mb-2 text-sm font-semibold">sudo password</h3>
              <CredentialPanel h={h} state={state} onChange={onChange} />
            </section>
          ) : null}

          <section>
            <h3 className="mb-2 text-sm font-semibold">Rules</h3>
            <div className="grid grid-cols-2 gap-x-6 gap-y-2">
              <Field label="Environment">
                <Select value={h.environment} onChange={(e) => void update.run({ environment: e.target.value })}>
                  {ENVS.map((x) => (
                    <option key={x} value={x}>
                      {x}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Commands without sudo" hint="They run as the SSH user. “Ask me” is the safe choice.">
                <Select value={h.execPolicy} onChange={(e) => void update.run({ execPolicy: e.target.value })}>
                  <option value="approve">Ask me every time</option>
                  <option value="allow">Run without asking</option>
                  <option value="deny">Refuse</option>
                </Select>
              </Field>
              <Toggle
                checked={h.allowInterpreters}
                onChange={(v) => void update.run({ allowInterpreters: v })}
                label="Allow shells and interpreters"
                hint="bash -c, python -c and similar can do anything; the command you see says little. Off unless you need it."
              />
              <Toggle checked={h.enabled} onChange={(v) => void update.run({ enabled: v })} label="Enabled" hint="When off, every request for this server is refused." />
            </div>
            <ErrorNote error={update.error} />
          </section>

          <div className="flex justify-end border-t border-line pt-3">
            {confirmDelete ? (
              <div className="flex items-center gap-2 text-sm">
                <span>
                  Remove {h.alias} and its stored password?{h.arx && !h.arx.missing ? ' It will not be added from Arx again unless you bring it back on this page.' : ''}
                </span>
                <Button onClick={() => setConfirmDelete(false)}>Keep</Button>
                <Button variant="danger" busy={remove.busy} onClick={() => void remove.run()}>
                  Remove
                </Button>
              </div>
            ) : (
              <Button variant="ghost" onClick={() => setConfirmDelete(true)}>
                Remove this server…
              </Button>
            )}
          </div>
          <ErrorNote error={remove.error} />
        </div>
      ) : null}
      {reverify ? <AddServer reverify={h} onClose={() => setReverify(false)} onAdded={onChange} /> : null}
    </Card>
  );
}

function ArxSyncPanel({ state, tick, onChange }: { state: AppState; tick: number; onChange: () => void }) {
  const arx = state.vaults.find((v) => v.id === 'arx');
  const [view, setView] = useState<ArxSyncView | null>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: `tick` changes when the broker reports a change
  useEffect(() => {
    if (arx?.configured) void call<ArxSyncView>('vaults.arxSyncStatus').then(setView, () => setView(null));
  }, [arx?.configured, arx?.locked, tick]);
  const sync = useAction(async () => {
    setView(await call<ArxSyncView>('vaults.arxSync'));
    onChange();
  });
  const restore = useAction(async (itemId: string) => {
    setView(await call<ArxSyncView>('vaults.arxRestore', { itemId }));
    onChange();
  });
  if (!arx?.configured || !view) return null;
  const toneOrder = { danger: 0, warn: 1, info: 2 } as const;
  const notes = [...view.notes].sort((a, b) => toneOrder[a.tone] - toneOrder[b.tone]);
  return (
    <Card className="mb-4">
      <div className="flex flex-wrap items-center gap-3 px-5 py-3">
        <span className="text-sm font-medium">Servers from Arx</span>
        {!view.enabled ? (
          <span className="text-xs text-muted">Off. Turn it on in Settings, under Arx.</span>
        ) : !view.ready ? (
          <span className="text-xs text-muted">Arx is locked. Sign in to Arx in Settings and Sufox picks up your servers from there.</span>
        ) : (
          <span className="text-xs text-muted">
            {view.servers} in Arx · {view.running ? 'syncing…' : view.at ? `synced ${new Date(view.at).toLocaleTimeString()}` : 'not synced yet'} · every minute while Arx is unlocked
          </span>
        )}
        <span className="flex-1" />
        {view.enabled && view.ready ? (
          <Button onClick={() => void sync.run()} busy={sync.busy || view.running}>
            Sync now
          </Button>
        ) : null}
      </div>
      {view.error || notes.length > 0 || view.ignored.length > 0 || sync.error || restore.error ? (
        <div className="space-y-2 border-t border-line px-5 py-3 text-xs">
          {view.error && view.enabled ? <p className="text-danger">The last sync failed: {view.error}</p> : null}
          <ErrorNote error={sync.error ?? restore.error} />
          {notes.map((n) => (
            <p key={n.itemId + n.text} className={n.tone === 'danger' ? 'text-danger' : n.tone === 'warn' ? 'text-warn' : 'text-muted'}>
              <span className="font-medium">{visible(n.name)}</span>: {n.text}
            </p>
          ))}
          {view.ignored.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <span className="text-muted">Removed here, not added again:</span>
              {view.ignored.map((x) => (
                <Button key={x.itemId} variant="ghost" onClick={() => void restore.run(x.itemId)} title="Add this server from Arx again">
                  {visible(x.name)} ↺
                </Button>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}

export function ServersView({ state, tick }: { state: AppState; tick: number }) {
  const [hosts, setHosts] = useState<AdminHost[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const reload = useCallback(async () => {
    try {
      setHosts(await call<AdminHost[]>('hosts.list'));
      setError(null);
    } catch (e) {
      setError(e);
    }
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: `tick` changes when the broker reports a change
  useEffect(() => {
    void reload();
  }, [reload, tick]);

  return (
    <div>
      <PageHeader
        title="Servers"
        subtitle="Agents can ask only for servers listed here, and only by name."
        actions={
          <Button variant="primary" onClick={() => setAdding(true)}>
            Add a server
          </Button>
        }
      />
      <ErrorNote error={error} />
      <ArxSyncPanel state={state} tick={tick} onChange={() => void reload()} />
      {hosts?.length === 0 ? (
        <Empty title="No servers yet">Add a server from your SSH config, check its fingerprint and give Sufox the sudo password. After that your agents can ask to run commands there.</Empty>
      ) : (
        <div className="space-y-3">
          {hosts?.map((h) => (
            <HostCard key={h.id} h={h} state={state} onChange={() => void reload()} />
          ))}
        </div>
      )}
      {adding ? <AddServer onClose={() => setAdding(false)} onAdded={() => void reload()} /> : null}
    </div>
  );
}
