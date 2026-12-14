import { useEffect, useState } from 'react';
import { call } from '../api.ts';
import type { AppState, DoctorReport, Environment, Settings, VaultStatus } from '../types.ts';
import { Badge, Button, Card, Code, ErrorNote, Field, Input, Note, PageHeader, Select, Toggle, useAction } from '../ui.tsx';

function Section({ title, children, hint }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <Card className="mb-4">
      <header className="border-b border-line px-5 py-3">
        <h2 className="text-sm font-semibold">{title}</h2>
        {hint ? <p className="mt-0.5 text-xs text-muted">{hint}</p> : null}
      </header>
      <div className="space-y-3 px-5 py-4">{children}</div>
    </Card>
  );
}

function VaultRow({ v, managed, children }: { v: VaultStatus; managed: boolean; children?: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-line p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium">{v.label}</span>
        {!v.available ? <Badge tone="danger">unavailable</Badge> : !v.configured ? <Badge>not set up</Badge> : v.locked ? <Badge tone="warn">locked</Badge> : <Badge tone="ok">open</Badge>}
        {managed ? (
          <Badge tone="accent" title="Sufox keeps its own secrets here: server bindings and the signing key for Sufox Remote">
            used by Sufox itself
          </Badge>
        ) : null}
      </div>
      <p className="mt-1 text-xs text-muted">{v.protection}</p>
      {v.detail ? <p className="selectable mt-1 text-xs text-muted">{v.detail}</p> : null}
      {children ? <div className="mt-3 space-y-2">{children}</div> : null}
    </div>
  );
}

const ENVS: Environment[] = ['development', 'staging', 'production', 'other'];

function ArxSync({ state, refresh }: { state: AppState; refresh: () => void }) {
  const s = state.settings.arxSync;
  const [keyFile, setKeyFile] = useState(s.identityFile ?? '');
  const save = useAction(async (patch: Partial<Settings['arxSync']>) => {
    await call('vaults.arxSyncSettings', { patch });
    refresh();
  });
  return (
    <div className="space-y-2 border-t border-line pt-3">
      <Toggle
        checked={s.enabled}
        onChange={(v) => void save.run({ enabled: v })}
        label="Keep servers in step with Arx"
        hint="While Arx is unlocked, every server item there becomes a server here, with its sudo password linked. A new address or account in Arx is applied; a server removed from Arx is disabled. A server is used only after you compare its fingerprint, unless its Arx item has a “host key” field with the server's public key or fingerprint."
      />
      {s.enabled ? (
        <div className="grid grid-cols-[1fr_2fr_auto] items-end gap-3">
          <Field label="Environment of new servers" hint="When the item has no “environment” field.">
            <Select value={s.environment} onChange={(e) => void save.run({ environment: e.target.value as Environment })}>
              {ENVS.map((x) => (
                <option key={x} value={x}>
                  {x}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Private key file to log in with" hint="An absolute path. Empty: your SSH agent and default keys.">
            <Input value={keyFile} onChange={(e) => setKeyFile(e.target.value)} placeholder="/home/you/.ssh/id_ed25519" />
          </Field>
          <Button onClick={() => void save.run({ identityFile: keyFile.trim() || null })} busy={save.busy} disabled={(s.identityFile ?? '') === keyFile.trim()}>
            Save
          </Button>
        </div>
      ) : null}
      <ErrorNote error={save.error} />
    </div>
  );
}

function Vaults({ state, refresh }: { state: AppState; refresh: () => void }) {
  const keychain = state.vaults.find((v) => v.id === 'keychain');
  const file = state.vaults.find((v) => v.id === 'file');
  const arx = state.vaults.find((v) => v.id === 'arx');
  const [pass, setPass] = useState('');
  const [pass2, setPass2] = useState('');
  const [arxUrl, setArxUrl] = useState(state.settings.arx?.serverUrl ?? '');
  const [arxEmail, setArxEmail] = useState(state.settings.arx?.email ?? '');
  const [master, setMaster] = useState('');
  const [totp, setTotp] = useState('');

  const done = () => {
    setPass('');
    setPass2('');
    setMaster('');
    setTotp('');
    refresh();
  };
  const fileInit = useAction(async () => {
    await call('vaults.fileInit', { passphrase: pass });
    done();
  });
  const fileUnlock = useAction(async () => {
    await call('vaults.fileUnlock', { passphrase: pass });
    done();
  });
  const lock = useAction(async (id: string) => {
    await call('vaults.lock', { id });
    done();
  });
  const setManaged = useAction(async (target: 'keychain' | 'file') => {
    await call('vaults.setManaged', { target });
    done();
  });
  const arxConfigure = useAction(async (clear: boolean) => {
    await call('vaults.arxConfigure', { config: clear ? null : { serverUrl: arxUrl.trim(), email: arxEmail.trim() } });
    done();
  });
  const arxLogin = useAction(async () => {
    await call('vaults.arxLogin', { masterPassword: master, ...(totp ? { totp } : {}) });
    done();
  });

  return (
    <Section title="Secret storage" hint="Where sudo passwords live. Sufox never writes them to its own files in readable form and never falls back to a weaker place.">
      {keychain ? (
        <VaultRow v={keychain} managed={state.settings.managedVault === 'keychain'}>
          {state.settings.managedVault !== 'keychain' && keychain.available ? (
            <Button onClick={() => void setManaged.run('keychain')} busy={setManaged.busy}>
              Keep Sufox's own secrets here
            </Button>
          ) : null}
        </VaultRow>
      ) : null}

      {file ? (
        <VaultRow v={file} managed={state.settings.managedVault === 'file'}>
          {!file.configured ? (
            <>
              <div className="grid grid-cols-2 gap-3">
                <Field label="New passphrase" hint="At least 12 characters. It cannot be recovered.">
                  <Input type="password" value={pass} onChange={(e) => setPass(e.target.value)} />
                </Field>
                <Field label="Repeat it">
                  <Input type="password" value={pass2} onChange={(e) => setPass2(e.target.value)} />
                </Field>
              </div>
              <Button onClick={() => void fileInit.run()} busy={fileInit.busy} disabled={pass.length < 12 || pass !== pass2}>
                Create the encrypted vault
              </Button>
            </>
          ) : file.locked ? (
            <div className="grid grid-cols-[1fr_auto] items-end gap-3">
              <Field label="Passphrase">
                <Input type="password" value={pass} onChange={(e) => setPass(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && pass && void fileUnlock.run()} />
              </Field>
              <Button variant="primary" onClick={() => void fileUnlock.run()} busy={fileUnlock.busy} disabled={!pass}>
                Unlock
              </Button>
            </div>
          ) : (
            <div className="flex gap-2">
              <Button onClick={() => void lock.run('file')} busy={lock.busy}>
                Lock now
              </Button>
              {state.settings.managedVault !== 'file' ? (
                <Button onClick={() => void setManaged.run('file')} busy={setManaged.busy}>
                  Keep Sufox's own secrets here
                </Button>
              ) : null}
            </div>
          )}
          <ErrorNote error={fileInit.error ?? fileUnlock.error} />
        </VaultRow>
      ) : null}

      {arx ? (
        <VaultRow v={arx} managed={false}>
          {!arx.configured ? (
            <>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Arx server address">
                  <Input value={arxUrl} onChange={(e) => setArxUrl(e.target.value)} placeholder="https://arx.example.com" />
                </Field>
                <Field label="Account email">
                  <Input value={arxEmail} onChange={(e) => setArxEmail(e.target.value)} placeholder="you@example.com" />
                </Field>
              </div>
              <Button onClick={() => void arxConfigure.run(false)} busy={arxConfigure.busy} disabled={!arxUrl || !arxEmail}>
                Connect Arx
              </Button>
            </>
          ) : arx.locked ? (
            <>
              <div className="grid grid-cols-[2fr_1fr_auto] items-end gap-3">
                <Field label="Arx master password" hint="Used once to open your vault in Sufox's memory. It is not stored.">
                  <Input type="password" value={master} onChange={(e) => setMaster(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && master && void arxLogin.run()} />
                </Field>
                <Field label="2FA code (if enabled)">
                  <Input value={totp} onChange={(e) => setTotp(e.target.value.replace(/\D/g, ''))} inputMode="numeric" />
                </Field>
                <Button variant="primary" onClick={() => void arxLogin.run()} busy={arxLogin.busy} disabled={!master}>
                  Sign in
                </Button>
              </div>
              <Button variant="ghost" onClick={() => void arxConfigure.run(true)} busy={arxConfigure.busy}>
                Disconnect Arx
              </Button>
            </>
          ) : (
            <div className="flex gap-2">
              <Button onClick={() => void lock.run('arx')} busy={lock.busy}>
                Lock now
              </Button>
              <Button variant="ghost" onClick={() => void arxConfigure.run(true)} busy={arxConfigure.busy}>
                Disconnect Arx
              </Button>
            </div>
          )}
          <ErrorNote error={arxConfigure.error ?? arxLogin.error} />
          {arx.configured ? <ArxSync state={state} refresh={refresh} /> : null}
        </VaultRow>
      ) : null}
      <ErrorNote error={lock.error ?? setManaged.error} />
    </Section>
  );
}

const ENV_LABEL: Record<Environment, string> = { development: 'Development servers', staging: 'Staging servers', production: 'Production servers', other: 'Other servers' };

function Approval({ settings, refresh }: { settings: Settings; refresh: () => void }) {
  const [approval, setApproval] = useState(String(settings.approvalTimeoutSec));
  const [command, setCommand] = useState(String(settings.commandTimeoutSec));
  const [retention, setRetention] = useState(String(settings.auditRetentionDays));
  const [autoLock, setAutoLock] = useState(String(settings.fileVaultAutoLockMinutes));
  const update = useAction(async (patch: Record<string, unknown>) => {
    await call('settings.update', { patch });
    refresh();
  });
  const number = (label: string, hint: string, value: string, set: (v: string) => void, key: string, current: number) => (
    <Field label={label} hint={hint}>
      <Input
        value={value}
        inputMode="numeric"
        onChange={(e) => set(e.target.value.replace(/\D/g, ''))}
        onBlur={() => {
          if (value && Number(value) !== current) void update.run({ [key]: Number(value) });
        }}
      />
    </Field>
  );
  return (
    <Section title="Approval">
      <Field
        label="Confirm with the system (password or fingerprint)"
        hint="The system dialog is the one step another program running as you cannot press for you. It needs the Sufox polkit rule to be installed; without it, approvals that require it are refused."
      >
        <Select value={settings.osAuth} onChange={(e) => void update.run({ osAuth: e.target.value })}>
          <option value="never">Never</option>
          <option value="critical">For critical-risk commands</option>
          <option value="production">For production servers and critical-risk commands</option>
          <option value="always">For every approval</option>
        </Select>
      </Field>
      <div>
        <p className="mb-1 text-xs font-medium text-muted">Allow “run without asking” permissions on</p>
        {(Object.keys(ENV_LABEL) as Environment[]).map((env) => (
          <Toggle
            key={env}
            checked={settings.permissions[env]}
            onChange={(v) => void update.run({ permissions: { [env]: v } })}
            label={ENV_LABEL[env]}
            {...(env === 'production' ? { hint: 'Off by default: every command on production asks you.' } : {})}
          />
        ))}
      </div>
      <div className="grid grid-cols-2 gap-3">
        {number('Time to decide, seconds', '30–3600. A request nobody answered is refused.', approval, setApproval, 'approvalTimeoutSec', settings.approvalTimeoutSec)}
        {number('Default command time limit, seconds', '5–3600. An agent may ask for less or more per command.', command, setCommand, 'commandTimeoutSec', settings.commandTimeoutSec)}
        {number('Keep the activity log, days', 'Older records are removed.', retention, setRetention, 'auditRetentionDays', settings.auditRetentionDays)}
        {number('Lock the encrypted vault after, minutes', '0 keeps it open until you lock it.', autoLock, setAutoLock, 'fileVaultAutoLockMinutes', settings.fileVaultAutoLockMinutes)}
      </div>
      <Toggle
        checked={settings.notifications}
        onChange={(v) => void update.run({ notifications: v })}
        label="Desktop notification for a new request"
        hint="It names the server only, never the command."
      />
      <ErrorNote error={update.error} />
    </Section>
  );
}

const MARK: Record<string, { text: string; tone: 'ok' | 'warn' | 'danger' | 'neutral' }> = {
  ok: { text: 'ok', tone: 'ok' },
  warn: { text: 'attention', tone: 'warn' },
  fail: { text: 'problem', tone: 'danger' },
  info: { text: 'info', tone: 'neutral' },
};

function Health() {
  const [report, setReport] = useState<DoctorReport | null>(null);
  const run = useAction(async () => setReport(await call<DoctorReport>('doctor.run')));
  // biome-ignore lint/correctness/useExhaustiveDependencies: run once when the page opens
  useEffect(() => {
    void run.run();
  }, []);
  return (
    <Section title="Health check" hint="The same checks as `sufox doctor`.">
      <ErrorNote error={run.error} />
      {report ? (
        <ul className="space-y-1.5">
          {report.items.map((i) => (
            <li key={i.id} className="flex items-start gap-3 text-sm">
              <span className="w-20 shrink-0">
                <Badge tone={MARK[i.status]?.tone ?? 'neutral'}>{MARK[i.status]?.text ?? i.status}</Badge>
              </span>
              <span>
                <span className="font-medium">{i.title}</span>
                <span className="selectable block text-xs text-muted">{i.detail}</span>
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-muted">Checking…</p>
      )}
      <Button onClick={() => void run.run()} busy={run.busy}>
        Check again
      </Button>
    </Section>
  );
}

function RemoteKey() {
  const [key, setKey] = useState<{ keyId: string; publicKey: string } | null>(null);
  const load = useAction(async () => setKey(await call('remote.publicKey')));
  return (
    <Section title="Sufox Remote" hint="The key servers use to recognise permits signed by this computer. The private half never leaves your secret storage.">
      {key ? <Code>{`key id  ${key.keyId}\npublic  ${key.publicKey}`}</Code> : null}
      <ErrorNote error={load.error} />
      <Button onClick={() => void load.run()} busy={load.busy}>
        {key ? 'Refresh' : 'Show the public key'}
      </Button>
    </Section>
  );
}

export function SettingsView({ state, refresh }: { state: AppState; refresh: () => void }) {
  return (
    <div>
      <PageHeader title="Settings" subtitle={`Sufox ${state.status.version} · ${state.status.platform}`} />
      {state.status.insecureDevMode ? (
        <div className="mb-4">
          <Note tone="danger">Development mode: the admin channel accepts programs by file path. Do not keep real passwords in this instance.</Note>
        </div>
      ) : null}
      <Vaults state={state} refresh={refresh} />
      <Approval settings={state.settings} refresh={refresh} />
      <RemoteKey />
      <Health />
      <Section title="What Sufox cannot protect against">
        <p className="selectable text-sm text-muted">
          Sufox keeps passwords away from agents and makes every privileged command pass through you. It does not make an approved command safe: a command you approve runs with full rights. A program
          that already runs as your user with no sandbox can do what you can do on this computer, including reading your keychain or pressing buttons in your session; the system confirmation above is
          the barrier against that. Details are in docs/security.md.
        </p>
      </Section>
    </div>
  );
}
