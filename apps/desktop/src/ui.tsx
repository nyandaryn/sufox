import { displayArg, visible } from '@sufox/text';
import { type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, useEffect, useState } from 'react';
import { errorText } from './api.ts';
import type { Environment, RiskLevel } from './types.ts';

export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(' ');

type Tone = 'neutral' | 'accent' | 'ok' | 'warn' | 'danger';

const TONE: Record<Tone, string> = {
  neutral: 'bg-sunken text-muted border-line',
  accent: 'bg-accent/15 text-accent border-accent/30',
  ok: 'bg-ok-soft text-ok border-ok/30',
  warn: 'bg-warn-soft text-warn border-warn/30',
  danger: 'bg-danger-soft text-danger border-danger/30',
};

export function Badge({ tone = 'neutral', children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={cx('inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium uppercase tracking-wide whitespace-nowrap', TONE[tone])}>
      {children}
    </span>
  );
}

export const ENV_TONE: Record<Environment, Tone> = { production: 'danger', staging: 'warn', development: 'ok', other: 'neutral' };
export const RISK_TONE: Record<RiskLevel, Tone> = { low: 'ok', medium: 'warn', high: 'danger', critical: 'danger' };

export function EnvBadge({ env }: { env: Environment }) {
  return <Badge tone={ENV_TONE[env]}>{env}</Badge>;
}

type Variant = 'primary' | 'secondary' | 'danger' | 'ghost';
const VARIANT: Record<Variant, string> = {
  primary: 'bg-accent text-accent-ink hover:brightness-110 border-transparent',
  secondary: 'bg-panel hover:bg-sunken border-line',
  danger: 'bg-danger text-white hover:brightness-110 border-transparent',
  ghost: 'bg-transparent hover:bg-sunken border-transparent text-muted hover:text-ink',
};

export function Button({ variant = 'secondary', busy, className, children, disabled, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; busy?: boolean }) {
  return (
    <button
      type="button"
      {...rest}
      disabled={disabled || busy}
      className={cx(
        'inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-50',
        VARIANT[variant],
        className,
      )}
    >
      {busy ? <span className="inline-block h-3 w-3 animate-spin rounded-full border-2 border-current border-t-transparent" /> : null}
      {children}
    </button>
  );
}

export function Card({ children, className, tone }: { children: ReactNode; className?: string; tone?: 'danger' | 'warn' | 'accent' }) {
  const border = tone === 'danger' ? 'border-danger/50' : tone === 'warn' ? 'border-warn/50' : tone === 'accent' ? 'border-accent/60' : 'border-line';
  return <section className={cx('rounded-xl border bg-panel shadow-sm', border, className)}>{children}</section>;
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    // biome-ignore lint/a11y/noLabelWithoutControl: the control is passed in as `children`
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-muted">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-xs text-muted">{hint}</span> : null}
    </label>
  );
}

const INPUT = 'w-full rounded-lg border border-line bg-panel px-2.5 py-1.5 text-sm placeholder:text-muted/70 disabled:opacity-50';

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input autoComplete="off" autoCorrect="off" autoCapitalize="off" spellCheck={false} {...rest} className={cx(INPUT, className)} />;
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select {...rest} className={cx(INPUT, 'pr-7', className)}>
      {children}
    </select>
  );
}

export function Toggle({ checked, onChange, label, hint, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string; disabled?: boolean }) {
  return (
    <label className={cx('flex items-start gap-3 py-1.5', disabled && 'opacity-50')}>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={cx('relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition', checked ? 'border-accent bg-accent' : 'border-line bg-sunken')}
      >
        <span className={cx('absolute top-0.5 h-3.5 w-3.5 rounded-full bg-white shadow transition-all', checked ? 'left-[18px]' : 'left-0.5')} />
      </button>
      <span>
        <span className="block text-sm">{label}</span>
        {hint ? <span className="block text-xs text-muted">{hint}</span> : null}
      </span>
    </label>
  );
}

/** A command exactly as it will run: one chip per argument, invisible characters spelled out. */
export function Argv({ argv, sudo, runAs }: { argv: string[]; sudo?: boolean; runAs?: string | null }) {
  return (
    <div className="selectable flex flex-wrap items-center gap-1.5 rounded-lg bg-code p-3 font-mono text-[13px] leading-6 text-code-ink">
      {sudo ? <span className="rounded bg-accent px-1.5 font-semibold text-accent-ink">sudo{runAs && runAs !== 'root' ? ` -u ${visible(runAs)}` : ''}</span> : null}
      {argv.map((a, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: arguments are positional and may repeat
        <span key={i} className={cx('rounded px-1.5 break-all', i === 0 ? 'bg-white/15 font-semibold' : 'bg-white/8')} title={`argument ${i}`}>
          {displayArg(a)}
        </span>
      ))}
    </div>
  );
}

export function Code({ children, className }: { children: string; className?: string }) {
  return <pre className={cx('selectable overflow-auto rounded-lg bg-code p-3 font-mono text-xs leading-5 text-code-ink whitespace-pre-wrap break-all', className)}>{children}</pre>;
}

export function Modal({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    // biome-ignore lint/a11y/noStaticElementInteractions: clicking the backdrop closes the dialog; Escape and the close button do the same
    <div role="presentation" className="fixed inset-0 z-40 flex items-start justify-center overflow-auto bg-black/45 p-8" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label={title} className={cx('w-full rounded-2xl border border-line bg-panel shadow-2xl', wide ? 'max-w-4xl' : 'max-w-xl')}>
        <header className="flex items-center justify-between border-b border-line px-5 py-3">
          <h2 className="text-base font-semibold">{title}</h2>
          <Button variant="ghost" onClick={onClose} aria-label="Close">
            <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" aria-hidden="true">
              <path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
            </svg>
          </Button>
        </header>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <div role="alert" className="selectable rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-sm text-danger">
      {errorText(error)}
    </div>
  );
}

export function Note({ tone = 'neutral', children }: { tone?: 'neutral' | 'warn' | 'danger' | 'ok'; children: ReactNode }) {
  const cls = tone === 'warn' ? 'border-warn/40 bg-warn-soft' : tone === 'danger' ? 'border-danger/40 bg-danger-soft' : tone === 'ok' ? 'border-ok/40 bg-ok-soft' : 'border-line bg-sunken';
  return <div className={cx('rounded-lg border px-3 py-2 text-sm', cls)}>{children}</div>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line px-6 py-14 text-center">
      <p className="text-base font-medium">{title}</p>
      {children ? <div className="mt-1.5 max-w-md text-sm text-muted">{children}</div> : null}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-5 flex items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle ? <p className="mt-0.5 text-sm text-muted">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </header>
  );
}

export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

export function timeAgo(iso: string, now: number): string {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
}

/** Local time as `2026-12-14 01:36:31`: fixed width, sortable, no locale surprises. */
export function clock(iso: string): string {
  const d = new Date(iso);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function remaining(iso: string, now: number): string {
  const s = Math.max(0, Math.round((Date.parse(iso) - now) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

/** Runs an async action and exposes its busy flag and last error. */
export function useAction<A extends unknown[]>(fn: (...args: A) => Promise<unknown>): { run: (...args: A) => Promise<boolean>; busy: boolean; error: unknown; clear: () => void } {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return {
    busy,
    error,
    clear: () => setError(null),
    run: async (...args: A) => {
      setBusy(true);
      setError(null);
      try {
        await fn(...args);
        return true;
      } catch (e) {
        setError(e);
        return false;
      } finally {
        setBusy(false);
      }
    },
  };
}

export { visible };
