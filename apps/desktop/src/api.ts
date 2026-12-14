/**
 * The page's only door to the broker: the Rust command `admin_call`, which forwards a fixed list of
 * methods over the admin channel. There is no HTTP or browser path to it, in development either.
 */
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export interface ApiError {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export function isApiError(e: unknown): e is ApiError {
  return typeof e === 'object' && e !== null && typeof (e as ApiError).code === 'string' && typeof (e as ApiError).message === 'string';
}

export function errorText(e: unknown): string {
  if (isApiError(e)) return e.message;
  return 'Something went wrong in the desktop app.';
}

export async function call<T = unknown>(method: string, params?: unknown): Promise<T> {
  return invoke<T>('admin_call', { method, params: params ?? null });
}

export type BrokerEvent = { event: string; data: unknown };

export function onEvent(fn: (e: BrokerEvent) => void): () => void {
  let stop: (() => void) | null = null;
  let cancelled = false;
  void listen<BrokerEvent>('sufox-event', (e) => fn(e.payload)).then((un) => {
    if (cancelled) un();
    else stop = un;
  });
  return () => {
    cancelled = true;
    stop?.();
  };
}

export async function initialView(): Promise<{ view: string; host: string | null } | null> {
  return invoke<{ view: string; host: string | null } | null>('initial_view');
}
