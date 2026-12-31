import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { BootstrapInfo } from "../types";

let sessionToken = "";

function camel(key: string): string {
  return key.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
}

function convertKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(convertKeys);
  if (value && typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [camel(k), v]));
  }
  return value;
}

/** Bootstrap is the only command that does not need the session token. */
export async function bootstrap(): Promise<BootstrapInfo> {
  const info = await invoke<BootstrapInfo>("bootstrap");
  sessionToken = info.token;
  return info;
}

/** Every privileged call goes through here. The token is added by the API layer, never by pages. */
export async function call<T>(command: string, args: Record<string, unknown> = {}): Promise<T> {
  if (!sessionToken) {
    throw new Error("GuardPilot has not finished starting. Reload the window.");
  }
  const payload: Record<string, unknown> = { session: sessionToken };
  for (const [k, v] of Object.entries(args)) {
    // `params` is an opaque action payload that the Rust backend reads with snake_case
    // keys (executable_path, file_path, startup_id, registry_key, ...). Only the outer
    // command argument names are camelCased for Tauri; the action payload stays exact.
    payload[camel(k)] = k === "params" ? v : convertKeys(v);
  }
  try {
    return await invoke<T>(command, payload);
  } catch (error) {
    throw new Error(errorText(error));
  }
}

export function errorText(error: unknown): string {
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  try {
    return JSON.stringify(error);
  } catch {
    return "An unexpected error occurred.";
  }
}

export async function onAppEvent(name: string, handler: (payload: unknown) => void): Promise<UnlistenFn> {
  return listen(name, (event) => handler(event.payload));
}

export function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}
