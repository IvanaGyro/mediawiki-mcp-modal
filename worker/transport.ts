import { AsyncLocalStorage } from "node:async_hooks";

const scopes = new AsyncLocalStorage<{ wiki: Set<string>; cdn: Set<string> }>();

export function withAllowedOrigins<T>(
  wiki: Set<string>, cdn: Set<string>, run: () => T,
): T {
  return scopes.run({ wiki, cdn }, run);
}

export function allowedOutbound(input: string | URL, method: string): "wiki" | "cdn" {
  const url = new URL(input);
  const allowed = scopes.getStore();
  if (url.protocol !== "https:" || url.username || url.password || !allowed) {
    throw new Error("Refusing an unconfigured outbound URL");
  }
  if (allowed.wiki.has(url.origin)) return "wiki";
  if (method === "GET" && allowed.cdn.has(url.origin)) return "cdn";
  throw new Error("Refusing an unconfigured outbound origin");
}

export function wikiFetch(input: string | URL, init: RequestInit): Promise<Response> {
  const target = allowedOutbound(input, init.method ?? "GET");
  const headers = new Headers(init.headers);
  if (target === "cdn") {
    for (const name of ["Authorization", "Cookie", "Cookie2", "Proxy-Authorization"]) headers.delete(name);
  }
  return fetch(input, { ...init, headers, redirect: "manual" });
}
