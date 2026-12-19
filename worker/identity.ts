import { createHash, timingSafeEqual } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";
import type { Bindings } from "./config.ts";

const keys = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

export type Identity =
  | { kind: "github"; id: string; token: string }
  | { kind: "cloudflare"; id: string; email: string; expiresAt: number }
  | { kind: "passphrase"; id: string; credentialVersion: string };

export class IdentityError extends Error {
  constructor(readonly status: number) {
    super("Identity verification failed");
  }
}

export function bytesEqual(value: string, expected: string): boolean {
  const hash = (text: string) => createHash("sha256").update(text).digest();
  return timingSafeEqual(hash(value), hash(expected));
}

export function credentialVersion(passphrase: string): string {
  return createHash("sha256").update("mcp-passphrase-version\0").update(passphrase).digest("hex");
}

export async function githubUser(token: string, env: Bindings): Promise<string> {
  const response = await fetch("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "mediawiki-mcp-worker",
    },
    redirect: "manual",
    signal: AbortSignal.timeout(8_000),
  }).catch(() => { throw new IdentityError(503); });
  if (response.status === 401) throw new IdentityError(401);
  if (!response.ok) throw new IdentityError(503);
  const data = await response.json<{ id?: number }>();
  const id = Number.isSafeInteger(data.id) ? String(data.id) : "";
  if (!id || id !== env.MCP_GITHUB_ALLOWED_USER_ID) throw new IdentityError(403);
  return id;
}

export async function githubCallback(code: string, verifier: string, redirect: string, env: Bindings): Promise<Identity> {
  const response = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: env.GITHUB_CLIENT_ID!,
      client_secret: env.GITHUB_CLIENT_SECRET!,
      code,
      code_verifier: verifier,
      redirect_uri: redirect,
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(8_000),
  }).catch(() => { throw new IdentityError(503); });
  if (!response.ok) throw new IdentityError(503);
  const data = await response.json<{ access_token?: string }>();
  if (!data.access_token) throw new IdentityError(403);
  return { kind: "github", token: data.access_token, id: await githubUser(data.access_token, env) };
}

export async function accessIdentity(request: Request, env: Bindings): Promise<Identity> {
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) throw new IdentityError(403);
  const issuer = env.CLOUDFLARE_ACCESS_TEAM_DOMAIN!;
  let jwks = keys.get(issuer);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL("/cdn-cgi/access/certs", issuer));
    keys.set(issuer, jwks);
  }
  try {
    const { payload } = await jwtVerify(token, jwks, {
      algorithms: ["RS256"],
      issuer,
      audience: env.CLOUDFLARE_ACCESS_AUD,
      requiredClaims: ["iss", "aud", "exp", "sub", "email"],
    });
    if (typeof payload.email !== "string" || !payload.sub || !payload.exp ||
        payload.email.toLowerCase() !== env.CLOUDFLARE_ACCESS_ALLOWED_EMAIL!.toLowerCase()) {
      throw new IdentityError(403);
    }
    return { kind: "cloudflare", id: payload.sub, email: payload.email, expiresAt: payload.exp };
  } catch {
    throw new IdentityError(403);
  }
}

export async function authorizeIdentity(value: unknown, env: Bindings): Promise<void> {
  const identity = value as Partial<Identity> | undefined;
  if (identity?.kind === "github" && env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET &&
      identity.id === env.MCP_GITHUB_ALLOWED_USER_ID && typeof identity.token === "string") {
    await githubUser(identity.token, env);
    return;
  }
  if (identity?.kind === "cloudflare" && env.CLOUDFLARE_ACCESS_AUD && env.CLOUDFLARE_ACCESS_TEAM_DOMAIN &&
      env.CLOUDFLARE_ACCESS_ALLOWED_EMAIL && typeof identity.email === "string" &&
      identity.email.toLowerCase() === env.CLOUDFLARE_ACCESS_ALLOWED_EMAIL.toLowerCase() &&
      typeof identity.expiresAt === "number" && identity.expiresAt > Date.now() / 1_000) return;
  if (identity?.kind === "passphrase" && env.MCP_AUTH_PASSPHRASE &&
      typeof identity.credentialVersion === "string" &&
      bytesEqual(identity.credentialVersion, credentialVersion(env.MCP_AUTH_PASSPHRASE))) return;
  throw new IdentityError(401);
}
