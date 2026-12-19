import { createHash, randomBytes } from "node:crypto";
import OAuthProvider, { AuthorizationError, authorizationErrorRedirect, type AuthRequest, type OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { identityMethods, publicOrigin, type Bindings } from "./config.ts";
import { accessIdentity, authorizeIdentity, bytesEqual, credentialVersion, githubCallback, IdentityError, type Identity } from "./identity.ts";
import { continuePage, loginPage, responseHeaders } from "./login-page.ts";
import { approvedRedirect, approvedClientId } from "./policy.ts";
import { serveMcp } from "./upstream.ts";

const scope = "wiki";
const loginCookie = "__Host-wiki-login";
const statePattern = /^[a-zA-Z0-9_-]{43}$/;
const loginPaths = new Set(["/authorize", "/auth/select", "/auth/github", "/auth/cloudflare"]);

function failure(status: number): Response {
  return new Response(status === 503 ? "Sign-in temporarily unavailable." : "Sign-in rejected.", {
    status,
    headers: responseHeaders(),
  });
}

function cookie(value: string, age: number): string {
  return `${loginCookie}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${age}`;
}

function browserState(request: Request): string | undefined {
  const key = request.headers.get("Cookie")?.split(";").map((item) => item.trim())
    .find((item) => item.startsWith(`${loginCookie}=`))?.slice(loginCookie.length + 1);
  return key && statePattern.test(key) ? key : undefined;
}

function redirect(location: string, clear = false): Response {
  const headers = new Headers({ ...responseHeaders(), Location: location });
  if (clear) headers.set("Set-Cookie", cookie("", 0));
  return new Response(null, { status: 303, headers });
}

function continueFromForm(location: string, clear = false): Response {
  const headers = new Headers({ ...responseHeaders(), "Content-Type": "text/html; charset=utf-8" });
  if (clear) headers.set("Set-Cookie", cookie("", 0));
  return new Response(continuePage(location), { headers });
}

function loginState(env: Bindings, state: string) {
  return env.LOGIN_STATE.get(env.LOGIN_STATE.idFromName(state));
}

async function finishLogin(
  oauth: OAuthHelpers,
  request: AuthRequest,
  identity: Identity,
  navigate = redirect,
) {
  const { redirectTo } = await oauth.completeAuthorization({
    request,
    userId: encodeURIComponent(`${identity.kind}:${identity.id}`),
    metadata: { method: identity.kind },
    scope: [scope],
    props: identity,
  });
  return navigate(redirectTo, true);
}

async function login(request: Request, env: Bindings & { OAUTH_PROVIDER: OAuthHelpers }): Promise<Response> {
  const url = new URL(request.url);
  if (!loginPaths.has(url.pathname)) return new Response(null, { status: 404 });
  const oauth = env.OAUTH_PROVIDER;
  const origin = publicOrigin(env);
  const methods = identityMethods(env);
  try {
    if (url.pathname === "/authorize" && request.method === "GET") {
      if (!approvedClientId(url.searchParams.get("client_id") ?? "")) return failure(400);
      const parsed = await oauth.parseAuthRequest(request);
      if (!approvedRedirect(parsed.redirectUri)) return failure(400);
      if (!parsed.codeChallenge || parsed.codeChallengeMethod !== "S256" ||
          (parsed.scope.length > 0 && !parsed.scope.includes(scope))) {
        return redirect(authorizationErrorRedirect(parsed, "invalid_request"), true);
      }
      const state = randomBytes(32).toString("base64url");
      await loginState(env, state).start(parsed);
      return new Response(loginPage(state, methods), {
        headers: {
          ...responseHeaders(),
          "Content-Type": "text/html; charset=utf-8",
          "Set-Cookie": cookie(state, 300),
        },
      });
    }

    const state = browserState(request);
    if (!state) return failure(400);
    const attempt = loginState(env, state);
    if (url.pathname === "/auth/select" && request.method === "POST") {
      if (request.headers.get("Origin") !== origin ||
          !request.headers.get("Content-Type")?.startsWith("application/x-www-form-urlencoded")) {
        return failure(403);
      }
      const form = await request.formData();
      if (form.get("state") !== state) return failure(403);
      switch (form.get("method")) {
        case "github": {
          if (!methods.github) return failure(403);
          const verifier = randomBytes(32).toString("base64url");
          if (!await attempt.select("github", verifier)) return failure(400);
          const destination = new URL("https://github.com/login/oauth/authorize");
          destination.search = new URLSearchParams({
            client_id: env.GITHUB_CLIENT_ID!,
            redirect_uri: `${origin}/auth/github`,
            scope: "read:user",
            state,
            code_challenge: createHash("sha256").update(verifier).digest("base64url"),
            code_challenge_method: "S256",
          }).toString();
          return continueFromForm(destination.href);
        }
        case "cloudflare":
          if (!methods.cloudflare || !await attempt.select("cloudflare")) return failure(403);
          return continueFromForm(`${origin}/auth/cloudflare`);
        case "passphrase": {
          if (!methods.passphrase || !await attempt.select("passphrase")) return failure(403);
          const recorded = await attempt.consume("passphrase");
          const guard = env.LOGIN_STATE.get(env.LOGIN_STATE.idFromName("passphrase-rate"));
          if (!recorded || !await guard.takePassphraseAttempt()) return failure(429);
          const submitted = form.get("passphrase");
          if (typeof submitted !== "string" || submitted.length > 1024 ||
              !bytesEqual(submitted, env.MCP_AUTH_PASSPHRASE!)) return failure(403);
          return finishLogin(oauth, recorded.request, {
            kind: "passphrase", id: "owner", credentialVersion: credentialVersion(env.MCP_AUTH_PASSPHRASE!),
          }, continueFromForm);
        }
        default:
          return failure(400);
      }
    }

    if (url.pathname === "/auth/github" && request.method === "GET" && methods.github) {
      const code = url.searchParams.get("code");
      if (!code || url.searchParams.get("state") !== state) return failure(400);
      const recorded = await attempt.consume("github");
      if (!recorded?.verifier) return failure(400);
      return finishLogin(oauth, recorded.request, await githubCallback(code, recorded.verifier, `${origin}/auth/github`, env));
    }
    if (url.pathname === "/auth/cloudflare" && request.method === "GET" && methods.cloudflare) {
      const identity = await accessIdentity(request, env);
      const recorded = await attempt.consume("cloudflare");
      if (!recorded) return failure(400);
      return finishLogin(oauth, recorded.request, identity);
    }
    return failure(405);
  } catch (error) {
    if (error instanceof IdentityError) return failure(error.status);
    if (error instanceof AuthorizationError) return failure(400);
    throw error;
  }
}

export function oauthProvider(origin: string) {
  return new OAuthProvider<Bindings>({
    apiRoute: "/mcp",
    apiHandler: { async fetch(request: Request, env: Bindings, ctx: ExecutionContext) {
      if (new URL(request.url).pathname !== "/mcp") return new Response(null, { status: 404 });
      if (!(ctx as ExecutionContext & { auth?: { scope: string[] } }).auth?.scope.includes(scope)) return failure(403);
      try {
        await authorizeIdentity(ctx.props, env);
      } catch (error) {
        if (error instanceof IdentityError) {
          if (error.status !== 401) return failure(error.status);
          return new Response("Please sign in again.", {
            status: 401,
            headers: {
              ...responseHeaders(),
              "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`,
            },
          });
        }
        throw error;
      }
      return serveMcp(request, env, ctx);
    } },
    defaultHandler: { fetch: (request, env) => login(request, env as Bindings & { OAUTH_PROVIDER: OAuthHelpers }) },
    authorizeEndpoint: "/authorize",
    tokenEndpoint: "/token",
    clientRegistrationEndpoint: "/register",
    scopesSupported: [scope],
    requiredScopes: [scope],
    accessTokenTTL: 3_600,
    refreshTokenTTL: 2_592_000,
    clientIdMetadataDocumentEnabled: true,
    resourceMetadata: { resource: `${origin}/mcp`, resource_name: "Wiki MCP" },
    clientRegistrationCallback({ clientMetadata }) {
      const redirects = clientMetadata.redirect_uris;
      if (!Array.isArray(redirects) || !redirects.length || !redirects.every(approvedRedirect)) {
        return { description: "Only approved ChatGPT and Gemini callbacks may register." };
      }
    },
  });
}
