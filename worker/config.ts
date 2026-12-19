import { z } from "zod";

export interface Bindings {
  MCP_PUBLIC_ORIGIN: string;
  MCP_ICON_PNG_BASE64?: string;
  WIKI_CONFIG_JSON: string;
  WIKI_CDN_ORIGINS?: string;
  FANDOM_BOT_USERNAME: string;
  FANDOM_BOT_PASSWORD: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  MCP_GITHUB_ALLOWED_USER_ID?: string;
  CLOUDFLARE_ACCESS_TEAM_DOMAIN?: string;
  CLOUDFLARE_ACCESS_AUD?: string;
  CLOUDFLARE_ACCESS_ALLOWED_EMAIL?: string;
  MCP_AUTH_PASSPHRASE?: string;
  OAUTH_KV: KVNamespace;
  LOGIN_STATE: DurableObjectNamespace<import("./login-state.ts").LoginState>;
}

function httpsOrigin(value: string, label: string): string {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.origin !== value || url.port ||
      !url.hostname.includes(".") || url.hostname.startsWith("[") ||
      /^\d+(?:\.\d+){3}$/.test(url.hostname) ||
      /(?:^|\.)(localhost|local|internal)$/.test(url.hostname)) {
    throw new Error(`${label} must be a public HTTPS origin without a path or trailing slash`);
  }
  return url.origin;
}

const path = z.string().regex(/^\/(?!\/)[\w/-]*$/);
const wiki = z.strictObject({
  sitename: z.string().min(1),
  server: z.string(),
  articlepath: path,
  scriptpath: z.union([z.literal(""), path]),
  readOnly: z.boolean().default(false),
  attributeEdits: z.boolean().default(true),
  bot: z.boolean().default(false),
});

const wikiConfig = z.strictObject({
  defaultWiki: z.string(),
  wikis: z.record(z.string().regex(/^[a-z][a-z0-9.-]{0,62}$/), wiki),
});

export function configuredWikis(env: Bindings) {
  const parsed = wikiConfig.parse(JSON.parse(env.WIKI_CONFIG_JSON));
  if (!Object.hasOwn(parsed.wikis, parsed.defaultWiki)) {
    throw new Error("defaultWiki must refer to a configured wiki");
  }
  if (!env.FANDOM_BOT_USERNAME?.includes("@") || !env.FANDOM_BOT_PASSWORD) {
    throw new Error("A Bot Password username and password are required");
  }
  const wikis = Object.fromEntries(Object.entries(parsed.wikis).map(([key, value]) => [
    key,
    {
      ...value,
      server: httpsOrigin(value.server, `Wiki ${key}`),
      username: env.FANDOM_BOT_USERNAME,
      password: env.FANDOM_BOT_PASSWORD,
    },
  ]));
  return {
    defaultWiki: parsed.defaultWiki,
    wikis,
    allowWikiManagement: false,
    uploadDirs: [],
  };
}

export function publicOrigin(env: Bindings): string {
  return httpsOrigin(env.MCP_PUBLIC_ORIGIN, "MCP_PUBLIC_ORIGIN");
}

export function cdnOrigins(env: Bindings): Set<string> {
  const values: unknown = JSON.parse(env.WIKI_CDN_ORIGINS ?? "[]");
  return new Set(z.array(z.string()).parse(values).map((value) => httpsOrigin(value, "CDN origin")));
}

function requireComplete(values: (string | undefined)[], label: string): boolean {
  if (values.every((value) => !value)) return false;
  if (values.some((value) => !value)) throw new Error(`Incomplete ${label} configuration`);
  return true;
}

export function identityMethods(env: Bindings) {
  const github = requireComplete(
    [env.GITHUB_CLIENT_ID, env.GITHUB_CLIENT_SECRET, env.MCP_GITHUB_ALLOWED_USER_ID], "GitHub",
  );
  if (github && !/^[1-9]\d*$/.test(env.MCP_GITHUB_ALLOWED_USER_ID!)) {
    throw new Error("GitHub allowlist must contain a numeric user ID");
  }
  const cloudflare = requireComplete([
    env.CLOUDFLARE_ACCESS_TEAM_DOMAIN,
    env.CLOUDFLARE_ACCESS_AUD,
    env.CLOUDFLARE_ACCESS_ALLOWED_EMAIL,
  ], "Cloudflare Access");
  if (cloudflare && !/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(env.CLOUDFLARE_ACCESS_TEAM_DOMAIN!)) {
    throw new Error("Expected an HTTPS Cloudflare Access team origin");
  }
  const passphrase = Boolean(env.MCP_AUTH_PASSPHRASE);
  if (passphrase && env.MCP_AUTH_PASSPHRASE!.length < 32) {
    throw new Error("MCP_AUTH_PASSPHRASE must be at least 32 characters");
  }
  if (!github && !cloudflare && !passphrase) throw new Error("No login method is configured");
  return { github, cloudflare, passphrase };
}
