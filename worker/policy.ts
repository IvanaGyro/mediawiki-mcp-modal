const googleRedirectHosts = new Set([
  "oauth-redirect.googleusercontent.com",
  "oauth-redirect-sandbox.googleusercontent.com",
  "oauth-redirect-test.googleusercontent.com",
]);

export function approvedRedirect(value: unknown): boolean {
  if (typeof value !== "string") return false;
  try {
    const uri = new URL(value);
    return uri.protocol === "https:" && !uri.port && !uri.username && !uri.password &&
      !uri.hash && (uri.hostname === "chatgpt.com" ||
        (googleRedirectHosts.has(uri.hostname) && /^\/(r|a)\//.test(uri.pathname)));
  } catch {
    return false;
  }
}

export function approvedClientId(value: string): boolean {
  if (!/^https?:/i.test(value)) return !value.includes(":");
  if (!approvedRedirect(value)) return false;
  const url = new URL(value);
  return url.hostname === "chatgpt.com" && !url.search &&
    url.pathname.startsWith("/oauth/") && url.pathname.endsWith("/client.json");
}
