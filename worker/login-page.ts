import type { identityMethods } from "./config.ts";

export function responseHeaders() {
  return {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  };
}

export function continuePage(location: string): string {
  const target = location.replaceAll("&", "&amp;").replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;").replaceAll(">", "&gt;");
  // A new document makes the next navigation independent of the login form's CSP.
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta http-equiv="refresh" content="0; url=${target}">
<title>Continue sign-in · Wiki MCP</title>
<p><a href="${target}">Continue sign-in</a></p></html>`;
}

export function loginPage(state: string, methods: ReturnType<typeof identityMethods>): string {
  const choices = [
    methods.cloudflare && '<button name="method" value="cloudflare">Continue with Cloudflare Access</button>',
    methods.github && '<button name="method" value="github">Continue with GitHub</button>',
  ].filter(Boolean).join("");
  const passphrase = methods.passphrase
    ? '<label for="passphrase">Passphrase</label><input id="passphrase" type="password" name="passphrase" autocomplete="current-password" required maxlength="1024"><button name="method" value="passphrase">Continue with passphrase</button>'
    : "";
  const form = (body: string) =>
    `<form action="/auth/select" method="post"><input type="hidden" name="state" value="${state}">${body}</form>`;
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · Wiki MCP</title>
<style>
  :root { color-scheme: light dark; font: 16px/1.5 system-ui, sans-serif; }
  body { margin: 0; min-height: 100svh; display: grid; place-items: center; background: #eef0fb; color: #1f2947; }
  main { width: min(26rem,calc(100% - 3rem)); padding: 2rem; box-sizing: border-box; background: #fff; border: 1px solid #d8ddf3; border-radius: 1.3rem; }
  img { width: 4rem; height: 4rem; object-fit: contain; }
  h1 { margin: .5rem 0 1.4rem; font-size: 1.55rem; }
  form { display: grid; gap: .65rem; margin: 1rem 0 0; }
  input,button { font: inherit; padding: .65rem .75rem; border-radius: .5rem; }
  button { color: #fff; background: #384caa; border: 1px solid transparent; cursor: pointer; }
  input { border: 1px solid #8493c7; }
  :focus-visible { outline: 3px solid #367ac0; outline-offset: 3px; }
  @media(prefers-color-scheme:dark) {
    body { background: #14192a; color: #eff2ff; }
    main { background: #212942; border-color: #404e75; }
    button { background: #5169cb; }
  }
</style>
<main><img src="/logo.png" alt="" width="64" height="64"><h1>Sign in to Wiki MCP</h1>
${choices ? form(choices) : ""}${passphrase ? form(passphrase) : ""}</main></html>`;
}
