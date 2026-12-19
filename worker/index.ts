import { publicOrigin, type Bindings } from "./config.ts";
import { oauthProvider } from "./oauth.ts";
import logo from "./logo.webp";
import { approvedClientId } from "./policy.ts";

export { LoginState } from "./login-state.ts";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz" && request.method === "GET") {
      return new Response("ok", { headers: { "Cache-Control": "no-store" } });
    }
    try {
      const origin = publicOrigin(env);
      if (url.origin !== origin) return new Response(null, { status: 421 });
      if (url.pathname === "/logo.webp" && request.method === "GET") {
        return new Response(logo, { headers: { "Content-Type": "image/webp", "Cache-Control": "public, max-age=3600" } });
      }
      if (url.pathname === "/token" && request.method === "POST") {
        const params = new URLSearchParams(await request.clone().text());
        const client = params.get("client_id");
        if (client?.includes(":") && !approvedClientId(client)) return new Response(null, { status: 400 });
      }
      return await oauthProvider(origin).fetch(request, env, ctx);
    } catch {
      return new Response("Wiki MCP unavailable.", { status: 503, headers: { "Cache-Control": "no-store" } });
    }
  },
} satisfies ExportedHandler<Bindings>;
