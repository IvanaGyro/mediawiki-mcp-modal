import axios, { AxiosHeaders } from "axios";
import { Mwn, type MwnOptions } from "mwn";
import { createMcpHandler } from "agents/mcp/server";
import { makeApiRequest } from "../.worker-upstream/src/outbound/httpFetch.ts";
import { createSharedContext } from "../.worker-upstream/src/runtime/createContext.ts";
import { logger } from "../.worker-upstream/src/runtime/logger.ts";
import { readMetrics } from "../.worker-upstream/src/runtime/metrics.ts";
import { getRuntimeToken, getTokenIssuedFor, withRequestContext } from "../.worker-upstream/src/runtime/requestContext.ts";
import { createServer } from "../.worker-upstream/src/server.ts";
import { MwnProviderImpl } from "../.worker-upstream/src/wikis/mwnProvider.ts";
import { UploadDirsImpl } from "../.worker-upstream/src/wikis/uploadDirs.ts";
import { UserRightsImpl } from "../.worker-upstream/src/wikis/userRights.ts";
import { WikiProbeImpl } from "../.worker-upstream/src/wikis/wikiProbe.ts";
import { WikiRegistryImpl } from "../.worker-upstream/src/wikis/wikiRegistry.ts";
import { cdnOrigins, configuredWikis, publicOrigin, type Bindings } from "./config.ts";
import { allowedOutbound, withAllowedOrigins } from "./transport.ts";
import "./multipart.ts";

function createMwn(options: MwnOptions): Mwn {
  const bot = new Mwn(options);
  const fetchAdapter = axios.getAdapter("fetch");
  bot.axiosInstance.defaults.adapter = async (config) => {
    let cookies: string[] = [];
    const response = await fetchAdapter({
      ...config,
      env: {
        ...config.env,
        fetch: async (input, init) => {
          const request = new Request(input, { ...init, redirect: "manual" });
          if (allowedOutbound(request.url, request.method) !== "wiki") {
            throw new Error("MediaWiki API requests must target a configured Wiki");
          }
          const result = await fetch(request);
          cookies = result.headers.getSetCookie();
          return result;
        },
      },
    });
    if (cookies.length) {
      response.headers = AxiosHeaders.from(response.headers as AxiosHeaders);
      response.headers["set-cookie"] = cookies;
    }
    return response;
  };
  return bot;
}

function createRuntime(env: Bindings) {
  const config = configuredWikis(env);
  const wikiRegistry = new WikiRegistryImpl(config.wikis, false);
  const mwnProvider = new MwnProviderImpl(wikiRegistry, getRuntimeToken, createMwn, async () => {
    throw new Error("Executable Wiki credentials are unavailable");
  });
  const state = {
    wikiRegistry,
    defaultWikiKey: config.defaultWiki,
    uploadDirs: new UploadDirsImpl([]),
    mwnProvider,
    wikiProbe: new WikiProbeImpl(wikiRegistry, mwnProvider, makeApiRequest),
    userRights: new UserRightsImpl(mwnProvider, getTokenIssuedFor),
  };
  const shared = createSharedContext({
    state,
    logger,
    auth: {
      transport: "http",
      bearerPassthrough: false,
      staticFallback: true,
      hostedProxy: null,
      stdioSignIn: null,
    },
    metrics: readMetrics({}, "http"),
  });
  return {
    wiki: new Set(Object.values(config.wikis).map((entry) => entry.server)),
    cdn: cdnOrigins(env),
    handler: createMcpHandler(() => createServer(shared, {
      defaultIcons: [{ src: `${publicOrigin(env)}/logo.png`, mimeType: "image/png" }],
    }), {
      route: "/mcp",
      responseMode: "json",
    }),
  };
}

const runtimes = new WeakMap<Bindings, ReturnType<typeof createRuntime>>();

export function serveMcp(request: Request, env: Bindings, ctx: ExecutionContext) {
  let runtime = runtimes.get(env);
  if (!runtime) {
    runtime = createRuntime(env);
    runtimes.set(env, runtime);
  }
  const { wiki, cdn, handler } = runtime;
  return withAllowedOrigins(wiki, cdn, () =>
    withRequestContext({ runtimeToken: undefined, clientAddress: undefined }, () =>
      handler(request, env, ctx)));
}
