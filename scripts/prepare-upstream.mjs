import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";

const upstream = "vendor/mediawiki-mcp-server";
const build = ".worker-upstream";
await rm(build, { recursive: true, force: true });
await mkdir(build, { recursive: true });
await cp(`${upstream}/src`, `${build}/src`, { recursive: true });
await cp(`${upstream}/server.json`, `${build}/server.json`);

async function edit(path, before, after) {
  const filename = `${build}/src/${path}`;
  const source = await readFile(filename, "utf8");
  if (source.split(before).length !== 2) {
    throw new Error(`Upstream compatibility anchor changed in ${path}`);
  }
  await writeFile(filename, source.replace(before, after));
}

for (const [path, prefix] of [
  ["server.ts", "../"],
  ["runtime/constants.ts", "../../"],
]) {
  await edit(path, "import { createRequire } from 'node:module';",
    `import serverInfo from '${prefix}server.json';`);
  const filename = `${build}/src/${path}`;
  const source = await readFile(filename, "utf8");
  const declaration = /const serverInfo = createRequire\(import\.meta\.url\)\('[^']+'\) as \{[\s\S]*?\n\};/;
  if (!declaration.test(source)) throw new Error(`Upstream manifest loader changed in ${path}`);
  await writeFile(filename, source.replace(declaration, ""));
}

await edit("server.ts", "export interface CreateServerOptions {",
  "export interface CreateServerOptions {\n\tdefaultIcons?: RegisteredTool['icons'];");
await edit("server.ts", "\t\t\tdescription: serverInfo.description,",
  "\t\t\tdescription: serverInfo.description,\n\t\t\ticons: options.defaultIcons,");
await edit("server.ts", "\tfor (const [name, tool] of registered) {",
  "\tfor (const [name, tool] of registered) {\n\t\tif (!tool.icons?.length && options.defaultIcons) tool.icons = options.defaultIcons;");

const fetchPath = "outbound/httpFetch.ts";
await edit(fetchPath, "const DEFAULT_UPLOAD_MAX_BYTES = 100 * 1024 * 1024; // 100 MB",
  "const DEFAULT_UPLOAD_MAX_BYTES = 8 * 1024 * 1024;");
await edit(fetchPath, "import { fetch, type Response } from 'undici';",
  "import { wikiFetch } from '../../../worker/transport.ts';");
await edit(fetchPath, "import { assertPublicDestination, buildPinnedAgent, SsrfValidationError } from './ssrfGuard.ts';",
  "import { SsrfValidationError } from './ssrfGuard.ts';");
const filename = `${build}/src/${fetchPath}`;
const fetchSource = await readFile(filename, "utf8");
const hop = /async function sendHop\(request: HopRequest, signal\?: AbortSignal\): Promise<Response> \{[\s\S]*?\n\}/;
if (!hop.test(fetchSource)) throw new Error("Upstream outbound transport changed");
const rescue = /export function shouldRescueToWiki\(error: unknown\): boolean \{[\s\S]*?\n\}/;
if (!rescue.test(fetchSource)) throw new Error("Upstream copy-upload policy changed");
await writeFile(filename, fetchSource.replace(rescue, "export function shouldRescueToWiki(_error: unknown): boolean { return false; }").replace(hop, `async function sendHop(request: HopRequest, signal?: AbortSignal): Promise<Response> {
  try {
    return await wikiFetch(request.url, {
      headers: { 'User-Agent': USER_AGENT, ...request.headers },
      method: request.method,
      ...(request.body === undefined ? {} : { body: request.body }),
      signal,
    });
  } catch (error) {
    throw asRequestFailure(request.url, error);
  }
}`));
await writeFile(`${build}/src/outbound/ssrfGuard.ts`, `import { allowedOutbound } from '../../../worker/transport.ts';
export class SsrfValidationError extends Error {}
export function buildPinnedAgent(_addresses?: unknown): never { throw new Error('Node HTTP dispatchers are unavailable'); }
export async function assertPublicDestination(input: string): Promise<void> {
  try {
    allowedOutbound(input.startsWith('//') ? 'https:' + input : input, 'GET');
  } catch {
    throw new SsrfValidationError('Outbound origin is not configured');
  }
}
`);
await edit("wikis/abortableMwn.ts", "import type { Mwn, RawRequestParams } from 'mwn';",
  "import type { Mwn } from 'mwn';\ntype RawRequestParams = Parameters<Mwn['rawRequest']>[0];");
