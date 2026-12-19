import { readFile, writeFile, rm } from "node:fs/promises";
import { spawnSync } from "node:child_process";

const namespace = process.env.CLOUDFLARE_OAUTH_KV_ID;
if (!namespace || !/^[0-9a-f]{32}$/.test(namespace) || /^0+$/.test(namespace)) {
  console.error("Set CLOUDFLARE_OAUTH_KV_ID to the production KV namespace ID.");
  process.exit(1);
}
const config = JSON.parse(await readFile("wrangler.jsonc", "utf8"));
config.kv_namespaces[0].id = namespace;
const filename = "wrangler.deploy.json";
await writeFile(filename, JSON.stringify(config), { flag: "wx" });
try {
  const result = spawnSync("wrangler", ["deploy", "--config", filename], { stdio: "inherit" });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} finally {
  await rm(filename);
}
