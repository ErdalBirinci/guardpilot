#!/usr/bin/env node
// Sign a GuardPilot feed package.
// Usage:
//   node scripts/sign-feed.mjs <payload.json> <version> <private-key.pem> <output.json> [generated-at-ms] [source]
// The payload file must contain { "kind": "threat-intel" | "vulnerability", ... }.
// Canonical JSON is produced by recursively sorting object keys and removing
// insignificant whitespace. The signature covers:
//   guardpilot-feed-v1\n<version>\n<generatedAt>\n<sha256(canonicalPayload)>
import { createPrivateKey, createHash, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((k) => [k, canonical(value[k])]));
  }
  return value;
}

const [payloadPath, version, keyPath, outPath, generatedArg, sourceArg] = process.argv.slice(2);
if (!payloadPath || !version || !keyPath || !outPath) {
  console.error("Usage: node scripts/sign-feed.mjs <payload.json> <version> <private-key.pem> <output.json> [generated-at-ms] [source]");
  process.exit(2);
}
const payload = JSON.parse(readFileSync(payloadPath, "utf8"));
if (payload.kind !== "threat-intel" && payload.kind !== "vulnerability") {
  console.error("payload.kind must be threat-intel or vulnerability");
  process.exit(2);
}
const generatedAt = Number(generatedArg || Date.now());
const canonicalJson = JSON.stringify(canonical(payload));
const payloadHash = createHash("sha256").update(Buffer.from(canonicalJson, "utf8")).digest("hex");
const message = `guardpilot-feed-v1\n${version}\n${generatedAt}\n${payloadHash}`;
const privateKey = createPrivateKey(readFileSync(keyPath));
const signature = sign(null, Buffer.from(message, "utf8"), privateKey).toString("hex");
const feed = {
  format: "guardpilot-feed-v1",
  version,
  generatedAt,
  source: sourceArg || payload.source || "GuardPilot starter feed",
  payload,
  signature,
};
writeFileSync(outPath, JSON.stringify(feed, null, 2) + "\n");
console.log(`Signed ${outPath} (${feed.source}, version ${version})`);
