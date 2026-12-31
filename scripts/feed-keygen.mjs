#!/usr/bin/env node
// Generate an Ed25519 key pair for GuardPilot intelligence feed signing.
// Usage: node scripts/feed-keygen.mjs <private-key-output.pem>
// The private key is written outside the repository by default. Never commit it.
import { generateKeyPairSync } from "node:crypto";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";

const out = resolve(process.argv[2] || "guardpilot-feed-signing-key.pem");
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const spki = publicKey.export({ format: "der", type: "spki" });
const raw = spki.subarray(spki.length - 32);
writeFileSync(out, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
console.log(`Private key written to: ${out}`);
console.log(`Public key (hex): ${raw.toString("hex")}`);
