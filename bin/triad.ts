#!/usr/bin/env bun
import { readFileSync } from "node:fs";
import { runTriadGate, PR_CODE, type ScenarioKey } from "../src/gate.ts";

const args = process.argv.slice(2);
const cmd = args[0];

function flag(name: string): string | undefined {
  const idx = args.indexOf(name);
  return idx >= 0 ? args[idx + 1] : undefined;
}

async function main() {
  const remoteUrl = flag("--url");
  if (cmd === "demo") {
    const scenario = (args[1] as ScenarioKey) || "buggy";
    const pr = PR_CODE[scenario] ?? PR_CODE.buggy;
    const res = remoteUrl
      ? await fetch(`${remoteUrl.replace(/\/$/, "")}/api/gate`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code: pr.code, box: `triad-cli-${scenario}` }),
        }).then((r) => r.json())
      : await runTriadGate({ code: pr.code, box: `triad-cli-${scenario}` });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.decision === "SHIP" ? 0 : 1);
  }

  if (cmd === "gate" && args[1]) {
    const code = readFileSync(args[1], "utf8");
    const refPath = flag("--ref");
    const refCode = refPath ? readFileSync(refPath, "utf8") : undefined;
    const box = flag("--box") || "triad-cli";
    const res = remoteUrl
      ? await fetch(`${remoteUrl.replace(/\/$/, "")}/api/gate`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code, refCode, box }),
        }).then((r) => r.json())
      : await runTriadGate({ code, refCode, box });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.decision === "SHIP" ? 0 : 1);
  }

  console.error("Usage:");
  console.error("  triad demo <clean|buggy|malicious> [--url https://triad.customer0.dev]");
  console.error("  triad gate <pr-file.js> [--ref <main-file.js>] [--url https://triad.customer0.dev]");
  process.exit(2);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
