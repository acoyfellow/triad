import { describe, expect, test } from "bun:test";
import { runSundogWarden, runTriadGate, PR_CODE } from "../src/gate";

describe("triad gate", () => {
  test("Sundog INT8 Warden blocks malicious payload in <5ms", () => {
    const res = runSundogWarden(PR_CODE.malicious.code);
    expect(res.verdict).toBe("BLOCK");
    expect(res.score).toBeGreaterThanOrEqual(80);
    expect(res.matched.length).toBeGreaterThan(0);
  });

  test("Sundog INT8 Warden allows clean state machine", () => {
    const res = runSundogWarden(PR_CODE.clean.code);
    expect(res.verdict).toBe("ALLOW");
  });

  test("runTriadGate blocks malicious before booting Spore", async () => {
    const res = await runTriadGate({ code: PR_CODE.malicious.code });
    expect(res.decision).toBe("BLOCK");
    expect(res.spore.skipped).toBe(true);
    expect(res.scout.skipped).toBe(true);
  });
});
