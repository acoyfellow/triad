---
name: triad
description: Run the 3-stage Triad autonomous PR gate (Sundog INT8 Warden -> Spore Linux 7.3.4 DO -> Scout differential fuzzer & shrinker).
---

# Triad PR Gate

Use `triad_gate` before shipping state-machine or reducer changes:

1. **Sundog INT8 Warden** (<1 ms) blocks malicious or exfiltration payloads before Linux boots.
2. **Spore Linux 7.3.4 DO** executes candidate vs reference code in an isolated Durable Object.
3. **Scout** differentially fuzzes transitions and delta-shrinks any counterexample to minimal failing steps.

CLI:
```sh
triad demo buggy --url https://triad.customer0.dev
triad gate ./pr.js --ref ./main.js --url https://triad.customer0.dev
```
