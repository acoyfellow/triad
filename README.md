# Triad

**3-stage autonomous PR gate on Cloudflare** — zero containers, zero cloud LLMs:

1. **Sundog INT8 Warden** (`<0.1 ms`) — blocks exfil/malicious payloads before Linux boots.
2. **Spore Linux 7.3.4 DO** (`spore.customer0.dev/api/exec`) — boots real `aarch64` Linux inside a Durable Object.
3. **Scout Differential Fuzzer & Shrinker** (`qjs`) — fuzzes `main` vs `PR` transitions and delta-shrinks counterexamples to minimal failing steps.

Live: **https://triad.customer0.dev**

## API (`POST /api/gate`)

```sh
curl -s -X POST https://triad.customer0.dev/api/gate \
  -H 'content-type: application/json' \
  -d '{"code":"function step(s,op){return s;}"}'
```

## CLI

```sh
bun run bin/triad.ts demo buggy --url https://triad.customer0.dev
bun run bin/triad.ts gate ./pr.js --ref ./main.js --url https://triad.customer0.dev
```

## Pi Package

```sh
pi install git:github.com/acoyfellow/triad
```
