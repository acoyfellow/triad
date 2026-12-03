export default function triadExtension(pi: any) {
  pi.registerTool({
    name: "triad_gate",
    description:
      "Run the 3-stage Triad autonomous PR gate (Sundog INT8 Warden -> live Spore Linux 7.3.4 DO -> Scout differential fuzzer & shrinker) via POST /api/gate.",
    parameters: {
      type: "object",
      properties: {
        code: { type: "string", description: "Candidate PR step(s, op) JavaScript code" },
        refCode: { type: "string", description: "Optional reference main step(s, op) JavaScript code" },
        url: { type: "string", description: "Triad Worker URL (default https://triad.customer0.dev)" },
      },
      required: ["code"],
    },
    async execute(_id: string, params: { code: string; refCode?: string; url?: string }) {
      const base = (params.url || process.env.TRIAD_URL || "https://triad.customer0.dev").replace(/\/$/, "");
      const res = await fetch(`${base}/api/gate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: params.code, refCode: params.refCode }),
      });
      const json = await res.json();
      return {
        content: [{ type: "text", text: JSON.stringify(json, null, 2) }],
        details: json,
      };
    },
  });
}
