import { useState } from 'react';
import { API_BASE } from './client';

type Lang = 'curl' | 'ts' | 'py';

interface EndpointDoc {
  method: 'GET' | 'POST' | 'DELETE';
  path: string;
  auth: 'Public' | 'API Key / Session' | 'Cron Secret';
  summary: string;
  requestJson?: string;
  responseJson: string;
  snippets: Record<Lang, string>;
}

export function ApiDocsSection({ sampleKey }: { sampleKey: string | null }) {
  const [lang, setLang] = useState<Lang>('curl');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const origin =
    API_BASE ||
    (typeof window !== 'undefined' ? window.location.origin : 'https://quantum-hygiene.vercel.app');
  const apiKey = sampleKey || 'qh_live_YOUR_API_KEY';

  function copy(id: string, text: string) {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  }

  const endpoints: EndpointDoc[] = [
    {
      method: 'POST',
      path: '/v1/exposure/check',
      auth: 'Public',
      summary:
        'Universal auto-detecting exposure audit. Accepts any Bitcoin address, address list, xpub/ypub/zpub, Output Descriptor, 0x EVM address, or ENS name (*.eth). Returns live on-chain exposure plus a NIST FIPS 204 ML-DSA-65 signed certificate.',
      requestJson: `{
  "input": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
  "evmNetwork": "ethereum",
  "btcNetwork": "mainnet",
  "saveToWorkspace": true
}`,
      responseJson: `{
  "auditId": "aud_a26264ed-2d0",
  "report": {
    "chain": "btc",
    "hygieneGrade": "F",
    "quantumExposureScore": 100,
    "exposedAddresses": 1,
    "exposedBalanceFormatted": "4.00345142 BTC",
    "addresses": [{ "address": "bc1q...", "pubkeyExposed": true, "riskLevel": "critical" }]
  },
  "attestation": {
    "algorithm": "ML-DSA-65",
    "hashAlgorithm": "SHA3-256",
    "rowHash": "8f3a1c...",
    "signatureHex": "a94e...",
    "publicKeyHex": "e412..."
  },
  "certificateUrl": "/v1/attestations/aud_a26264ed-2d0"
}`,
      snippets: {
        curl: `curl -X POST "${origin}/v1/exposure/check" \\
  -H "Content-Type: application/json" \\
  -H "x-api-key: ${apiKey}" \\
  -d '{"input":"bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"}'`,
        ts: `const res = await fetch('${origin}/v1/exposure/check', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'x-api-key': '${apiKey}',
  },
  body: JSON.stringify({ input: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh' }),
});
const { report, attestation, certificateUrl } = await res.json();
console.log(report.hygieneGrade, report.exposedBalanceFormatted);`,
        py: `import requests

r = requests.post(
    "${origin}/v1/exposure/check",
    headers={"x-api-key": "${apiKey}"},
    json={"input": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"},
    timeout=30,
)
data = r.json()
print(data["report"]["hygieneGrade"], data["report"]["exposedBalanceFormatted"])`,
      },
    },
    {
      method: 'POST',
      path: '/v1/verify-destination',
      auth: 'Public',
      summary:
        'Exchange & custody pre-withdrawal freshness gate. Verifies live on-chain that a destination address has 0 prior spends (BTC) or nonce = 0 across EVM chains, and blocks Taproot P2TR / already-exposed addresses.',
      requestJson: `{
  "chain": "btc",
  "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
  "network": "mainnet"
}`,
      responseJson: `{
  "address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
  "chain": "btc",
  "network": "mainnet",
  "isFresh": true,
  "outgoingCount": 0,
  "incomingCount": 0,
  "reason": "Verified fresh single-use address (0 prior transactions, public key completely unexposed)."
}`,
      snippets: {
        curl: `curl -X POST "${origin}/v1/verify-destination" \\
  -H "Content-Type: application/json" \\
  -H "x-api-key: ${apiKey}" \\
  -d '{"chain":"btc","address":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","network":"mainnet"}'`,
        ts: `const res = await fetch('${origin}/v1/verify-destination', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'x-api-key': '${apiKey}' },
  body: JSON.stringify({ chain: 'btc', address: destAddr, network: 'mainnet' }),
});
const check = await res.json();
if (!check.isFresh) throw new Error(\`Unsafe destination: \${check.reason}\`);`,
        py: `r = requests.post(
    "${origin}/v1/verify-destination",
    headers={"x-api-key": "${apiKey}"},
    json={"chain": "btc", "address": dest_addr, "network": "mainnet"},
)
check = r.json()
assert check["isFresh"], check["reason"]`,
      },
    },
    {
      method: 'GET',
      path: '/v1/exposure/evm/:addressOrEns',
      auth: 'Public',
      summary:
        'Single EVM address or ENS lookup (?network=ethereum|arbitrum|optimism|base|polygon|sepolia). Audits native balance, nonce, cross-chain nonce exposure across 5 EVM chains, EIP-7702 delegation, Safe owners, and mainnet ERC-20 tokens.',
      responseJson: `{
  "auditId": "aud_9c12...",
  "report": { "chain": "evm", "network": "ethereum", "hygieneGrade": "F", "exposedAddresses": 1 },
  "attestation": { "algorithm": "ML-DSA-65", "rowHash": "..." }
}`,
      snippets: {
        curl: `curl -H "x-api-key: ${apiKey}" \\
  "${origin}/v1/exposure/evm/vitalik.eth?network=ethereum"`,
        ts: `const data = await fetch('${origin}/v1/exposure/evm/vitalik.eth?network=ethereum', {
  headers: { 'x-api-key': '${apiKey}' },
}).then((r) => r.json());`,
        py: `data = requests.get(
    "${origin}/v1/exposure/evm/vitalik.eth",
    params={"network": "ethereum"},
    headers={"x-api-key": "${apiKey}"},
).json()`,
      },
    },
    {
      method: 'GET',
      path: '/v1/attestations/:auditId',
      auth: 'Public',
      summary:
        'Retrieves a public, tamper-evident NIST FIPS 204 (ML-DSA-65) + SHA3-256 hash-chained Hygiene Certificate that any third party can verify completely offline.',
      responseJson: `{
  "auditId": "aud_a26264ed-2d0",
  "verified": true,
  "report": { "...": "..." },
  "attestation": {
    "algorithm": "ML-DSA-65",
    "hashAlgorithm": "SHA3-256",
    "prevHash": "...",
    "rowHash": "...",
    "signatureHex": "...",
    "publicKeyHex": "..."
  }
}`,
      snippets: {
        curl: `curl "${origin}/v1/attestations/aud_a26264ed-2d0"`,
        ts: `import { verifyPqcAttestation } from '@quantum-hygiene/core';

const cert = await fetch('${origin}/v1/attestations/aud_a26264ed-2d0').then((r) => r.json());
const ok = verifyPqcAttestation(JSON.stringify(cert.report), cert.attestation);`,
        py: `cert = requests.get("${origin}/v1/attestations/aud_a26264ed-2d0").json()
print("Server verified:", cert["verified"], "Algo:", cert["attestation"]["algorithm"])`,
      },
    },
    {
      method: 'POST',
      path: '/v1/notify/subscribe',
      auth: 'Public',
      summary:
        'Subscribes an email to double opt-in Watchtower alerts (address_reuse, exposure_flip, or low_fee_window). Sends a 72-hour confirmation link before activating background checks.',
      requestJson: `{
  "email": "security@example.com",
  "ruleType": "address_reuse",
  "address": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
}`,
      responseJson: `{ "ok": true, "pendingConfirmation": true }`,
      snippets: {
        curl: `curl -X POST "${origin}/v1/notify/subscribe" \\
  -H "Content-Type: application/json" \\
  -d '{"email":"security@example.com","ruleType":"address_reuse","address":"bc1q..."}'`,
        ts: `await fetch('${origin}/v1/notify/subscribe', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: 'security@example.com', ruleType: 'low_fee_window', chain: 'btc', thresholdValue: 5 }),
});`,
        py: `requests.post(
    "${origin}/v1/notify/subscribe",
    json={"email": "security@example.com", "ruleType": "low_fee_window", "chain": "btc", "thresholdValue": 5},
)`,
      },
    },
    {
      method: 'POST',
      path: '/v1/cron/watchtower',
      auth: 'Cron Secret',
      summary:
        'Triggers a Watchtower scan pass across all verified subscriptions (delta-only exposure alerts + 24h fee cooldown). Designed for GitHub Actions or external cron schedulers; pass x-cron-secret when WATCHTOWER_CRON_SECRET is configured.',
      responseJson: `{ "ok": true, "checkedWallets": 4, "checkedSubscriptions": 6, "triggeredAlerts": 0, "errors": 0 }`,
      snippets: {
        curl: `curl -X POST "${origin}/v1/cron/watchtower" \\
  -H "x-cron-secret: YOUR_WATCHTOWER_CRON_SECRET"`,
        ts: `await fetch('${origin}/v1/cron/watchtower', {
  method: 'POST',
  headers: { 'x-cron-secret': process.env.WATCHTOWER_CRON_SECRET! },
});`,
        py: `requests.post(
    "${origin}/v1/cron/watchtower",
    headers={"x-cron-secret": os.environ["WATCHTOWER_CRON_SECRET"]},
)`,
      },
    },
  ];

  return (
    <section className="space-y-6">
      {/* Overview Strip */}
      <div className="rounded-lg border border-slate-800 bg-[#142235] p-4 sm:p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-lg font-bold text-white">Developer API Reference</h2>
            <p className="mt-1 text-xs text-slate-300 break-all">
              Base URL:{' '}
              <code className="rounded bg-[#0B131E] px-2 py-0.5 text-[#38BDF8] tabular-mono">
                {origin}
              </code>
            </p>
          </div>

          <div className="inline-flex rounded-md border border-slate-700 bg-[#0C1522] p-0.5 text-xs">
            {(
              [
                ['curl', 'cURL'],
                ['ts', 'TypeScript'],
                ['py', 'Python'],
              ] as Array<[Lang, string]>
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setLang(id)}
                className={`rounded px-3 py-1 font-bold transition-colors ${
                  lang === id ? 'bg-[#2B8CBE] text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="rounded border border-slate-800 bg-[#0C1522] p-3">
            <div className="font-bold text-white">Authentication</div>
            <p className="mt-1 text-slate-400">
              Pass <code className="text-slate-200">x-api-key: qh_live_...</code> or{' '}
              <code className="text-slate-200">Authorization: Bearer &lt;ML-DSA-65 token&gt;</code>.
              Public <code>/v1/*</code> lookups work without a key.
            </p>
          </div>
          <div className="rounded border border-slate-800 bg-[#0C1522] p-3">
            <div className="font-bold text-white">Rate Limits &amp; Quotas</div>
            <p className="mt-1 text-slate-400">
              API keys default to <strong className="text-slate-200">60 req/min</strong> and{' '}
              <strong className="text-slate-200">30,000 req/mo</strong>. Subscribe endpoint is
              rate-limited to 5 req/email/hour.
            </p>
          </div>
          <div className="rounded border border-slate-800 bg-[#0C1522] p-3">
            <div className="font-bold text-white">Post-Quantum Guarantees</div>
            <p className="mt-1 text-slate-400">
              All audits are signed with <strong className="text-slate-200">ML-DSA-65</strong> and
              hash-chained with <strong className="text-slate-200">SHA3-256</strong>. Watchlist
              uploads support <strong className="text-slate-200">X25519+ML-KEM-768</strong>.
            </p>
          </div>
        </div>
      </div>

      {/* Endpoint Cards */}
      <div className="space-y-4">
        {endpoints.map((ep) => {
          const code = ep.snippets[lang];
          const copyKey = `${ep.method}-${ep.path}`;
          return (
            <article
              key={copyKey}
              className="rounded-lg border border-slate-800 bg-[#142235] p-4 sm:p-5 space-y-3 min-w-0"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span
                    className={`rounded px-2 py-0.5 text-[11px] font-extrabold tabular-mono shrink-0 ${
                      ep.method === 'GET'
                        ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                        : 'bg-sky-500/20 text-sky-300 border border-sky-500/30'
                    }`}
                  >
                    {ep.method}
                  </span>
                  <code className="tabular-mono text-xs sm:text-sm font-bold text-white break-all">{ep.path}</code>
                </div>
                <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                  {ep.auth}
                </span>
              </div>

              <p className="text-xs leading-relaxed text-slate-300">{ep.summary}</p>

              <div className="relative">
                <button
                  type="button"
                  onClick={() => copy(copyKey, code)}
                  className="absolute right-2.5 top-2.5 rounded bg-slate-800 hover:bg-slate-700 px-2.5 py-1 text-[11px] font-semibold text-slate-200"
                >
                  {copiedId === copyKey ? 'Copied!' : 'Copy'}
                </button>
                <pre className="overflow-x-auto rounded bg-[#0B131E] border border-slate-800 p-3.5 pr-20 text-xs tabular-mono text-sky-200">
                  {code}
                </pre>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {ep.requestJson && (
                  <div>
                    <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-slate-400">
                      Request Body
                    </div>
                    <pre className="overflow-x-auto rounded bg-[#0B131E] border border-slate-800/80 p-3 text-[11px] tabular-mono text-slate-300">
                      {ep.requestJson}
                    </pre>
                  </div>
                )}
                <div className={ep.requestJson ? '' : 'md:col-span-2'}>
                  <div className="mb-1 text-[11px] font-bold uppercase tracking-wider text-slate-400">
                    Example Response (200 OK)
                  </div>
                  <pre className="overflow-x-auto rounded bg-[#0B131E] border border-slate-800/80 p-3 text-[11px] tabular-mono text-emerald-200/90">
                    {ep.responseJson}
                  </pre>
                </div>
              </div>
            </article>
          );
        })}
      </div>

      {/* Complete Route Table & Error Codes */}
      <div className="rounded-lg border border-slate-800 bg-[#142235] p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-base font-bold text-white">Additional Workspace &amp; PQC Endpoints</h3>
          <a
            href="https://github.com/Gifted87/quantum-hygiene/blob/main/docs/API.md"
            target="_blank"
            rel="noreferrer"
            className="text-xs font-semibold text-[#38BDF8] hover:underline"
          >
            Full Markdown API Spec (docs/API.md) →
          </a>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-4">Endpoint</th>
                <th className="py-2 pr-4">Purpose</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              <tr>
                <td className="py-2 pr-4 tabular-mono text-white">GET /v1/health</td>
                <td className="py-2">Live liveness, email provider mode (resend/console), and Watchtower status</td>
              </tr>
              <tr>
                <td className="py-2 pr-4 tabular-mono text-white">GET /v1/exposure/btc/:address</td>
                <td className="py-2">Fast single Bitcoin address lookup (?network=mainnet|testnet)</td>
              </tr>
              <tr>
                <td className="py-2 pr-4 tabular-mono text-white">GET /api/pqc/public-keys</td>
                <td className="py-2">Server ML-DSA-65 + X25519 + ML-KEM-768 public keys for envelope encryption</td>
              </tr>
              <tr>
                <td className="py-2 pr-4 tabular-mono text-white">GET/POST/DELETE /api/wallets</td>
                <td className="py-2">Manage watch-only wallets (accepts Hybrid X25519+ML-KEM-768 envelopes)</td>
              </tr>
              <tr>
                <td className="py-2 pr-4 tabular-mono text-white">GET/POST/DELETE /api/alerts</td>
                <td className="py-2">Create email or HTTPS webhook Watchtower rules &amp; view alert history</td>
              </tr>
              <tr>
                <td className="py-2 pr-4 tabular-mono text-white">GET/POST /v1/notify/unsubscribe</td>
                <td className="py-2">RFC 8058 1-click unsubscribe (?sub=...&amp;token=...)</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
