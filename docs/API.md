# Quantum Hygiene Developer API Reference (v1 / v2)

The Quantum Hygiene REST API lets wallets, exchanges, custody pipelines, block explorers, and treasury dashboards programmatically check Bitcoin & Ethereum `secp256k1` public-key exposure, gate withdrawals against exposed destination addresses, subscribe to Watchtower alerts, and verify **NIST FIPS 204 (`ML-DSA-65`)** signed audit certificates.

---

## Base URLs

| Environment | Base URL |
| :--- | :--- |
| **Production (Vercel Proxy — Recommended)** | `https://quantum-hygiene.vercel.app` |
| **Production (Direct Render API)** | `https://quantum-hygiene-api.onrender.com` |
| **Local Development** | `http://localhost:8787` |

All endpoints accept and return `application/json` (except `GET /v1/notify/confirm` and `GET /v1/notify/unsubscribe`, which issue `302` browser redirects).

---

## Authentication

Quantum Hygiene supports three access modes:

1. **Public Read/Check Endpoints (No Auth Required):**
   - `GET /v1/health`, `POST /v1/exposure/check`, `GET /v1/exposure/btc/:address`, `GET /v1/exposure/evm/:addressOrEns`, `POST /v1/verify-destination`, `GET /v1/attestations/:auditId`, `POST /v1/notify/subscribe`, `GET /api/pqc/public-keys`, `GET /api/stats/global`.
2. **Developer API Keys (`x-api-key` Header):**
   - Create a key in the Web UI (**API** tab) or via `POST /api/keys`.
   - Format: `qh_live_<48-hex-chars>` (only its `SHA3-256` hash is stored in SQLite; the raw key is shown once on creation).
   - Default limits per key: `60 requests/min`, `30,000 requests/month`.
   - Pass in header: `x-api-key: qh_live_...`
   - Associates audits, wallets, and alerts with your workspace.
3. **Passwordless Session Tokens (`Authorization: Bearer <token>`):**
   - Issued by `POST /api/auth/verify-magic-link` or `POST /api/auth/verify-wallet`.
   - Signed with **NIST FIPS 204 (`ML-DSA-65`)** instead of classical RSA/ECDSA JWTs.

---

## Error Handling & Status Codes

All error responses follow a consistent JSON shape:

```json
{
  "error": "Human-readable description of what went wrong."
}
```

| HTTP Status | Meaning |
| :--- | :--- |
| `200 OK` | Request succeeded |
| `201 Created` | Resource created (API key, wallet, migration plan, alert subscription) |
| `302 Found` | Email confirmation or 1-click unsubscribe redirect |
| `400 Bad Request` | Invalid address format, missing field, or upstream chain lookup error |
| `401 Unauthorized` | Invalid/expired session token, invalid API key, or missing `WATCHTOWER_CRON_SECRET` |
| `404 Not Found` | Attestation ID or resource not found |
| `429 Too Many Requests` | Subscribe rate limit exceeded (max 5 requests per email per hour) |
| `502 Bad Gateway` | Outbound email provider (Resend) rejected delivery |

---

## 1. Public Exposure & Freshness Endpoints

### `POST /v1/exposure/check`
Universal auto-detecting exposure check. Accepts a single Bitcoin address, comma/newline-separated list, `xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub`, Output Descriptor, `0x` EVM address, or `*.eth` ENS name.

**Request Body:**
```json
{
  "input": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
  "evmNetwork": "ethereum",
  "btcNetwork": "mainnet",
  "saveToWorkspace": true
}
```
- `input` *(string, required)* — Address, list, `xpub`, descriptor, or ENS name.
- `evmNetwork` *(optional, default `"ethereum"`)* — `"ethereum" | "arbitrum" | "optimism" | "base" | "polygon" | "sepolia"`.
- `btcNetwork` *(optional, auto-detected)* — `"mainnet" | "testnet"`.
- `saveToWorkspace` *(boolean, optional, default `true`)* — Set `false` for ephemeral checks not linked to your workspace.

**Response (`200 OK`):**
```json
{
  "auditId": "aud_a26264ed-2d0",
  "detected": {
    "chain": "btc",
    "network": "mainnet",
    "mode": "address_list",
    "values": ["bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"]
  },
  "report": {
    "chain": "btc",
    "network": "mainnet",
    "scannedAt": "2026-12-13T15:00:00.000Z",
    "totalAddresses": 1,
    "exposedAddresses": 1,
    "quantumExposureScore": 100,
    "hygieneGrade": "F",
    "totalBalanceSmallestUnit": "400345142",
    "totalBalanceFormatted": "4.00345142 BTC",
    "exposedBalanceSmallestUnit": "400345142",
    "exposedBalanceFormatted": "4.00345142 BTC",
    "exposedPercentage": 100,
    "addresses": [
      {
        "address": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        "chain": "btc",
        "scriptOrAccountType": "P2WPKH",
        "balanceSmallestUnit": "400345142",
        "balanceFormatted": "4.00345142 BTC",
        "outgoingTxCount": 434,
        "incomingTxCount": 438,
        "pubkeyExposed": true,
        "addressReused": true,
        "riskLevel": "critical",
        "exposureReason": "BTC_SPENT_PUBKEY_EXPOSED",
        "explanation": "Address has spent 434 time(s), revealing its public key in witness/scriptSig while still holding 4.00345142 BTC."
      }
    ]
  },
  "attestation": {
    "algorithm": "ML-DSA-65",
    "hashAlgorithm": "SHA3-256",
    "prevHash": "0000000000000000...",
    "rowHash": "8f3a1c...",
    "signatureHex": "a94e...",
    "publicKeyHex": "e412...",
    "signedAt": "2026-12-13T15:00:00.000Z"
  },
  "certificateUrl": "/v1/attestations/aud_a26264ed-2d0"
}
```

---

### `GET /v1/exposure/btc/:address`
Fast HIBP-style single Bitcoin address lookup.

**Query Parameters:** `?network=mainnet|testnet` (default `mainnet`).

```bash
curl -H "x-api-key: qh_live_YOUR_KEY" \
  "https://quantum-hygiene.vercel.app/v1/exposure/btc/bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
```

---

### `GET /v1/exposure/evm/:addressOrEns`
Fast single EVM address or ENS lookup. Automatically inspects:
- Native ETH/L2 balance & `nonce` (`nonce > 0` exposes `secp256k1` pubkey via `ecrecover`),
- **Cross-chain nonce correlation** across Ethereum, Arbitrum, Optimism, Base, and Polygon,
- **EIP-7702** delegated EOA bytecode (`0xef0100...`),
- **Safe Multisig** owner discovery (`getOwners()`), and
- Mainnet **ERC-20** token balances (`USDC`, `USDT`, `WETH`, `WBTC`, `DAI`).

**Query Parameters:** `?network=ethereum|arbitrum|optimism|base|polygon|sepolia` (default `ethereum`).

```bash
curl "https://quantum-hygiene.vercel.app/v1/exposure/evm/vitalik.eth?network=ethereum"
```

---

### `POST /v1/verify-destination`
**Exchange & Withdrawal Freshness Gate.** Verifies on-chain that a destination address has **never exposed a public key** (`spent_txo_count === 0` on BTC, `nonce === 0` across EVM chains, and not Taproot `P2TR`).

**Request Body:**
```json
{
  "chain": "btc",
  "address": "bc1q...",
  "network": "mainnet"
}
```

**Response (`200 OK`):**
```json
{
  "address": "bc1q...",
  "chain": "btc",
  "network": "mainnet",
  "isFresh": true,
  "outgoingCount": 0,
  "incomingCount": 0,
  "reason": "Verified fresh single-use address (0 prior transactions, public key completely unexposed)."
}
```

---

### `GET /v1/attestations/:auditId`
Fetches a public, offline-verifiable **NIST FIPS 204 (`ML-DSA-65`)** + `SHA3-256` hash-chained Hygiene Certificate.

```bash
curl "https://quantum-hygiene.vercel.app/v1/attestations/aud_a26264ed-2d0"
```

---

## 2. Notify Me & Watchtower Endpoints

### `POST /v1/notify/subscribe`
Creates a pending double opt-in Watchtower subscription and emails a 72-hour confirmation link.

**Request Body (Exposure / Reuse Alert):**
```json
{
  "email": "security@example.com",
  "ruleType": "address_reuse",
  "address": "bc1q..."
}
```

**Request Body (Low-Fee Sweep Window Alert):**
```json
{
  "email": "security@example.com",
  "ruleType": "low_fee_window",
  "chain": "btc",
  "thresholdValue": 5
}
```

**Response (`200 OK`):**
```json
{
  "ok": true,
  "pendingConfirmation": true
}
```

### `GET /v1/notify/confirm?token=<rawToken>`
Activates the subscription, baselines the watched address/xpub in SQLite (`watch_address_state`), sends an active-status email with a 1-click unsubscribe link, and redirects (`302`) to `/?notify=confirmed`.

### `GET /v1/notify/unsubscribe?sub=<subId>&token=<hmacToken>`
Also supports `POST /v1/notify/unsubscribe` (RFC 8058 `List-Unsubscribe-Post`). Verifies the keyed `SHA3-256` token in constant time, deletes the subscription and orphaned watch-only wallet, and redirects to `/?notify=unsubscribed`.

### `POST /v1/cron/watchtower`
Triggers a full Watchtower pass across **all verified workspaces** (used by `.github/workflows/watchtower.yml` every 30 minutes).
- If `WATCHTOWER_CRON_SECRET` is set on the server, pass `x-cron-secret: <secret>` or `Authorization: Bearer <secret>`.

**Response (`200 OK`):**
```json
{
  "ok": true,
  "checkedWallets": 12,
  "checkedSubscriptions": 18,
  "triggeredAlerts": 1,
  "errors": 0,
  "timestamp": "2026-12-13T15:30:00.000Z"
}
```

### `GET /v1/health`
Returns server liveness, configured email delivery mode (`"resend"` vs `"console"`), Watchtower interval, active verified subscription count, and active PQC algorithms.

---

## 3. Workspace, PQC & Key Management Endpoints

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /api/pqc/public-keys` | Public | Server's `ML-DSA-65` public key + `X25519` & `ML-KEM-768` transport public keys |
| `GET /api/stats/global` | Public | Global counters (`totalAuditsRun`, `totalAddressesChecked`, `activeAlertSubscriptions`, etc.) |
| `POST /api/auth/magic-link` | Public | Send one-time passwordless login token (`{ "email": "..." }`) |
| `POST /api/auth/verify-magic-link` | Public | Exchange token for an `ML-DSA-65` signed Bearer session token |
| `POST /api/auth/wallet-challenge` | Public | Issue SIWE-style wallet sign-in nonce |
| `POST /api/auth/verify-wallet` | Public | Verify `eth_sign` signature and issue `ML-DSA-65` session token |
| `GET /api/keys` | Session/Key | List API keys in workspace |
| `POST /api/keys` | Session/Key | Create new `qh_live_...` API key (`{ "name": "Withdrawal Gate" }`) |
| `DELETE /api/keys/:id` | Session/Key | Revoke an API key immediately |
| `GET /api/wallets` | Session/Key | List saved watch-only wallets |
| `POST /api/wallets` | Session/Key | Save watch-only wallet (accepts plain `{ label, input }` or **Hybrid `X25519+ML-KEM-768`** `{ envelope }`) |
| `DELETE /api/wallets/:id` | Session/Key | Delete watch-only wallet |
| `GET /api/audits` | Session/Key | List recent hash-chained audit runs |
| `GET /api/migrations` | Session/Key | List saved sweep plans & `ML-DSA-65` payload proofs |
| `POST /api/migrations` | Session/Key | Persist an unsigned PSBT / EVM batch plan and receive a detached `ML-DSA-65` signature |
| `PATCH /api/migrations/:id` | Session/Key | Update migration status (`exported`, `broadcasted`, `confirmed`) and `txids` |
| `GET /api/alerts` | Session/Key | List workspace alert subscriptions and historical `alert_events` |
| `POST /api/alerts` | Session/Key | Create a workspace alert rule (supports `"channel": "webhook"` with an HTTPS destination URL) |
| `DELETE /api/alerts/:id` | Session/Key | Delete an alert subscription |
| `POST /api/watchtower/run` | Session/Key | Run an immediate Watchtower pass for the caller's workspace |

---

## 4. Code Examples

### TypeScript / Node.js — Pre-Withdrawal Destination Gate
```ts
const API = 'https://quantum-hygiene.vercel.app';

async function assertQuantumSafeDestination(chain: 'btc' | 'evm', address: string) {
  const res = await fetch(`${API}/v1/verify-destination`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': process.env.QH_API_KEY!,
    },
    body: JSON.stringify({ chain, address, network: chain === 'btc' ? 'mainnet' : 'ethereum' }),
  });
  const data = await res.json();
  if (!res.ok || !data.isFresh) {
    throw new Error(`Blocked unsafe destination ${address}: ${data.reason || data.error}`);
  }
  return data;
}
```

### Python — Audit an Address & Check Score
```python
import requests

API = "https://quantum-hygiene.vercel.app"
headers = {"x-api-key": "qh_live_YOUR_KEY"}

resp = requests.post(
    f"{API}/v1/exposure/check",
    json={"input": "vitalik.eth", "evmNetwork": "ethereum"},
    headers=headers,
    timeout=30,
)
resp.raise_for_status()
data = resp.json()

print("Grade:", data["report"]["hygieneGrade"])
print("Score:", data["report"]["quantumExposureScore"])
print("Exposed:", data["report"]["exposedBalanceFormatted"])
print("Certificate:", f"{API}{data['certificateUrl']}")
```

### Offline Verification of `ML-DSA-65` Certificates (Zero Trust)
You can verify any certificate from `GET /v1/attestations/:auditId` completely offline using `@quantum-hygiene/core` (or `@noble/post-quantum`):

```ts
import { verifyPqcAttestation } from '@quantum-hygiene/core';

const cert = await fetch('https://quantum-hygiene.vercel.app/v1/attestations/aud_a26264ed-2d0').then(r => r.json());
const isValid = verifyPqcAttestation(JSON.stringify(cert.report), cert.attestation);
console.log('NIST FIPS 204 ML-DSA-65 valid:', isValid);
```

### Hybrid `X25519 + ML-KEM-768` Encrypted Watchlist Upload
Protect watch-only `xpub` uploads in transit against *Harvest Now, Decrypt Later*:

```ts
import { sealHybridKemEnvelope } from '@quantum-hygiene/core';

const API = 'https://quantum-hygiene.vercel.app';
const keys = await fetch(`${API}/api/pqc/public-keys`).then(r => r.json());

const envelope = await sealHybridKemEnvelope(
  JSON.stringify({ label: 'Coldcard Treasury', input: 'zpub6r...' }),
  keys.x25519PublicKeyHex,
  keys.mlKem768PublicKeyHex
);

await fetch(`${API}/api/wallets`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.QH_API_KEY! },
  body: JSON.stringify({ envelope }),
});
```

---

## 5. Webhook Payload Schema

When you create a workspace alert with `"channel": "webhook"` and `"destination": "https://your-app.com/webhooks/qh"`, Quantum Hygiene sends an HTTP `POST` JSON payload:

```json
{
  "source": "quantum-hygiene-watchtower",
  "subject": "Quantum Hygiene alert: deposit to an exposed address",
  "body": "• bc1q... received a new deposit even though its public key is already exposed...",
  "timestamp": "2026-12-13T15:30:01.412Z"
}
```
