# `;-- quantum hygiene`

> **The "Have I Been Pwned" for Post-Quantum Cryptocurrency Security.**
> Check if your Bitcoin or Ethereum address has an exposed `secp256k1` public key on-chain, get alerted automatically via **Notify Me** if exposure changes or fees drop, verify **NIST FIPS 204 (`ML-DSA-65`)** Hygiene Certificates, and sweep exposed funds into fresh single-use addresses with a **100% client-side, zero-private-key** 3-step wallet-guided workflow.

### Live Deployment
- **Web App (Vercel):** https://quantum-hygiene.vercel.app
- **Hosted API & 24/7 Watchtower (VPS, port `8787`):** `http://109.176.197.43:8787` (proxied via Vercel `/api/*` and `/v1/*`)
- **Database:** Supabase PostgreSQL 17 (with automatic SQLite fallback for local dev & tests)
- **Source Code:** https://github.com/Gifted87/quantum-hygiene

---

## Why This Exists

Right now, the most immediate quantum threat to cryptocurrency holders isn't broken blockchains or broken hash functions—it's **reused and spent addresses with exposed public keys** (roughly 33% of BTC and massive amounts of ETH sit in exposed addresses).

- **Quantum-safe at rest:** A fresh, unspent Bitcoin `P2WPKH` (`bc1q...`) address or an unused Ethereum EOA (`nonce = 0`) hides its public key behind a cryptographic hash (`RIPEMD-160(SHA-256)` or `Keccak-256`).
- **Quantum-exposed:** The moment you spend from a Bitcoin address or sign a single outgoing Ethereum transaction (`nonce > 0`), your raw `secp256k1` public key is permanently broadcast on-chain, making any remaining or newly deposited funds vulnerable to Shor's algorithm.
- **How Quantum Hygiene fixes it:** Paste any address, `xpub`/`ypub`/`zpub`, Output Descriptor, `0x` address, or ENS name (`vitalik.eth`) to get an instant factual verdict, then rotate exposed funds into a verified fresh (`0` prior spends) single-use address inside your own wallet.

---

## Key Features

### 1. Have I Been Pwned–Style Instant Public Checker (`packages/web`)
- **Single-Input Smart Detection:** Automatically detects Bitcoin mainnet/testnet addresses, `xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub`, Output Descriptors, `0x` EVM addresses, and `*.eth` ENS names.
- **Full-Bleed Verdict Bands:**
  - **Exposed (`Oh no — exposed!`):** Crimson banner showing exact exposed balance, Hygiene Grade (`A+`–`F`), Quantum Exposure Score (`0`–`100`), and an inline **3-Step Wallet-Guided Sweep** right inside the verdict.
  - **Safe (`Good news — no exposure found!`):** Emerald banner with confetti and an inline **Notify Me** subscription bar.
- **Live On-Chain Data (Zero Mocks):** Queries real Bitcoin Esplora endpoints with automatic multi-host failover (`blockstream.info`, `mempool.emzy.de`, `mempool.space`) and live Ethereum/L2 JSON-RPC (`ethereum`, `arbitrum`, `optimism`, `base`, `polygon`, `sepolia`).

### 2. 3-Step Wallet-Guided Non-Custodial Sweep (`OneClickSweep`)
Designed so both beginners and hardware-wallet power users can rotate exposed funds without ever exposing a private key:
- **Step 1 — Pick Your Wallet:** Tailored button-by-button instructions for **Ledger, Trezor, Sparrow, Coldcard, BlueWallet, Electrum** (BTC) and **MetaMask/Rabby, Ledger/Trezor, Safe Multisig, Coinbase/Mobile** (EVM). If you scan an `xpub`, your next unused receive address is auto-derived and pre-filled.
- **Step 2 — Live On-Chain Freshness Gate + Simple vs. Advanced Mode:**
  - Every destination address is verified on-chain (`spent_txo_count === 0` / `nonce === 0`, blocking Taproot `P2TR` and already-spent addresses).
  - **Simple Mode (BTC):** Copyable safe destination + scannable QR + exact **Send Max** checklist for Ledger Live, Trezor Suite, or mobile wallets—no `.psbt` jargon required.
  - **Advanced Mode (BTC):** Builds unsigned **BIP174 `.psbt`** files locally in the browser (including `nonWitnessUtxo` for legacy `P2PKH`, `bip32Derivation`, BIP125 RBF, Consolidated or **1-to-1 Privacy Rotation** to avoid CIOH linking, air-gapped BC-UR QR, and detached `ML-DSA-65` integrity proof).
  - **EVM Mode:** Builds ordered batch transfers (automatically sweeping **ERC-20 tokens before native ETH** so gas never runs out) with 1-click browser wallet signing (`eth_sendTransaction`) and **Safe Transaction Builder JSON** export.
- **Step 3 — Re-Check & Confirm:** One-click **`I sent it — Re-check my address →`** button verifies the old address drops to `0` balance and flips to safe.

### 3. Notify Me Watchtower (`packages/server`)
Production-ready continuous monitoring modeled after HIBP's *Notify Me*:
- **Double Opt-In Confirmation:** Subscriptions start inactive (`verified = 0`) until the recipient clicks the 72-hour one-time confirmation link (rate-limited to 5 requests/email/hour to prevent inbox abuse).
- **Baseline + State-Delta Detection:** Snapshots per-address balance, incoming count, and exposure state in SQLite (`watch_address_state`) and only alerts when:
  - A watched address **flips** from unexposed → exposed while holding funds,
  - An **already-exposed address receives a new deposit** (accidental reuse), or
  - Network fees cross below your target threshold (**edge-triggered** with a configurable 24-hour cooldown).
- **All-Workspace Background Scheduler:** Polls every verified subscription across all workspaces every 30 minutes (`WATCHTOWER_INTERVAL_MINS`), with Resend email delivery (`RESEND_API_KEY`) and RFC 8058 **1-click unsubscribe** links.

### 4. Practical Post-Quantum Cryptography (Zero Heavy Encryption at Rest)
Because **no private keys, seed phrases, or `xprv`s ever touch the app or database**, SQLite stores fast, plain relational watch-only tables while NIST PQC protects integrity and transit:
- **NIST FIPS 204 (`ML-DSA-65`):** Signs every audit certificate (`/v1/attestations/:id`), detached PSBT/batch proofs, and stateless user session tokens.
- **NIST FIPS 203 (`X25519 + ML-KEM-768` Hybrid Envelope):** Seals watch-only `xpub`/descriptor uploads in transit against *Harvest Now, Decrypt Later* interception.
- **`SHA3-256` Hash Chaining:** Links sequential `audit_runs` rows in SQLite (`row_hash = SHA3-256(prev_hash || canonical_report)`) for tamper-evident audit history.

---

## Monorepo Architecture

| Package | Responsibility | Key Tech |
| :--- | :--- | :--- |
| **`packages/core`** | BTC `xpub`/descriptor derivation, Esplora failover scanner, BIP174 PSBT builder (Consolidated + 1-to-1 Privacy + RBF), EVM cross-chain/EIP-7702/ERC-20/Safe scanner, and NIST PQC primitives (`ML-DSA-65`, `X25519+ML-KEM-768`, `SHA3-256`). | TypeScript, `bitcoinjs-lib`, `bip32`, `ethers` v6, `@noble/post-quantum`, `@noble/hashes`, `@noble/curves` |
| **`packages/server`** | Hosted REST API, 24/7 multi-workspace Watchtower scheduler, double opt-in & 1-click unsubscribe, passwordless magic-link & wallet auth (`ML-DSA-65` tokens), Developer API key gateway, and dual **Supabase PostgreSQL (`pg`) / SQLite (`node:sqlite`)** persistence. | Node.js 24/26, Hono, `pg`, `node:sqlite`, `nodemailer` |
| **`packages/web`** | Mobile-responsive Have I Been Pwned–modeled web application (`Poppins` + `IBM Plex Mono`) with 3-step wallet-guided sweeps, interactive Developer API docs, and offline `ML-DSA-65` certificate verification. | React 18, Vite 5, Tailwind CSS, `Poppins` + `IBM Plex Mono`, `qrcode` |
| **`packages/cli`** | Terminal exposure auditor, hosted API client, offline `ML-DSA-65` certificate verifier (`verify`), and BIP174 PSBT / EVM batch generator (`--privacy-mode one-to-one`). | `commander`, `chalk` |

---

## Local Development

### Prerequisites
- **Node.js 22.5+ / 26+** (uses built-in `node:sqlite` `DatabaseSync` — zero native C++ build tools required)

### 1. Install, Build & Test
```bash
npm install
npm run build
npm test
```

### 2. Run Locally
```bash
# Terminal 1: Start Hono + SQLite + Watchtower API on http://localhost:8787
npm run start:server

# Terminal 2: Start Vite Web UI on http://localhost:5173 (proxies /api and /v1 to :8787)
npm run dev:web
```

### 3. CLI Usage
```bash
# Instant auto-detect exposure check (local or via hosted API)
npm run cli -- check bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
npm run cli -- check vitalik.eth --api http://localhost:8787

# Verify any ML-DSA-65 signed Quantum Hygiene Certificate offline
npm run cli -- verify http://localhost:8787/v1/attestations/aud_xxxxxxxxxxxx

# Build privacy-preserving 1-to-1 BIP174 PSBTs with live destination freshness verification
npm run cli -- sweep --chain btc --xpub zpub6r... --privacy-mode one-to-one --to bc1qfresh1...,bc1qfresh2...
```

---

## Deployment Guide (VPS Backend + Supabase Postgres + Vercel Frontend)

### Option A (Live Setup): Dedicated VPS + Supabase PostgreSQL + Vercel
1. **Database (Supabase PostgreSQL 17):**
   - Copy the **Transaction Pooler** URI (port `6543`, IPv4-compatible) from your Supabase project and set it as `DATABASE_URL` (URL-encode any special characters in the password such as `?` → `%3F`). All 13 tables & indexes are created automatically on first boot.
2. **Backend (`packages/server`) on Ubuntu VPS (port `8787`, `systemd`):**
   - Runs 24/7 as `/etc/systemd/system/quantum-hygiene.service` in `/opt/quantum-hygiene` with `/opt/quantum-hygiene/.env` (`chmod 600`), keeping the 30-minute Watchtower scheduler and Gmail SMTP (`smtp.gmail.com:465`) active without sleeping:
   ```bash
   cd /opt/quantum-hygiene && git pull origin main
   npm ci && npm run build --workspace=@quantum-hygiene/core && npm run build --workspace=@quantum-hygiene/server
   systemctl restart quantum-hygiene
   ```
3. **Frontend (`packages/web`) on Vercel:**
   - `vercel.json` builds `@quantum-hygiene/core` + `@quantum-hygiene/web` and proxies `/api/*` and `/v1/*` directly to the VPS on port `8787`:
   ```bash
   vercel --prod --yes
   ```

### Option B: Single Server / Docker + Litestream
Run the `Dockerfile` on a single VPS/Fly.io machine behind Caddy/Nginx (serving `packages/web/dist` as static files and proxying `/api` + `/v1` to `localhost:8787`), paired with `litestream.yml` for continuous 10-second SQLite WAL backups to Cloudflare R2 or AWS S3.

---

## Environment Variables (`packages/server`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8787` | HTTP port for the Hono API server |
| `DATABASE_URL` | *(unset)* | Supabase / PostgreSQL connection string (uses local SQLite when unset) |
| `QH_DB_PATH` | `./quantum-hygiene.db` | Local SQLite database path (when `DATABASE_URL` is unset) |
| `QH_PUBLIC_URL` | `http://localhost:5173` | Public frontend URL used in email confirmation, alert, and unsubscribe links |
| `SMTP_USER` / `SMTP_PASS` | *(unset)* | Gmail / SMTP credentials for outbound email (`smtp.gmail.com:465` TLS by default) |
| `RESEND_API_KEY` | *(unset)* | Optional Resend HTTPS API key (prioritized over SMTP when set) |
| `BREVO_API_KEY` | *(unset)* | Optional Brevo HTTPS API key (prioritized over SMTP when set) |
| `QH_FROM_EMAIL` | `Quantum Hygiene <alerts@quantumhygiene.io>` | Sender address for Watchtower & sign-in emails |
| `WATCHTOWER_INTERVAL_MINS` | `30` | Minutes between in-process Watchtower passes (`0` disables in-process polling) |
| `WATCHTOWER_CRON_SECRET` | *(unset)* | Shared secret required in `x-cron-secret` header for `POST /v1/cron/watchtower` |
| `QH_FEE_ALERT_COOLDOWN_HOURS` | `24` | Minimum hours between repeated low-fee window alerts |

---

## REST API Reference

See the full developer manual in **[docs/API.md](docs/API.md)** (and the interactive **API** tab in the web app) for complete request/response JSON schemas, authentication headers, rate limits, `cURL` / TypeScript / Python examples, offline `ML-DSA-65` certificate verification, and `X25519 + ML-KEM-768` envelope encryption.

| Endpoint | Description |
| :--- | :--- |
| `GET /v1/health` | Live liveness, email provider mode (`resend`/`console`), and Watchtower status |
| `POST /v1/cron/watchtower` | All-workspace Watchtower cron trigger (used by `.github/workflows/watchtower.yml`) |
| `POST /v1/exposure/check` | Auto-detect BTC address, `xpub`, descriptor, EVM `0x`, or ENS; returns live report + `ML-DSA-65` attestation |
| `GET /v1/exposure/btc/:address` | Instant single BTC address lookup |
| `GET /v1/exposure/evm/:addressOrEns` | Instant EVM / ENS + EIP-7702 + cross-chain + ERC-20 exposure lookup |
| `POST /v1/verify-destination` | Live on-chain destination freshness check (`0` prior spends / `nonce = 0`) |
| `GET /v1/attestations/:auditId` | Public verifiable `ML-DSA-65` + `SHA3-256` Hygiene Certificate |
| `POST /v1/notify/subscribe` | Public *Notify Me* subscription (sends 72h double opt-in confirmation link) |
| `GET /v1/notify/confirm?token=...` | Confirms subscription, snapshots baseline state, and activates alerts |
| `GET/POST /v1/notify/unsubscribe?sub=...&token=...` | RFC 8058 1-click unsubscribe (removes subscription + watch-only record) |
| `GET /api/pqc/public-keys` | Server's `ML-DSA-65` and `X25519+ML-KEM-768` public keys |
| `POST /api/auth/magic-link` & `/verify-magic-link` | Passwordless email login issuing `ML-DSA-65` signed session tokens |
| `GET/POST/DELETE /api/keys` | Manage `qh_live_...` Developer API keys (stored as `SHA3-256` hashes) |
| `GET/POST/DELETE /api/wallets` | Manage watch-only wallets (supports `X25519+ML-KEM-768` encrypted envelopes) |
| `POST /api/watchtower/run` | Trigger an immediate Watchtower pass for the current workspace |
