# Quantum Hygiene — Non-Custodial Public-Key Exposure Auditor & Address Rotation Tool

A non-custodial **Web UI** and **CLI** that scans Bitcoin (`xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub` or address lists) and EVM (Ethereum, Arbitrum, Optimism, Base, Polygon, Sepolia) wallets for **on-chain public-key exposure**, computes an exact **Quantum Exposure Score (0–100)** and **Hygiene Grade (A+ to F)**, and constructs ready-to-sign **BIP174 PSBTs** or **EVM Batch Sweeps** to rotate funds into fresh, unexposed, single-use addresses with **zero private key exposure**.

---

## Table of Contents

- [Why Quantum Hygiene? (Threat Model)](#why-quantum-hygiene-threat-model)
- [Exposure Classification Matrix](#exposure-classification-matrix)
- [Quantum Exposure Score & Hygiene Grade](#quantum-exposure-score--hygiene-grade)
- [Non-Custodial Security Guarantees](#non-custodial-security-guarantees)
- [Monorepo Architecture](#monorepo-architecture)
- [Installation & Build](#installation--build)
- [CLI Reference](#cli-reference)
- [Web UI Guide](#web-ui-guide)
- [Core SDK Reference](#core-sdk-reference)
- [Testing](#testing)

---

## Why Quantum Hygiene? (Threat Model)

The most immediate quantum computing threat to Bitcoin and Ethereum is **not** breaking SHA-256 or Keccak-256—it is **address reuse and spent addresses with exposed ECDSA/Schnorr (`secp256k1`) public keys**:

1. **Hashed Addresses at Rest (Quantum-Resistant Today):**
   - An unspent Bitcoin `P2PKH` (`1...`), `P2WPKH` (`bc1q...`), or `P2SH` (`3...`) address only publishes `RIPEMD160(SHA256(pubkey))` on-chain.
   - An EVM EOA (`0x...`) with `nonce === 0` only publishes the last 20 bytes of `Keccak256(pubkey)` on-chain.
   - Reversing these hashes requires preimage attacks (where Grover's algorithm only offers a quadratic speedup, leaving 128-bit/160-bit hashes resilient).

2. **Exposed Public Keys (Vulnerable to Shor's Algorithm):**
   - **Bitcoin Spending Exposure:** The moment you spend from a `P2PKH`, `P2WPKH`, or `P2SH-P2WPKH` address, your raw `secp256k1` public key is broadcast in the transaction's `scriptSig` or `witness`. Any remaining UTXOs on that address—or future funds sent to it—have their public key permanently exposed on-chain.
   - **Bitcoin Taproot (`P2TR`) & `P2PK`:** `P2TR` (`bc1p...`) encodes a 32-byte tweaked x-only public key directly in `scriptPubKey` at rest. Legacy `P2PK` embeds the raw public key in `scriptPubKey`.
   - **EVM `nonce > 0` Exposure:** The moment an EVM EOA signs its first outgoing transaction (`nonce > 0`), its `secp256k1` public key is mathematically recoverable from the `(v, r, s)` ECDSA signature via `ecrecover`.

**Quantum Hygiene** automates the audit of every address/UTXO and builds a single batched rotation transaction to sweep exposed funds into fresh, unexposed, single-use addresses.

---

## Exposure Classification Matrix

### Bitcoin

| Script / State | Pubkey On-Chain? | Risk Level | Explanation |
| :--- | :--- | :--- | :--- |
| `P2PK` | **Yes** (in `scriptPubKey`) | `CRITICAL` | Raw ECDSA public key is directly embedded in the locking script. |
| `P2PKH` / `P2WPKH` / `P2SH` (`spent_txo_count > 0`, `balance > 0`) | **Yes** (in `scriptSig` / `witness`) | `CRITICAL` / `HIGH` | Spending revealed the public key; remaining or reused UTXOs are exposed. |
| `P2TR` (Taproot) | **Yes** (tweaked x-only key) | `MEDIUM` / `HIGH` | Output script contains a 32-byte tweaked public key at rest. |
| `P2PKH` / `P2WPKH` / `P2SH` (`spent_txo_count === 0`) | **No** (hashed only) | `SAFE` | Only a cryptographic hash is on-chain; quantum-safe at rest. |
| Empty (`balance === 0`, `spent === 0`) | **No** | `SAFE` | Unused address. |

### EVM (Ethereum, Arbitrum, Optimism, Base, Polygon, Sepolia)

| Account Type / Nonce | Pubkey On-Chain? | Risk Level | Explanation |
| :--- | :--- | :--- | :--- |
| EOA (`nonce >= 5`, `balance > 0`) | **Yes** (via `ecrecover`) | `CRITICAL` | Heavily reused EOA with public key recoverable from historical signatures. |
| EOA (`1 <= nonce < 5`, `balance > 0`) | **Yes** (via `ecrecover`) | `HIGH` | EOA has signed outgoing tx(s); public key is recoverable on-chain. |
| EOA (`nonce === 0`) | **No** (`Keccak256` hash) | `SAFE` | Fresh EOA; only the 20-byte address hash is on-chain. |
| Smart Contract (`code !== 0x`) | **No** (at contract address) | `SAFE` | Contract account has no single EOA key (signer EOAs should still be audited). |

---

## Quantum Exposure Score & Hygiene Grade

The **Quantum Exposure Score** (`0` = fully quantum-safe, `100` = maximum exposure) is weighted by the proportion of total portfolio value sitting in exposed addresses, modulated by risk severity (`critical = 1.0`, `high = 0.85`, `medium = 0.45`, `safe = 0.0`) and an address-reuse penalty:

| Score | Grade | Interpretation |
| :--- | :--- | :--- |
| `0` | `A+` | Zero exposed value at rest. |
| `1 – 15` | `A` | Minimal exposure. |
| `16 – 35` | `B` | Moderate exposure; schedule rotation. |
| `36 – 60` | `C` | Significant value in exposed addresses. |
| `61 – 80` | `D` | High exposure; rotate funds promptly. |
| `81 – 100` | `F` | Critical exposure; nearly all funds sit behind exposed public keys. |

---

## Non-Custodial Security Guarantees

- **Zero Private Key Exposure:** Neither the CLI nor the Web UI ever asks for, stores, or transmits seed phrases (`xprv`), WIF keys, or private keys.
- **100% Client-Side Execution:** All address derivation, exposure classification, PSBT serialization, and EVM batch payload construction run locally in Node.js or the browser.
- **Hardware-Wallet-Ready BIP174 PSBTs:**
  - Automatically fetches raw transaction hex (`GET /tx/{txid}/hex`) for legacy `P2PKH` inputs to populate `nonWitnessUtxo` (preventing hardware-wallet signing rejections).
  - Populates `witnessUtxo` for SegWit (`P2WPKH`, `P2TR`, `P2SH-P2WPKH`) inputs.
  - Attaches `bip32Derivation` (`masterFingerprint`, derivation path, compressed `pubkey`) when scanning `xpub`/`ypub`/`zpub` keys for seamless signing in **Sparrow**, **Coldcard**, **Ledger**, and **Electrum**.
- **EVM Batching & Safe Support:** Generates unsigned EIP-1559 (`type: 2`) transactions deducting exact gas (`21000 * maxFeePerGas`) for direct EIP-1193 wallet signing, alongside **Safe Transaction Builder v1.0** batch JSON.

---

## Monorepo Architecture

```text
quantum-hygiene/
├── packages/
│   ├── core/          # @quantum-hygiene/core — Shared TypeScript engine
│   │   ├── src/btc.ts       # xpub/ypub/zpub derivation, Esplora scanner, BIP174 PSBT builder
│   │   ├── src/evm.ts       # EVM JSON-RPC scanner, EIP-1559 fee fetcher, Batch & Safe JSON builder
│   │   ├── src/scoring.ts   # Quantum Exposure Score & Hygiene Grade calculator
│   │   ├── src/presets.ts   # Real public mainnet address presets (no mocked balances/UTXOs)
│   │   ├── src/types.ts     # Shared TypeScript interfaces
│   │   └── src/core.test.ts # Node test suite
│   ├── cli/           # @quantum-hygiene/cli — Terminal CLI (`quantum-hygiene`)
│   │   └── src/index.ts
│   └── web/           # @quantum-hygiene/web — React + Vite + Tailwind + shadcn/ui + Geist UI
│       ├── src/App.tsx
│       └── src/components/ui/
└── package.json       # npm workspaces root
```

---

## Installation & Build

**Prerequisites:** Node.js `>= 20` and `npm`.

```bash
git clone https://github.com/Gifted87/quantum-hygiene.git
cd quantum-hygiene
npm install
npm run build
```

---

## CLI Reference

Run via `npm run cli -- <command>` (or install globally via `npm link` in `packages/cli` to invoke `quantum-hygiene` directly).

### `scan` — Audit On-Chain Public-Key Exposure

```bash
# Scan a Bitcoin xpub / ypub / zpub (with BIP84/49/44 auto-detection & gap-limit discovery)
npm run cli -- scan --chain btc --xpub zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs

# Scan specific Bitcoin addresses
npm run cli -- scan --chain btc --network mainnet --addresses bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq,bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh

# Scan live public mainnet BTC preset
npm run cli -- scan --chain btc --preset

# Scan EVM addresses (Ethereum, Arbitrum, Optimism, Base, Polygon, Sepolia)
npm run cli -- scan --chain evm --network ethereum --addresses 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045

# Output machine-readable JSON
npm run cli -- scan --chain btc --preset --json
```

### `sweep` — Build Ready-to-Sign PSBT or EVM Batch Sweep

```bash
# Build a BIP174 PSBT sweeping exposed BTC UTXOs into fresh address(es)
# (Automatically fetches live Mempool.space halfHourFee if --fee-rate is omitted)
npm run cli -- sweep --chain btc \
  --xpub zpub6r... \
  --to bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 \
  --out ./sweep.psbt

# Build an EVM batch sweep (auto-fetches live RPC EIP-1559 fees if --gas-price is omitted)
npm run cli -- sweep --chain evm --network ethereum \
  --addresses 0xYourExposedEOA \
  --to 0xYourFreshNonceZeroAddress \
  --out ./evm-sweep.json
```

#### CLI Options

| Flag | Description |
| :--- | :--- |
| `-c, --chain <chain>` | Target chain: `btc` or `evm` (default: `btc`) |
| `-n, --network <network>` | `mainnet`, `testnet`, `ethereum`, `arbitrum`, `optimism`, `base`, `polygon`, `sepolia` |
| `-a, --addresses <list>` | Comma-separated list of addresses |
| `-x, --xpub <key>` | Bitcoin extended public key (`xpub`, `ypub`, `zpub`, `tpub`, `upub`, `vpub`) |
| `-g, --gap-limit <n>` | Gap limit for xpub discovery (default: `5`) |
| `-r, --rpc <url>` | Custom EVM JSON-RPC URL or Esplora API base URL |
| `-t, --to <addresses>` | Fresh destination address(es) (comma-separated for BTC multi-output rotation) |
| `--fee-rate <satPerVb>` | BTC fee rate in sat/vB (defaults to live Mempool `halfHourFee`) |
| `--gas-price <gwei>` | EVM `maxFeePerGas` in Gwei (defaults to live RPC `getFeeData()`) |
| `--include-safe` | Also consolidate already-safe unexposed UTXOs/EOAs |
| `-o, --out <file>` | Write Base64 PSBT or EVM Batch JSON to disk |
| `--preset` | Scan real public mainnet example addresses live |
| `--json` | Output raw JSON |

---

## Web UI Guide

Start the local web application:

```bash
npm run dev:web
```

Open `http://localhost:5173/` in your browser.

### UI Stack & Features
- **Design System:** Built with **Tailwind CSS**, **shadcn/ui** components (`Card`, `Button`, `Badge`, `Tabs`, `Checkbox`, `Input`), **Radix UI** primitives, and **Geist / Geist Mono** (`tabular-nums`) typography.
- **Live Fee Telemetry:** Header bar and fee selector automatically pull live `sat/vB` tiers (`Economy`, `Standard`, `Priority`) from Mempool.space and `Gwei` gas data from EVM JSON-RPC.
- **Wallet Connect:** Connect MetaMask / Rabby / any EIP-1193 browser wallet on the EVM tab to audit your connected account and sign rotation transactions directly.
- **Granular Sweep Selection:** Filter by `All` or `Exposed`, toggle individual addresses via checkboxes, preview `Base64` / `Hex` PSBTs or `Safe Batch JSON`, and download `.psbt` / `.json` files.

---

## Core SDK Reference

`@quantum-hygiene/core` can be imported directly into other TypeScript/Node.js or browser applications:

- `scanBtcXpub({ xpub, gapLimit, apiUrl })` → `Promise<ScanReport>`
- `scanBtcAddresses({ addresses, network, apiUrl })` → `Promise<ScanReport>`
- `fetchLiveBtcFeeRates(network, apiUrl)` → `Promise<BtcFeeRates>`
- `buildSweepPsbt({ report, destinationAddresses, feeRateSatPerVb, includeSafeUtxos, selectedAddresses })` → `BtcPsbtResult`
- `scanEvmAddresses({ addresses, network, rpcUrl })` → `Promise<ScanReport>`
- `fetchLiveEvmFeeData(network, rpcUrl)` → `Promise<EvmFeeDataGwei>`
- `buildEvmBatchSweep({ report, destinationAddress, gasPriceGwei, priorityFeeGwei, includeSafeEoas, selectedAddresses })` → `EvmBatchSweepResult`

---

## Testing

```bash
npm test
```

Runs the `@quantum-hygiene/core` test suite covering hygiene grade calculation, BTC/EVM exposure classification, BIP84 `zpub` parsing, BIP174 PSBT generation with `bip32Derivation`, and EVM batch sweep + Safe JSON generation.
