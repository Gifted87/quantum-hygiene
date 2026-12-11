import * as bitcoin from 'bitcoinjs-lib';
import { BIP32Factory, BIP32Interface } from 'bip32';
import * as ecc from '@bitcoinerlab/secp256k1';
import bs58check from 'bs58check';
import {
  AddressAudit,
  BtcNetwork,
  BtcPsbtOutput,
  BtcPsbtResult,
  BtcUtxo,
  ExposureReason,
  RiskLevel,
  ScanReport,
} from './types.js';
import { buildScanReport, formatSatsToBtc } from './scoring.js';

bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);

// Version bytes for extended public keys
const XPUB_VERSIONS: Record<string, { targetVersion: number; scriptType: 'p2pkh' | 'p2sh-p2wpkh' | 'p2wpkh'; network: BtcNetwork }> = {
  xpub: { targetVersion: 0x0488b21e, scriptType: 'p2pkh', network: 'mainnet' },
  ypub: { targetVersion: 0x0488b21e, scriptType: 'p2sh-p2wpkh', network: 'mainnet' },
  zpub: { targetVersion: 0x0488b21e, scriptType: 'p2wpkh', network: 'mainnet' },
  tpub: { targetVersion: 0x043587cf, scriptType: 'p2pkh', network: 'testnet' },
  upub: { targetVersion: 0x043587cf, scriptType: 'p2sh-p2wpkh', network: 'testnet' },
  vpub: { targetVersion: 0x043587cf, scriptType: 'p2wpkh', network: 'testnet' },
};

export function getBitcoinJsNetwork(network: BtcNetwork): bitcoin.Network {
  return network === 'testnet' ? bitcoin.networks.testnet : bitcoin.networks.bitcoin;
}

export function getEsploraBaseUrl(network: BtcNetwork, customApiUrl?: string): string {
  if (customApiUrl) return customApiUrl.replace(/\/+$/, '');
  return network === 'testnet'
    ? 'https://mempool.space/testnet/api'
    : 'https://mempool.space/api';
}

/**
 * Normalizes xpub/ypub/zpub/tpub/upub/vpub into standard BIP32 xpub/tpub
 * so bip32.fromBase58() can parse it, while preserving detected scriptType & network.
 */
export function parseExtendedPubKey(extPub: string): {
  node: BIP32Interface;
  scriptType: 'p2pkh' | 'p2sh-p2wpkh' | 'p2wpkh';
  network: BtcNetwork;
  prefix: string;
} {
  const trimmed = extPub.trim();
  const prefix = trimmed.slice(0, 4).toLowerCase();
  const meta = XPUB_VERSIONS[prefix];
  if (!meta) {
    throw new Error(`Unsupported extended public key prefix "${prefix}". Expected xpub, ypub, zpub, tpub, upub, or vpub.`);
  }

  const decoded = Uint8Array.from(bs58check.decode(trimmed));
  const normalized = new Uint8Array(decoded.length);
  normalized.set(decoded);
  // Overwrite first 4 bytes with standard xpub (0x0488b21e) or tpub (0x043587cf)
  normalized[0] = (meta.targetVersion >>> 24) & 0xff;
  normalized[1] = (meta.targetVersion >>> 16) & 0xff;
  normalized[2] = (meta.targetVersion >>> 8) & 0xff;
  normalized[3] = meta.targetVersion & 0xff;

  const standardKey = bs58check.encode(normalized);
  const btcNet = getBitcoinJsNetwork(meta.network);
  const node = bip32.fromBase58(standardKey, btcNet);

  return {
    node,
    scriptType: meta.scriptType,
    network: meta.network,
    prefix,
  };
}

export function deriveAddressFromNode(
  childNode: BIP32Interface,
  scriptType: 'p2pkh' | 'p2sh-p2wpkh' | 'p2wpkh',
  network: BtcNetwork
): { address: string; scriptPubKeyHex: string; pubkeyHex: string } {
  const btcNet = getBitcoinJsNetwork(network);
  const pubkey = Buffer.from(childNode.publicKey);
  let payment: bitcoin.Payment;

  if (scriptType === 'p2wpkh') {
    payment = bitcoin.payments.p2wpkh({ pubkey, network: btcNet });
  } else if (scriptType === 'p2sh-p2wpkh') {
    const p2wpkh = bitcoin.payments.p2wpkh({ pubkey, network: btcNet });
    payment = bitcoin.payments.p2sh({ redeem: p2wpkh, network: btcNet });
  } else {
    payment = bitcoin.payments.p2pkh({ pubkey, network: btcNet });
  }

  if (!payment.address || !payment.output) {
    throw new Error('Failed to derive Bitcoin address from public key.');
  }

  return {
    address: payment.address,
    scriptPubKeyHex: Buffer.from(payment.output).toString('hex'),
    pubkeyHex: pubkey.toString('hex'),
  };
}

export function detectBtcScriptType(address: string, network: BtcNetwork): string {
  const btcNet = getBitcoinJsNetwork(network);
  try {
    const bech32 = bitcoin.address.fromBech32(address);
    if (bech32.version === 0) {
      return bech32.data.length === 20 ? 'P2WPKH' : 'P2WSH';
    }
    if (bech32.version === 1 && bech32.data.length === 32) {
      return 'P2TR';
    }
    return `SegWit-v${bech32.version}`;
  } catch {
    try {
      const b58 = bitcoin.address.fromBase58Check(address);
      if (b58.version === btcNet.pubKeyHash) return 'P2PKH';
      if (b58.version === btcNet.scriptHash) return 'P2SH';
      return 'Legacy';
    } catch {
      return 'Unknown';
    }
  }
}

export function getScriptPubKeyHexForAddress(address: string, network: BtcNetwork): string {
  const btcNet = getBitcoinJsNetwork(network);
  return Buffer.from(bitcoin.address.toOutputScript(address, btcNet)).toString('hex');
}

export function classifyBtcAddressExposure(params: {
  scriptType: string;
  balanceSats: number;
  fundedTxoCount: number;
  spentTxoCount: number;
}): {
  pubkeyExposed: boolean;
  addressReused: boolean;
  riskLevel: RiskLevel;
  exposureReason: ExposureReason;
  explanation: string;
} {
  const { scriptType, balanceSats, fundedTxoCount, spentTxoCount } = params;
  const addressReused = fundedTxoCount > 1 || (spentTxoCount > 0 && balanceSats > 0);

  if (balanceSats === 0 && spentTxoCount === 0) {
    return {
      pubkeyExposed: false,
      addressReused: false,
      riskLevel: 'safe',
      exposureReason: 'EMPTY_ADDRESS',
      explanation: 'Unused address with zero balance and no on-chain public key exposure.',
    };
  }

  if (scriptType === 'P2PK') {
    return {
      pubkeyExposed: true,
      addressReused,
      riskLevel: 'critical',
      exposureReason: 'P2PK_DIRECT_PUBKEY',
      explanation: 'P2PK embeds the raw ECDSA public key directly in scriptPubKey, making it immediately vulnerable to Shor\'s algorithm.',
    };
  }

  if (scriptType === 'P2TR') {
    return {
      pubkeyExposed: true,
      addressReused,
      riskLevel: spentTxoCount > 0 && balanceSats > 0 ? 'high' : 'medium',
      exposureReason: 'P2TR_TWEAKED_PUBKEY',
      explanation:
        'Taproot (P2TR) encodes a 32-byte tweaked x-only public key directly in the output script. Key-path spending is exposed at rest.',
    };
  }

  // P2PKH, P2WPKH, P2SH, P2WSH
  if (spentTxoCount > 0) {
    const isCritical = balanceSats > 0 && (spentTxoCount > 1 || fundedTxoCount > 1);
    return {
      pubkeyExposed: true,
      addressReused: true,
      riskLevel: balanceSats === 0 ? 'safe' : isCritical ? 'critical' : 'high',
      exposureReason: 'BTC_SPENT_PUBKEY_EXPOSED',
      explanation:
        balanceSats > 0
          ? `Address has spent ${spentTxoCount} time(s), revealing its public key in witness/scriptSig while still holding ${formatSatsToBtc(balanceSats)}.`
          : `Address previously spent funds (public key is public), but balance is 0 BTC. Do not reuse this address.`,
    };
  }

  return {
    pubkeyExposed: false,
    addressReused: fundedTxoCount > 1,
    riskLevel: 'safe',
    exposureReason: 'QUANTUM_SAFE_AT_REST',
    explanation: `Unspent ${scriptType} address: only a cryptographic hash of the public key is on-chain. Quantum-safe at rest.`,
  };
}

interface EsploraAddressResponse {
  address: string;
  chain_stats: {
    funded_txo_count: number;
    funded_txo_sum: number;
    spent_txo_count: number;
    spent_txo_sum: number;
    tx_count: number;
  };
  mempool_stats: {
    funded_txo_count: number;
    funded_txo_sum: number;
    spent_txo_count: number;
    spent_txo_sum: number;
    tx_count: number;
  };
}

interface EsploraUtxoResponse {
  txid: string;
  vout: number;
  value: number;
  status: {
    confirmed: boolean;
    block_height?: number;
  };
}

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return (await res.json()) as T;
}

async function fetchText(url: string): Promise<string> {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return (await res.text()).trim();
}

export interface BtcFeeRates {
  fastestFee: number;
  halfHourFee: number;
  hourFee: number;
  minimumFee: number;
}

export async function fetchLiveBtcFeeRates(
  network: BtcNetwork = 'mainnet',
  apiUrl?: string
): Promise<BtcFeeRates> {
  const baseUrl = getEsploraBaseUrl(network, apiUrl);
  return await fetchJson<BtcFeeRates>(`${baseUrl}/v1/fees/recommended`);
}

export async function auditSingleBtcAddress(params: {
  address: string;
  network: BtcNetwork;
  apiUrl?: string;
  derivationPath?: string;
  pubkeyHex?: string;
  masterFingerprintHex?: string;
}): Promise<AddressAudit> {
  const { address, network, apiUrl, derivationPath, pubkeyHex, masterFingerprintHex } = params;
  const baseUrl = getEsploraBaseUrl(network, apiUrl);
  const scriptType = detectBtcScriptType(address, network);

  const info = await fetchJson<EsploraAddressResponse>(`${baseUrl}/address/${address}`);
  const fundedCount = info.chain_stats.funded_txo_count + info.mempool_stats.funded_txo_count;
  const spentCount = info.chain_stats.spent_txo_count + info.mempool_stats.spent_txo_count;
  const fundedSum = info.chain_stats.funded_txo_sum + info.mempool_stats.funded_txo_sum;
  const spentSum = info.chain_stats.spent_txo_sum + info.mempool_stats.spent_txo_sum;
  const balanceSats = Math.max(0, fundedSum - spentSum);

  let utxos: BtcUtxo[] = [];
  if (balanceSats > 0) {
    try {
      const rawUtxos = await fetchJson<EsploraUtxoResponse[]>(`${baseUrl}/address/${address}/utxo`);
      const scriptPubKeyHex = getScriptPubKeyHexForAddress(address, network);

      utxos = await Promise.all(
        rawUtxos.map(async (u) => {
          let nonWitnessUtxoHex: string | undefined;
          if (scriptType === 'P2PKH') {
            nonWitnessUtxoHex = await fetchText(`${baseUrl}/tx/${u.txid}/hex`);
          }
          return {
            txid: u.txid,
            vout: u.vout,
            valueSats: u.value,
            status: u.status,
            nonWitnessUtxoHex,
            scriptPubKeyHex,
            address,
            derivationPath,
            pubkeyHex,
            masterFingerprintHex,
          };
        })
      );
    } catch {
      // Esplora returns HTTP 400 on mega-addresses with >50k UTXOs; keep audit metadata intact
      utxos = [];
    }
  }

  const classification = classifyBtcAddressExposure({
    scriptType,
    balanceSats,
    fundedTxoCount: fundedCount,
    spentTxoCount: spentCount,
  });

  return {
    address,
    chain: 'btc',
    scriptOrAccountType: scriptType,
    derivationPath,
    pubkeyHex,
    balanceSmallestUnit: balanceSats.toString(),
    balanceFormatted: formatSatsToBtc(balanceSats),
    outgoingTxCount: spentCount,
    incomingTxCount: fundedCount,
    pubkeyExposed: classification.pubkeyExposed,
    addressReused: classification.addressReused,
    riskLevel: classification.riskLevel,
    exposureReason: classification.exposureReason,
    explanation: classification.explanation,
    utxos,
  };
}

export async function scanBtcAddresses(params: {
  addresses: string[];
  network?: BtcNetwork;
  apiUrl?: string;
}): Promise<ScanReport> {
  const network = params.network ?? 'mainnet';
  const uniqueAddrs = Array.from(new Set(params.addresses.map((a) => a.trim()).filter(Boolean)));
  if (uniqueAddrs.length === 0) {
    throw new Error('No valid Bitcoin addresses provided.');
  }

  const audits: AddressAudit[] = [];
  for (const addr of uniqueAddrs) {
    const audit = await auditSingleBtcAddress({
      address: addr,
      network,
      apiUrl: params.apiUrl,
    });
    audits.push(audit);
  }

  return buildScanReport({
    chain: 'btc',
    network,
    addresses: audits,
  });
}

export async function scanBtcXpub(params: {
  xpub: string;
  gapLimit?: number;
  apiUrl?: string;
}): Promise<ScanReport> {
  const { node, scriptType, network } = parseExtendedPubKey(params.xpub);
  const masterFingerprintHex = Buffer.from(node.fingerprint).toString('hex');
  const gapLimit = params.gapLimit ?? 5;
  const audits: AddressAudit[] = [];
  const suggestedFreshAddresses: string[] = [];

  // Scan external (0) and internal/change (1) chains
  for (const chainIndex of [0, 1]) {
    const chainNode = node.derive(chainIndex);
    let consecutiveUnused = 0;
    let index = 0;

    while (consecutiveUnused < gapLimit && index < 200) {
      const child = chainNode.derive(index);
      const { address, pubkeyHex } = deriveAddressFromNode(child, scriptType, network);
      const path = `m/${chainIndex}/${index}`;
      const audit = await auditSingleBtcAddress({
        address,
        network,
        apiUrl: params.apiUrl,
        derivationPath: path,
        pubkeyHex,
        masterFingerprintHex,
      });

      const wasEverUsed = (audit.incomingTxCount ?? 0) > 0 || audit.outgoingTxCount > 0;
      if (wasEverUsed) {
        consecutiveUnused = 0;
        audits.push(audit);
      } else {
        consecutiveUnused += 1;
        if (chainIndex === 0 && suggestedFreshAddresses.length < 3) {
          suggestedFreshAddresses.push(address);
        }
      }
      index += 1;
    }
  }

  return buildScanReport({
    chain: 'btc',
    network,
    addresses: audits,
    suggestedFreshAddresses,
  });
}

/**
 * Estimates virtual bytes for a PSBT based on input script types and output count.
 */
export function estimateSweepVbytes(utxos: BtcUtxo[], outputCount: number, network: BtcNetwork): number {
  let vbytes = 10.5; // version (4) + locktime (4) + varint counts (~2.5)
  for (const u of utxos) {
    const type = detectBtcScriptType(u.address, network);
    if (type === 'P2WPKH') vbytes += 68;
    else if (type === 'P2TR') vbytes += 57.5;
    else if (type === 'P2SH') vbytes += 91; // P2SH-P2WPKH
    else vbytes += 148; // P2PKH legacy
  }
  vbytes += outputCount * 31; // P2WPKH output ~31 vB (P2PKH ~34 vB)
  return Math.ceil(vbytes);
}

/**
 * Builds a ready-to-sign BIP174 PSBT sweeping all exposed UTXOs into fresh, single-use address(es).
 * Zero private keys are ever touched.
 */
export function buildSweepPsbt(params: {
  report: ScanReport;
  destinationAddresses: string[];
  feeRateSatPerVb?: number;
  includeSafeUtxos?: boolean;
  selectedAddresses?: string[];
}): BtcPsbtResult {
  const {
    report,
    destinationAddresses,
    feeRateSatPerVb = 15,
    includeSafeUtxos = false,
    selectedAddresses,
  } = params;
  if (report.chain !== 'btc') {
    throw new Error('buildSweepPsbt requires a Bitcoin ScanReport.');
  }

  const network = (report.network as BtcNetwork) || 'mainnet';
  const btcNet = getBitcoinJsNetwork(network);

  const cleanDests = destinationAddresses.map((d) => d.trim()).filter(Boolean);
  if (cleanDests.length === 0) {
    throw new Error('At least one fresh destination Bitcoin address is required.');
  }

  // Validate destination addresses
  for (const dest of cleanDests) {
    bitcoin.address.toOutputScript(dest, btcNet);
  }

  const selectedSet = selectedAddresses ? new Set(selectedAddresses) : null;
  const candidateAudits = report.addresses.filter((a) => {
    if (BigInt(a.balanceSmallestUnit) <= 0n) return false;
    if (selectedSet) return selectedSet.has(a.address);
    return includeSafeUtxos ? true : a.pubkeyExposed;
  });

  const allUtxos: BtcUtxo[] = [];
  for (const a of candidateAudits) {
    if (a.utxos) {
      allUtxos.push(...a.utxos);
    }
  }

  if (allUtxos.length === 0) {
    throw new Error('No exposed UTXOs with positive balance found to sweep.');
  }

  const warnings: string[] = [];
  const DUST_LIMIT = 546;

  // Filter out uneconomical dust UTXOs
  const spendableUtxos: BtcUtxo[] = [];
  let skippedDustUtxos = 0;

  for (const u of allUtxos) {
    const type = detectBtcScriptType(u.address, network);
    const inputVbytes = type === 'P2WPKH' ? 68 : type === 'P2TR' ? 58 : type === 'P2SH' ? 91 : 148;
    const minEconomical = inputVbytes * feeRateSatPerVb + DUST_LIMIT;
    if (u.valueSats < minEconomical) {
      skippedDustUtxos += 1;
    } else {
      spendableUtxos.push(u);
    }
  }

  if (skippedDustUtxos > 0) {
    warnings.push(`Skipped ${skippedDustUtxos} dust UTXO(s) whose value is below the fee required to spend them at ${feeRateSatPerVb} sat/vB.`);
  }

  if (spendableUtxos.length === 0) {
    throw new Error('All exposed UTXOs are below the economical spend threshold at this fee rate.');
  }

  const totalInputSats = spendableUtxos.reduce((acc, u) => acc + u.valueSats, 0);
  const estimatedVbytes = estimateSweepVbytes(spendableUtxos, cleanDests.length, network);
  const feeSats = Math.ceil(estimatedVbytes * feeRateSatPerVb);
  const sweptSats = totalInputSats - feeSats;

  if (sweptSats <= DUST_LIMIT * cleanDests.length) {
    throw new Error(`Total input (${totalInputSats} sats) is insufficient to cover fee (${feeSats} sats) and dust limit.`);
  }

  const psbt = new bitcoin.Psbt({ network: btcNet });

  for (const u of spendableUtxos) {
    const scriptHex = u.scriptPubKeyHex || getScriptPubKeyHexForAddress(u.address, network);
    const scriptBuf = Buffer.from(scriptHex, 'hex');
    const type = detectBtcScriptType(u.address, network);

    const inputData: Parameters<typeof psbt.addInput>[0] = {
      hash: u.txid,
      index: u.vout,
    };

    if (type === 'P2PKH' && u.nonWitnessUtxoHex) {
      inputData.nonWitnessUtxo = Buffer.from(u.nonWitnessUtxoHex, 'hex');
    } else if (type === 'P2PKH') {
      throw new Error(
        `Legacy P2PKH UTXO ${u.txid}:${u.vout} is missing nonWitnessUtxoHex. Fetch the raw transaction hex before building a hardware-wallet-safe PSBT.`
      );
    } else {
      inputData.witnessUtxo = {
        script: scriptBuf,
        value: u.valueSats,
      };
    }

    if (u.masterFingerprintHex && u.derivationPath && u.pubkeyHex) {
      inputData.bip32Derivation = [
        {
          masterFingerprint: Buffer.from(u.masterFingerprintHex, 'hex'),
          path: u.derivationPath,
          pubkey: Buffer.from(u.pubkeyHex, 'hex'),
        },
      ];
    }

    if (type === 'P2SH' && u.pubkeyHex) {
      const p2wpkh = bitcoin.payments.p2wpkh({
        pubkey: Buffer.from(u.pubkeyHex, 'hex'),
        network: btcNet,
      });
      if (p2wpkh.output) {
        inputData.redeemScript = Buffer.from(p2wpkh.output);
      }
    }

    psbt.addInput(inputData);
  }

  // Distribute sweptSats evenly across destination addresses (single-use rotation)
  const perOutput = Math.floor(sweptSats / cleanDests.length);
  const remainder = sweptSats % cleanDests.length;
  const outputs: BtcPsbtOutput[] = [];

  cleanDests.forEach((dest, idx) => {
    const amount = idx === 0 ? perOutput + remainder : perOutput;
    psbt.addOutput({
      address: dest,
      value: amount,
    });
    outputs.push({
      address: dest,
      amountSats: amount.toString(),
    });
  });

  return {
    psbtBase64: psbt.toBase64(),
    psbtHex: psbt.toHex(),
    inputCount: spendableUtxos.length,
    outputCount: outputs.length,
    totalInputSats: totalInputSats.toString(),
    feeSats: feeSats.toString(),
    feeRateSatPerVb,
    estimatedVbytes,
    sweptSats: sweptSats.toString(),
    destinationAddresses: outputs,
    skippedDustUtxos,
    warnings,
  };
}
