import { ethers } from 'ethers';
import { BtcNetwork, EvmNetwork, SmartInputDetection } from './types.js';

const XPUB_REGEX = /^(xpub|ypub|zpub|tpub|upub|vpub)[1-9A-HJ-NP-Za-km-z]{70,120}$/;
const DESCRIPTOR_XPUB_REGEX =
  /^(wpkh|sh\(wpkh|pkh|tr)\(\[([0-9a-fA-F]{8})([^\]]*)\]((xpub|ypub|zpub|tpub|upub|vpub)[1-9A-HJ-NP-Za-km-z]{70,120})/;
const BTC_ADDR_MAINNET = /^(1[1-9A-HJ-NP-Za-km-z]{25,34}|3[1-9A-HJ-NP-Za-km-z]{25,34}|bc1[a-z0-9]{25,87})$/i;
const BTC_ADDR_TESTNET = /^(m|n|2)[1-9A-HJ-NP-Za-km-z]{25,34}$|^tb1[a-z0-9]{25,87}$/i;
const ENS_REGEX = /^[a-z0-9-]+(\.[a-z0-9-]+)*\.eth$/i;

/**
 * Automatically identifies whether raw user input is a Bitcoin xpub, Output Descriptor,
 * Bitcoin address list, EVM address list, or ENS name(s).
 */
export function detectSmartInput(
  raw: string,
  preferredEvmNetwork: EvmNetwork = 'ethereum'
): SmartInputDetection {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Enter a Bitcoin address, xpub, descriptor, EVM address, or ENS name.');
  }

  // 1. Check Bitcoin Output Descriptor
  const descMatch = trimmed.match(DESCRIPTOR_XPUB_REGEX);
  if (descMatch) {
    const fingerprint = descMatch[2].toLowerCase();
    const xpub = descMatch[4];
    const prefix = xpub.slice(0, 4).toLowerCase();
    const network: BtcNetwork = ['tpub', 'upub', 'vpub'].includes(prefix) ? 'testnet' : 'mainnet';
    return {
      chain: 'btc',
      network,
      mode: 'descriptor',
      values: [xpub],
      masterFingerprintHex: fingerprint,
    };
  }

  // 2. Check standalone Extended Public Key
  if (XPUB_REGEX.test(trimmed)) {
    const prefix = trimmed.slice(0, 4).toLowerCase();
    const network: BtcNetwork = ['tpub', 'upub', 'vpub'].includes(prefix) ? 'testnet' : 'mainnet';
    return {
      chain: 'btc',
      network,
      mode: 'xpub',
      values: [trimmed],
    };
  }

  // Split tokens for address lists / ENS
  const tokens = trimmed
    .split(/[\n,\s]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  if (tokens.every((t) => ENS_REGEX.test(t) || ethers.isAddress(t))) {
    const hasEns = tokens.some((t) => ENS_REGEX.test(t));
    return {
      chain: 'evm',
      network: preferredEvmNetwork,
      mode: hasEns ? 'ens' : 'addresses',
      values: tokens,
    };
  }

  if (tokens.every((t) => BTC_ADDR_MAINNET.test(t))) {
    return {
      chain: 'btc',
      network: 'mainnet',
      mode: 'addresses',
      values: tokens,
    };
  }

  if (tokens.every((t) => BTC_ADDR_TESTNET.test(t))) {
    return {
      chain: 'btc',
      network: 'testnet',
      mode: 'addresses',
      values: tokens,
    };
  }

  throw new Error(
    'Unrecognized input format. Provide valid Bitcoin address(es), xpub/ypub/zpub, Output Descriptor, EVM 0x address(es), or ENS name(s).'
  );
}

export interface WalletExportParsed {
  label: string;
  xpub: string;
  masterFingerprintHex?: string;
  network: BtcNetwork;
  sourceWallet: string;
}

/**
 * Parses watch-only JSON wallet exports from Coldcard, Sparrow, Electrum, or Specter.
 */
export function parseHardwareWalletExportJson(jsonText: string): WalletExportParsed {
  const data = JSON.parse(jsonText) as Record<string, unknown>;

  // Coldcard generic JSON export (bip84 / bip49 / bip44)
  if (typeof data.xfp === 'string') {
    const xfp = data.xfp.toLowerCase();
    const bip84 = data.bip84 as Record<string, unknown> | undefined;
    const bip49 = data.bip49 as Record<string, unknown> | undefined;
    const bip44 = data.bip44 as Record<string, unknown> | undefined;
    const picked = bip84 || bip49 || bip44;
    const xpub =
      (picked?.xpub as string) ||
      (picked?.zpub as string) ||
      (picked?._pub as string) ||
      (data.xpub as string);
    if (xpub && XPUB_REGEX.test(xpub)) {
      const prefix = xpub.slice(0, 4).toLowerCase();
      return {
        label: `Coldcard (${xfp})`,
        xpub,
        masterFingerprintHex: xfp,
        network: ['tpub', 'upub', 'vpub'].includes(prefix) ? 'testnet' : 'mainnet',
        sourceWallet: 'Coldcard',
      };
    }
  }

  // Sparrow / Specter descriptor export
  if (typeof data.descriptor === 'string') {
    const detected = detectSmartInput(data.descriptor);
    return {
      label: typeof data.label === 'string' ? data.label : 'Descriptor Wallet',
      xpub: detected.values[0],
      masterFingerprintHex: detected.masterFingerprintHex,
      network: detected.network as BtcNetwork,
      sourceWallet: 'Sparrow/Specter',
    };
  }

  // Electrum watch-only keystore export
  const keystore = data.keystore as Record<string, unknown> | undefined;
  if (keystore && typeof keystore.xpub === 'string' && XPUB_REGEX.test(keystore.xpub)) {
    const prefix = keystore.xpub.slice(0, 4).toLowerCase();
    return {
      label: 'Electrum Watch-Only',
      xpub: keystore.xpub,
      network: ['tpub', 'upub', 'vpub'].includes(prefix) ? 'testnet' : 'mainnet',
      sourceWallet: 'Electrum',
    };
  }

  throw new Error(
    'Unsupported wallet export JSON. Expected Coldcard JSON, Sparrow/Specter descriptor JSON, or Electrum watch-only JSON.'
  );
}
