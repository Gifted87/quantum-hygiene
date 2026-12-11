export type Chain = 'btc' | 'evm';

export type BtcNetwork = 'mainnet' | 'testnet';

export type EvmNetwork =
  | 'ethereum'
  | 'arbitrum'
  | 'optimism'
  | 'base'
  | 'polygon'
  | 'sepolia';

export type RiskLevel = 'critical' | 'high' | 'medium' | 'safe';

export type ExposureReason =
  | 'P2PK_DIRECT_PUBKEY'
  | 'BTC_SPENT_PUBKEY_EXPOSED'
  | 'P2TR_TWEAKED_PUBKEY'
  | 'EVM_NONCE_GT_ZERO'
  | 'QUANTUM_SAFE_AT_REST'
  | 'CONTRACT_ACCOUNT'
  | 'EMPTY_ADDRESS';

export type HygieneGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface BtcUtxo {
  txid: string;
  vout: number;
  valueSats: number;
  status?: {
    confirmed: boolean;
    block_height?: number;
  };
  /** Optional raw non-witness tx hex (needed for legacy P2PKH/P2SH PSBT inputs) */
  nonWitnessUtxoHex?: string;
  /** Optional witnessUtxo scriptPubKey hex */
  scriptPubKeyHex?: string;
  /** Address this UTXO belongs to */
  address: string;
  /** Derivation path if derived from xpub */
  derivationPath?: string;
  /** Compressed pubkey hex if derived from xpub */
  pubkeyHex?: string;
  /** Master fingerprint hex (4 bytes) if derived from xpub */
  masterFingerprintHex?: string;
}

export interface AddressAudit {
  address: string;
  chain: Chain;
  scriptOrAccountType: string;
  derivationPath?: string;
  pubkeyHex?: string;
  balanceSmallestUnit: string;
  balanceFormatted: string;
  outgoingTxCount: number;
  incomingTxCount?: number;
  pubkeyExposed: boolean;
  addressReused: boolean;
  riskLevel: RiskLevel;
  exposureReason: ExposureReason;
  explanation: string;
  utxos?: BtcUtxo[];
}

export interface ScanReport {
  chain: Chain;
  network: string;
  timestamp: string;
  quantumExposureScore: number;
  hygieneGrade: HygieneGrade;
  totalBalanceSmallestUnit: string;
  totalBalanceFormatted: string;
  exposedBalanceSmallestUnit: string;
  exposedBalanceFormatted: string;
  exposedPercentage: number;
  totalAddresses: number;
  exposedAddresses: number;
  safeAddresses: number;
  addresses: AddressAudit[];
  suggestedFreshAddresses?: string[];
  summary: string;
}

export interface BtcPsbtOutput {
  address: string;
  amountSats: string;
}

export interface BtcPsbtResult {
  psbtBase64: string;
  psbtHex: string;
  inputCount: number;
  outputCount: number;
  totalInputSats: string;
  feeSats: string;
  feeRateSatPerVb: number;
  estimatedVbytes: number;
  sweptSats: string;
  destinationAddresses: BtcPsbtOutput[];
  skippedDustUtxos: number;
  warnings: string[];
}

export interface EvmUnsignedTx {
  from: string;
  to: string;
  valueWei: string;
  valueFormatted: string;
  nonce: number;
  chainId: number;
  gasLimit: string;
  maxFeePerGasWei: string;
  maxPriorityFeePerGasWei: string;
  type: 2;
  /** EIP-1193 / MetaMask eth_sendTransaction compatible params */
  walletRequestParams: {
    from: string;
    to: string;
    value: string;
    gas: string;
  };
}

export interface EvmBatchSweepResult {
  network: string;
  chainId: number;
  transactions: EvmUnsignedTx[];
  safeBatchJson: {
    version: string;
    chainId: string;
    createdAt: number;
    meta: {
      name: string;
      description: string;
    };
    transactions: Array<{
      to: string;
      value: string;
      data: string;
    }>;
  };
  totalSweptWei: string;
  totalSweptFormatted: string;
  totalGasCostWei: string;
  gasPriceGwei: string;
  warnings: string[];
}
