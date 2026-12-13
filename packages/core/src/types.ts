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
  | 'EVM_EIP7702_DELEGATED_EXPOSED'
  | 'EVM_CROSS_CHAIN_EXPOSED'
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
  nonWitnessUtxoHex?: string;
  scriptPubKeyHex?: string;
  address: string;
  derivationPath?: string;
  pubkeyHex?: string;
  masterFingerprintHex?: string;
}

export interface Erc20BalanceAudit {
  symbol: string;
  contractAddress: string;
  decimals: number;
  balanceRaw: string;
  balanceFormatted: string;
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
  erc20Balances?: Erc20BalanceAudit[];
  safeOwners?: string[];
  crossChainExposedNetworks?: string[];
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
  sourceAddress?: string;
  payloadSha3?: string;
}

export interface EvmUnsignedTx {
  from: string;
  to: string;
  valueWei: string;
  valueFormatted: string;
  assetSymbol?: string;
  dataHex?: string;
  nonce: number;
  chainId: number;
  gasLimit: string;
  maxFeePerGasWei: string;
  maxPriorityFeePerGasWei: string;
  type: 2;
  walletRequestParams: {
    from: string;
    to: string;
    value: string;
    gas: string;
    data?: string;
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

export interface DestinationFreshnessResult {
  address: string;
  chain: Chain;
  network: string;
  isFresh: boolean;
  outgoingCount: number;
  incomingCount?: number;
  reason: string;
}

export interface SmartInputDetection {
  chain: Chain;
  network: BtcNetwork | EvmNetwork;
  mode: 'xpub' | 'descriptor' | 'addresses' | 'ens';
  values: string[];
  masterFingerprintHex?: string;
}

export interface MlDsaKeyPair {
  algorithm: 'ML-DSA-65';
  publicKeyHex: string;
  secretKeyHex: string;
}

export interface HybridKemKeyPair {
  algorithm: 'X25519+ML-KEM-768';
  x25519PublicKeyHex: string;
  x25519SecretKeyHex: string;
  mlKemPublicKeyHex: string;
  mlKemSecretKeyHex: string;
}

export interface HybridKemEnvelope {
  algorithm: 'X25519+ML-KEM-768+AES-256-GCM';
  ephemeralX25519PubHex: string;
  kemCiphertextHex: string;
  ivHex: string;
  ciphertextHex: string;
}

export interface PqcAttestation {
  algorithm: 'ML-DSA-65';
  hashAlgorithm: 'SHA3-256';
  prevHash: string;
  rowHash: string;
  signatureHex: string;
  publicKeyHex: string;
  signedAt: string;
}
