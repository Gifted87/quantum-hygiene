import { ethers } from 'ethers';
import {
  AddressAudit,
  EvmBatchSweepResult,
  EvmNetwork,
  EvmUnsignedTx,
  ExposureReason,
  RiskLevel,
  ScanReport,
} from './types.js';
import { buildScanReport, formatWeiToEth } from './scoring.js';

export const EVM_NETWORK_CONFIG: Record<
  EvmNetwork,
  { chainId: number; symbol: string; defaultRpc: string; name: string }
> = {
  ethereum: {
    chainId: 1,
    symbol: 'ETH',
    defaultRpc: 'https://ethereum-rpc.publicnode.com',
    name: 'Ethereum Mainnet',
  },
  arbitrum: {
    chainId: 42161,
    symbol: 'ETH',
    defaultRpc: 'https://arb1.arbitrum.io/rpc',
    name: 'Arbitrum One',
  },
  optimism: {
    chainId: 10,
    symbol: 'ETH',
    defaultRpc: 'https://mainnet.optimism.io',
    name: 'OP Mainnet',
  },
  base: {
    chainId: 8453,
    symbol: 'ETH',
    defaultRpc: 'https://mainnet.base.org',
    name: 'Base',
  },
  polygon: {
    chainId: 137,
    symbol: 'POL',
    defaultRpc: 'https://polygon-rpc.com',
    name: 'Polygon PoS',
  },
  sepolia: {
    chainId: 11155111,
    symbol: 'ETH',
    defaultRpc: 'https://rpc.sepolia.org',
    name: 'Sepolia Testnet',
  },
};

export function classifyEvmAddressExposure(params: {
  balanceWei: bigint;
  nonce: number;
  isContract: boolean;
  symbol?: string;
}): {
  pubkeyExposed: boolean;
  addressReused: boolean;
  riskLevel: RiskLevel;
  exposureReason: ExposureReason;
  explanation: string;
} {
  const { balanceWei, nonce, isContract, symbol = 'ETH' } = params;

  if (isContract) {
    return {
      pubkeyExposed: false,
      addressReused: false,
      riskLevel: 'safe',
      exposureReason: 'CONTRACT_ACCOUNT',
      explanation:
        'Smart contract account (e.g., Safe/AA). The contract address itself has no single ECDSA public key, though signer EOAs should still be rotated.',
    };
  }

  if (balanceWei === 0n && nonce === 0) {
    return {
      pubkeyExposed: false,
      addressReused: false,
      riskLevel: 'safe',
      exposureReason: 'EMPTY_ADDRESS',
      explanation: 'Fresh EOA with 0 nonce and 0 balance. Public key has never been revealed on-chain.',
    };
  }

  if (nonce > 0) {
    const isCritical = balanceWei > 0n && nonce >= 5;
    return {
      pubkeyExposed: true,
      addressReused: true,
      riskLevel: balanceWei === 0n ? 'safe' : isCritical ? 'critical' : 'high',
      exposureReason: 'EVM_NONCE_GT_ZERO',
      explanation:
        balanceWei > 0n
          ? `EOA has signed ${nonce} outgoing tx(s). Its secp256k1 public key is recoverable on-chain via ecrecover while holding ${formatWeiToEth(balanceWei, symbol)}.`
          : `EOA has nonce ${nonce} (public key is public), but balance is 0 ${symbol}. Do not fund this address again.`,
    };
  }

  return {
    pubkeyExposed: false,
    addressReused: false,
    riskLevel: 'safe',
    exposureReason: 'QUANTUM_SAFE_AT_REST',
    explanation: `Fresh EOA (nonce 0): only the 20-byte Keccak-256 hash of the public key is on-chain. Quantum-safe at rest until first outgoing tx.`,
  };
}

export interface EvmFeeDataGwei {
  maxFeePerGasGwei: number;
  maxPriorityFeePerGasGwei: number;
}

export async function fetchLiveEvmFeeData(
  network: EvmNetwork = 'ethereum',
  rpcUrl?: string
): Promise<EvmFeeDataGwei> {
  const cfg = EVM_NETWORK_CONFIG[network];
  const rpc = rpcUrl || cfg.defaultRpc;
  const provider = new ethers.JsonRpcProvider(rpc, cfg.chainId, { staticNetwork: true });
  const feeData = await provider.getFeeData();
  const maxFeeWei = feeData.maxFeePerGas ?? feeData.gasPrice ?? 20_000_000_000n;
  const priorityWei = feeData.maxPriorityFeePerGas ?? 1_500_000_000n;
  return {
    maxFeePerGasGwei: Number((Number(maxFeeWei) / 1e9).toFixed(2)),
    maxPriorityFeePerGasGwei: Number((Number(priorityWei) / 1e9).toFixed(2)),
  };
}

export async function scanEvmAddresses(params: {
  addresses: string[];
  network?: EvmNetwork;
  rpcUrl?: string;
}): Promise<ScanReport> {
  const network = params.network ?? 'ethereum';
  const cfg = EVM_NETWORK_CONFIG[network];
  const rpc = params.rpcUrl || cfg.defaultRpc;
  const provider = new ethers.JsonRpcProvider(rpc, cfg.chainId, { staticNetwork: true });

  const uniqueAddrs = Array.from(
    new Set(
      params.addresses
        .map((a) => a.trim())
        .filter(Boolean)
        .map((a) => {
          if (!ethers.isAddress(a)) {
            throw new Error(`Invalid EVM address: ${a}`);
          }
          return ethers.getAddress(a);
        })
    )
  );

  if (uniqueAddrs.length === 0) {
    throw new Error('No valid EVM addresses provided.');
  }

  const audits: AddressAudit[] = [];

  for (const address of uniqueAddrs) {
    const [balanceWei, nonce, code] = await Promise.all([
      provider.getBalance(address),
      provider.getTransactionCount(address),
      provider.getCode(address),
    ]);

    const isContract = code !== '0x';
    const classification = classifyEvmAddressExposure({
      balanceWei,
      nonce,
      isContract,
      symbol: cfg.symbol,
    });

    audits.push({
      address,
      chain: 'evm',
      scriptOrAccountType: isContract ? 'Smart Contract' : 'EOA',
      balanceSmallestUnit: balanceWei.toString(),
      balanceFormatted: formatWeiToEth(balanceWei, cfg.symbol),
      outgoingTxCount: nonce,
      pubkeyExposed: classification.pubkeyExposed,
      addressReused: classification.addressReused,
      riskLevel: classification.riskLevel,
      exposureReason: classification.exposureReason,
      explanation: classification.explanation,
    });
  }

  return buildScanReport({
    chain: 'evm',
    network,
    addresses: audits,
    nativeSymbol: cfg.symbol,
  });
}

export function buildEvmBatchSweep(params: {
  report: ScanReport;
  destinationAddress: string;
  gasPriceGwei?: number;
  priorityFeeGwei?: number;
  includeSafeEoas?: boolean;
  selectedAddresses?: string[];
}): EvmBatchSweepResult {
  const {
    report,
    destinationAddress,
    gasPriceGwei = 20,
    priorityFeeGwei = 1.5,
    includeSafeEoas = false,
    selectedAddresses,
  } = params;

  if (report.chain !== 'evm') {
    throw new Error('buildEvmBatchSweep requires an EVM ScanReport.');
  }

  if (!ethers.isAddress(destinationAddress.trim())) {
    throw new Error(`Invalid destination EVM address: ${destinationAddress}`);
  }
  const dest = ethers.getAddress(destinationAddress.trim());

  const network = (report.network as EvmNetwork) || 'ethereum';
  const cfg = EVM_NETWORK_CONFIG[network] ?? EVM_NETWORK_CONFIG.ethereum;

  const gasLimit = 21000n;
  const maxFeePerGasWei = BigInt(Math.round(gasPriceGwei * 1e9));
  const maxPriorityFeePerGasWei = BigInt(Math.round(priorityFeeGwei * 1e9));
  const singleTxGasCost = gasLimit * maxFeePerGasWei;

  const selectedSet = selectedAddresses ? new Set(selectedAddresses.map((s) => s.toLowerCase())) : null;
  const candidates = report.addresses.filter((a) => {
    if (a.scriptOrAccountType === 'Smart Contract') return false;
    const bal = BigInt(a.balanceSmallestUnit);
    if (bal <= singleTxGasCost) return false;
    if (selectedSet) return selectedSet.has(a.address.toLowerCase());
    return includeSafeEoas ? true : a.pubkeyExposed;
  });

  if (candidates.length === 0) {
    throw new Error('No exposed EOAs with sufficient balance above gas cost found to sweep.');
  }

  const warnings: string[] = [];
  if (dest.toLowerCase() === candidates[0].address.toLowerCase()) {
    warnings.push('Destination address matches one of the source addresses. Ensure you sweep to a fresh, unexposed (nonce 0) address!');
  }

  const transactions: EvmUnsignedTx[] = [];
  let totalSweptWei = 0n;
  let totalGasCostWei = 0n;

  for (const addr of candidates) {
    const bal = BigInt(addr.balanceSmallestUnit);
    const sweepVal = bal - singleTxGasCost;
    if (sweepVal <= 0n) continue;

    totalSweptWei += sweepVal;
    totalGasCostWei += singleTxGasCost;

    transactions.push({
      from: addr.address,
      to: dest,
      valueWei: sweepVal.toString(),
      valueFormatted: formatWeiToEth(sweepVal, cfg.symbol),
      nonce: addr.outgoingTxCount,
      chainId: cfg.chainId,
      gasLimit: gasLimit.toString(),
      maxFeePerGasWei: maxFeePerGasWei.toString(),
      maxPriorityFeePerGasWei: maxPriorityFeePerGasWei.toString(),
      type: 2,
      walletRequestParams: {
        from: addr.address,
        to: dest,
        value: '0x' + sweepVal.toString(16),
        gas: '0x' + gasLimit.toString(16),
      },
    });
  }

  const safeBatchJson = {
    version: '1.0',
    chainId: cfg.chainId.toString(),
    createdAt: Date.now(),
    meta: {
      name: 'Quantum Hygiene Address Rotation Batch',
      description: `Sweep ${transactions.length} exposed EOA(s) into fresh quantum-safe address ${dest}`,
    },
    transactions: transactions.map((tx) => ({
      to: tx.to,
      value: tx.valueWei,
      data: '0x',
    })),
  };

  return {
    network,
    chainId: cfg.chainId,
    transactions,
    safeBatchJson,
    totalSweptWei: totalSweptWei.toString(),
    totalSweptFormatted: formatWeiToEth(totalSweptWei, cfg.symbol),
    totalGasCostWei: totalGasCostWei.toString(),
    gasPriceGwei: gasPriceGwei.toString(),
    warnings,
  };
}
