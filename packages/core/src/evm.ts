import { ethers } from 'ethers';
import {
  AddressAudit,
  DestinationFreshnessResult,
  Erc20BalanceAudit,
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
    defaultRpc: 'https://arbitrum-one-rpc.publicnode.com',
    name: 'Arbitrum One',
  },
  optimism: {
    chainId: 10,
    symbol: 'ETH',
    defaultRpc: 'https://optimism-rpc.publicnode.com',
    name: 'OP Mainnet',
  },
  base: {
    chainId: 8453,
    symbol: 'ETH',
    defaultRpc: 'https://base-rpc.publicnode.com',
    name: 'Base',
  },
  polygon: {
    chainId: 137,
    symbol: 'POL',
    defaultRpc: 'https://polygon-bor-rpc.publicnode.com',
    name: 'Polygon PoS',
  },
  sepolia: {
    chainId: 11155111,
    symbol: 'ETH',
    defaultRpc: 'https://ethereum-sepolia-rpc.publicnode.com',
    name: 'Sepolia Testnet',
  },
};

const MAINNET_ERC20_TOKENS: Array<{ symbol: string; address: string; decimals: number }> = [
  { symbol: 'USDC', address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', decimals: 6 },
  { symbol: 'USDT', address: '0xdAC17F958D2ee523a2206206994597C13D831ec7', decimals: 6 },
  { symbol: 'WETH', address: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2', decimals: 18 },
  { symbol: 'WBTC', address: '0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599', decimals: 8 },
  { symbol: 'DAI', address: '0x6B175474E89094C44Da98b954EedeAC495271d0F', decimals: 18 },
];

const ERC20_ABI = [
  'function balanceOf(address owner) view returns (uint256)',
  'function transfer(address to, uint256 amount) returns (bool)',
];
const SAFE_ABI = ['function getOwners() view returns (address[])'];

export function isEip7702DelegatedCode(code: string): boolean {
  return code.toLowerCase().startsWith('0xef0100');
}

export function classifyEvmAddressExposure(params: {
  balanceWei: bigint;
  nonce: number;
  isContract: boolean;
  isEip7702?: boolean;
  crossChainExposedNetworks?: string[];
  hasErc20Balance?: boolean;
  symbol?: string;
}): {
  pubkeyExposed: boolean;
  addressReused: boolean;
  riskLevel: RiskLevel;
  exposureReason: ExposureReason;
  explanation: string;
} {
  const {
    balanceWei,
    nonce,
    isContract,
    isEip7702 = false,
    crossChainExposedNetworks = [],
    hasErc20Balance = false,
    symbol = 'ETH',
  } = params;

  const hasValue = balanceWei > 0n || hasErc20Balance;

  if (isEip7702) {
    const exposed = nonce > 0 || crossChainExposedNetworks.length > 0;
    return {
      pubkeyExposed: exposed,
      addressReused: nonce > 0,
      riskLevel: !exposed ? 'safe' : hasValue ? 'high' : 'safe',
      exposureReason: exposed ? 'EVM_EIP7702_DELEGATED_EXPOSED' : 'QUANTUM_SAFE_AT_REST',
      explanation: exposed
        ? `EIP-7702 delegated EOA (nonce ${nonce}): despite delegating bytecode, the underlying secp256k1 EOA authority key is exposed on-chain via ecrecover.`
        : 'EIP-7702 delegated account with 0 nonce on-chain.',
    };
  }

  if (isContract) {
    return {
      pubkeyExposed: false,
      addressReused: false,
      riskLevel: 'safe',
      exposureReason: 'CONTRACT_ACCOUNT',
      explanation:
        'Smart contract account (e.g., Safe/AA). The contract address itself has no single ECDSA public key, though signer EOAs should still be audited & rotated.',
    };
  }

  if (nonce === 0 && crossChainExposedNetworks.length > 0) {
    return {
      pubkeyExposed: true,
      addressReused: true,
      riskLevel: hasValue ? 'high' : 'safe',
      exposureReason: 'EVM_CROSS_CHAIN_EXPOSED',
      explanation: `Cross-chain public key exposure! Although nonce is 0 here, this exact EOA has signed outgoing tx(s) on ${crossChainExposedNetworks.join(', ')}, exposing its secp256k1 pubkey across ALL EVM chains.`,
    };
  }

  if (!hasValue && nonce === 0) {
    return {
      pubkeyExposed: false,
      addressReused: false,
      riskLevel: 'safe',
      exposureReason: 'EMPTY_ADDRESS',
      explanation: 'Fresh EOA with 0 nonce and 0 balance. Public key has never been revealed on-chain.',
    };
  }

  if (nonce > 0) {
    const isCritical = hasValue && nonce >= 5;
    return {
      pubkeyExposed: true,
      addressReused: true,
      riskLevel: !hasValue ? 'safe' : isCritical ? 'critical' : 'high',
      exposureReason: 'EVM_NONCE_GT_ZERO',
      explanation: hasValue
        ? `EOA has signed ${nonce} outgoing tx(s). Its secp256k1 public key is recoverable on-chain via ecrecover while holding ${formatWeiToEth(balanceWei, symbol)}${hasErc20Balance ? ' + ERC-20 tokens' : ''}.`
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

async function resolveEnsOrAddress(
  input: string,
  mainnetProvider: ethers.JsonRpcProvider
): Promise<string> {
  const trimmed = input.trim();
  if (trimmed.toLowerCase().endsWith('.eth')) {
    const resolved = await mainnetProvider.resolveName(trimmed);
    if (!resolved) {
      throw new Error(`Could not resolve ENS name: ${trimmed}`);
    }
    return ethers.getAddress(resolved);
  }
  if (ethers.isAddress(trimmed)) {
    return ethers.getAddress(trimmed);
  }
  throw new Error(`Invalid EVM address or ENS name: ${trimmed}`);
}

async function fetchMainnetErc20Balances(
  address: string,
  provider: ethers.JsonRpcProvider
): Promise<Erc20BalanceAudit[]> {
  const results: Erc20BalanceAudit[] = [];
  await Promise.all(
    MAINNET_ERC20_TOKENS.map(async (tok) => {
      try {
        const contract = new ethers.Contract(tok.address, ERC20_ABI, provider);
        const raw: bigint = await contract.balanceOf(address);
        if (raw > 0n) {
          results.push({
            symbol: tok.symbol,
            contractAddress: tok.address,
            decimals: tok.decimals,
            balanceRaw: raw.toString(),
            balanceFormatted: `${Number(ethers.formatUnits(raw, tok.decimals)).toFixed(4)} ${tok.symbol}`,
          });
        }
      } catch {
        // Ignore individual RPC/token lookup failures
      }
    })
  );
  return results;
}

async function detectCrossChainNonceExposure(
  address: string,
  currentNetwork: EvmNetwork
): Promise<string[]> {
  const peerChains: EvmNetwork[] = ['ethereum', 'arbitrum', 'optimism', 'base', 'polygon'].filter(
    (n) => n !== currentNetwork
  ) as EvmNetwork[];

  const exposedOn: string[] = [];
  await Promise.all(
    peerChains.map(async (net) => {
      try {
        const cfg = EVM_NETWORK_CONFIG[net];
        const p = new ethers.JsonRpcProvider(cfg.defaultRpc, cfg.chainId, { staticNetwork: true });
        const nonce = await p.getTransactionCount(address);
        if (nonce > 0) exposedOn.push(cfg.name);
      } catch {
        // Skip unreachable peer chain
      }
    })
  );
  return exposedOn;
}

export async function verifyEvmDestinationFreshness(
  address: string,
  network: EvmNetwork = 'ethereum',
  rpcUrl?: string
): Promise<DestinationFreshnessResult> {
  const trimmed = address.trim();
  if (!ethers.isAddress(trimmed)) {
    return {
      address: trimmed,
      chain: 'evm',
      network,
      isFresh: false,
      outgoingCount: 0,
      reason: 'Invalid EVM 0x address format.',
    };
  }
  const normalized = ethers.getAddress(trimmed);
  const cfg = EVM_NETWORK_CONFIG[network];
  const provider = new ethers.JsonRpcProvider(rpcUrl || cfg.defaultRpc, cfg.chainId, {
    staticNetwork: true,
  });

  const [nonce, code] = await Promise.all([
    provider.getTransactionCount(normalized),
    provider.getCode(normalized),
  ]);

  if (code !== '0x' && !isEip7702DelegatedCode(code)) {
    return {
      address: normalized,
      chain: 'evm',
      network,
      isFresh: true,
      outgoingCount: nonce,
      reason: 'Smart Contract destination (no single EOA pubkey at contract address; verify signer EOAs separately).',
    };
  }

  if (nonce > 0) {
    return {
      address: normalized,
      chain: 'evm',
      network,
      isFresh: false,
      outgoingCount: nonce,
      reason: `Destination EOA has nonce ${nonce} on ${cfg.name} — its public key is ALREADY EXPOSED on-chain!`,
    };
  }

  const crossExposed = await detectCrossChainNonceExposure(normalized, network);
  if (crossExposed.length > 0) {
    return {
      address: normalized,
      chain: 'evm',
      network,
      isFresh: false,
      outgoingCount: 0,
      reason: `Cross-chain exposure detected! This EOA already signed transactions on ${crossExposed.join(', ')}. Use a brand-new address.`,
    };
  }

  return {
    address: normalized,
    chain: 'evm',
    network,
    isFresh: true,
    outgoingCount: 0,
    reason: 'Verified fresh EOA (nonce 0 across scanned EVM chains; public key completely unexposed).',
  };
}

export async function scanEvmAddresses(params: {
  addresses: string[];
  network?: EvmNetwork;
  rpcUrl?: string;
  checkCrossChain?: boolean;
  includeErc20?: boolean;
}): Promise<ScanReport> {
  const network = params.network ?? 'ethereum';
  const cfg = EVM_NETWORK_CONFIG[network];
  const rpc = params.rpcUrl || cfg.defaultRpc;
  const provider = new ethers.JsonRpcProvider(rpc, cfg.chainId, { staticNetwork: true });
  const mainnetProvider =
    network === 'ethereum'
      ? provider
      : new ethers.JsonRpcProvider(EVM_NETWORK_CONFIG.ethereum.defaultRpc, 1, {
          staticNetwork: true,
        });

  const rawInputs = params.addresses.map((a) => a.trim()).filter(Boolean);
  if (rawInputs.length === 0) {
    throw new Error('No valid EVM addresses or ENS names provided.');
  }

  const resolvedAddrs = Array.from(
    new Set(await Promise.all(rawInputs.map((inp) => resolveEnsOrAddress(inp, mainnetProvider))))
  );

  const audits: AddressAudit[] = [];

  for (const address of resolvedAddrs) {
    const [balanceWei, nonce, code] = await Promise.all([
      provider.getBalance(address),
      provider.getTransactionCount(address),
      provider.getCode(address),
    ]);

    const isEip7702 = isEip7702DelegatedCode(code);
    const isContract = code !== '0x' && !isEip7702;

    let safeOwners: string[] | undefined;
    if (isContract) {
      try {
        const safeContract = new ethers.Contract(address, SAFE_ABI, provider);
        const owners: string[] = await safeContract.getOwners();
        if (Array.isArray(owners) && owners.length > 0) {
          safeOwners = owners.map((o) => ethers.getAddress(o));
        }
      } catch {
        // Not a Safe multisig
      }
    }

    const erc20Balances =
      params.includeErc20 !== false && network === 'ethereum'
        ? await fetchMainnetErc20Balances(address, provider)
        : [];

    const crossChainExposedNetworks =
      !isContract && nonce === 0 && params.checkCrossChain !== false
        ? await detectCrossChainNonceExposure(address, network)
        : [];

    const classification = classifyEvmAddressExposure({
      balanceWei,
      nonce,
      isContract,
      isEip7702,
      crossChainExposedNetworks,
      hasErc20Balance: erc20Balances.length > 0,
      symbol: cfg.symbol,
    });

    audits.push({
      address,
      chain: 'evm',
      scriptOrAccountType: isEip7702
        ? 'Delegated EOA (EIP-7702)'
        : isContract
        ? safeOwners
          ? `Safe Multisig (${safeOwners.length} owners)`
          : 'Smart Contract'
        : 'EOA',
      balanceSmallestUnit: balanceWei.toString(),
      balanceFormatted: formatWeiToEth(balanceWei, cfg.symbol),
      outgoingTxCount: nonce,
      pubkeyExposed: classification.pubkeyExposed,
      addressReused: classification.addressReused,
      riskLevel: classification.riskLevel,
      exposureReason: classification.exposureReason,
      explanation: classification.explanation,
      erc20Balances: erc20Balances.length > 0 ? erc20Balances : undefined,
      safeOwners,
      crossChainExposedNetworks:
        crossChainExposedNetworks.length > 0 ? crossChainExposedNetworks : undefined,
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

  const nativeGasLimit = 21000n;
  const erc20GasLimit = 65000n;
  const maxFeePerGasWei = BigInt(Math.round(gasPriceGwei * 1e9));
  const maxPriorityFeePerGasWei = BigInt(Math.round(priorityFeeGwei * 1e9));
  const erc20Interface = new ethers.Interface(ERC20_ABI);

  const selectedSet = selectedAddresses
    ? new Set(selectedAddresses.map((s) => s.toLowerCase()))
    : null;

  const candidates = report.addresses.filter((a) => {
    if (a.scriptOrAccountType.startsWith('Smart Contract') || a.scriptOrAccountType.startsWith('Safe')) {
      return false;
    }
    const bal = BigInt(a.balanceSmallestUnit);
    const hasTokens = (a.erc20Balances?.length ?? 0) > 0;
    if (bal <= 0n && !hasTokens) return false;
    if (selectedSet) return selectedSet.has(a.address.toLowerCase());
    return includeSafeEoas ? true : a.pubkeyExposed;
  });

  if (candidates.length === 0) {
    throw new Error('No exposed EOAs with sweepable balances found.');
  }

  const warnings: string[] = [];
  const transactions: EvmUnsignedTx[] = [];
  let totalSweptWei = 0n;
  let totalGasCostWei = 0n;

  for (const addr of candidates) {
    if (dest.toLowerCase() === addr.address.toLowerCase()) {
      warnings.push(
        `Destination matches source ${addr.address}. Always sweep into a fresh, unexposed (nonce 0) address!`
      );
    }

    let runningNonce = addr.outgoingTxCount;
    const tokens = addr.erc20Balances ?? [];
    const erc20TotalGasCost = BigInt(tokens.length) * erc20GasLimit * maxFeePerGasWei;
    const nativeGasCost = nativeGasLimit * maxFeePerGasWei;
    const totalNeededGas = erc20TotalGasCost + nativeGasCost;
    const bal = BigInt(addr.balanceSmallestUnit);

    // Sequence ERC-20 transfers FIRST while the EOA still holds native ETH for gas
    for (const tok of tokens) {
      const dataHex = erc20Interface.encodeFunctionData('transfer', [dest, BigInt(tok.balanceRaw)]);
      transactions.push({
        from: addr.address,
        to: tok.contractAddress,
        valueWei: '0',
        valueFormatted: tok.balanceFormatted,
        assetSymbol: tok.symbol,
        dataHex,
        nonce: runningNonce,
        chainId: cfg.chainId,
        gasLimit: erc20GasLimit.toString(),
        maxFeePerGasWei: maxFeePerGasWei.toString(),
        maxPriorityFeePerGasWei: maxPriorityFeePerGasWei.toString(),
        type: 2,
        walletRequestParams: {
          from: addr.address,
          to: tok.contractAddress,
          value: '0x0',
          gas: '0x' + erc20GasLimit.toString(16),
          data: dataHex,
        },
      });
      runningNonce += 1;
      totalGasCostWei += erc20GasLimit * maxFeePerGasWei;
    }

    // Final native ETH sweep AFTER all ERC-20 tokens are moved
    if (bal > totalNeededGas) {
      const sweepVal = bal - totalNeededGas;
      totalSweptWei += sweepVal;
      totalGasCostWei += nativeGasCost;

      transactions.push({
        from: addr.address,
        to: dest,
        valueWei: sweepVal.toString(),
        valueFormatted: formatWeiToEth(sweepVal, cfg.symbol),
        assetSymbol: cfg.symbol,
        nonce: runningNonce,
        chainId: cfg.chainId,
        gasLimit: nativeGasLimit.toString(),
        maxFeePerGasWei: maxFeePerGasWei.toString(),
        maxPriorityFeePerGasWei: maxPriorityFeePerGasWei.toString(),
        type: 2,
        walletRequestParams: {
          from: addr.address,
          to: dest,
          value: '0x' + sweepVal.toString(16),
          gas: '0x' + nativeGasLimit.toString(16),
        },
      });
    } else if (tokens.length > 0 && bal < erc20TotalGasCost) {
      warnings.push(
        `EOA ${addr.address} holds ERC-20 tokens but has insufficient ${cfg.symbol} to cover gas for all token transfers.`
      );
    }
  }

  if (transactions.length === 0) {
    throw new Error('No exposed EOAs had sufficient balance above gas cost to build sweep transactions.');
  }

  const safeBatchJson = {
    version: '1.0',
    chainId: cfg.chainId.toString(),
    createdAt: Date.now(),
    meta: {
      name: 'Quantum Hygiene Address Rotation Batch',
      description: `Sweep ${transactions.length} rotation tx(s) into fresh quantum-safe address ${dest}`,
    },
    transactions: transactions.map((tx) => ({
      to: tx.to,
      value: tx.valueWei,
      data: tx.dataHex ?? '0x',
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
