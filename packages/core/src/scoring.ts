import { AddressAudit, Chain, HygieneGrade, RiskLevel, ScanReport } from './types.js';

const RISK_WEIGHT: Record<RiskLevel, number> = {
  critical: 1.0,
  high: 0.85,
  medium: 0.45,
  safe: 0.0,
};

export function formatSatsToBtc(sats: bigint | number | string): string {
  const val = typeof sats === 'bigint' ? sats : BigInt(sats);
  const whole = val / 100_000_000n;
  const frac = (val % 100_000_000n).toString().padStart(8, '0');
  return `${whole}.${frac} BTC`;
}

export function formatWeiToEth(wei: bigint | number | string, symbol = 'ETH'): string {
  const val = typeof wei === 'bigint' ? wei : BigInt(wei);
  const whole = val / 1_000_000_000_000_000_000n;
  const frac = (val % 1_000_000_000_000_000_000n).toString().padStart(18, '0').slice(0, 6);
  return `${whole}.${frac} ${symbol}`;
}

export function computeHygieneGrade(score: number): HygieneGrade {
  if (score === 0) return 'A+';
  if (score <= 15) return 'A';
  if (score <= 35) return 'B';
  if (score <= 60) return 'C';
  if (score <= 80) return 'D';
  return 'F';
}

/**
 * Computes a 0-100 Quantum Exposure Score (0 = fully safe, 100 = maximum exposure).
 * Weighted primarily by the fraction of total value sitting in exposed addresses,
 * modulated by risk severity (critical/high/medium) and an address-reuse penalty.
 */
export function buildScanReport(params: {
  chain: Chain;
  network: string;
  addresses: AddressAudit[];
  suggestedFreshAddresses?: string[];
  nativeSymbol?: string;
}): ScanReport {
  const { chain, network, addresses, suggestedFreshAddresses, nativeSymbol = 'ETH' } = params;

  let totalBalance = 0n;
  let exposedBalance = 0n;
  let weightedRiskNumerator = 0;
  let exposedAddresses = 0;
  let safeAddresses = 0;
  let reusedCount = 0;

  for (const addr of addresses) {
    const bal = BigInt(addr.balanceSmallestUnit);
    totalBalance += bal;

    if (addr.pubkeyExposed && bal > 0n) {
      exposedBalance += bal;
      exposedAddresses += 1;
    } else if (bal > 0n || !addr.pubkeyExposed) {
      safeAddresses += 1;
    }

    if (addr.addressReused && bal > 0n) {
      reusedCount += 1;
    }

    // Use Number for weighting ratio (safe for up to 21M BTC in sats = 2.1e15 < Number.MAX_SAFE_INTEGER 9e15;
    // for EVM wei, scale down to gwei so it stays well within safe integer range)
    const scaledBal = chain === 'btc' ? Number(bal) : Number(bal / 1_000_000_000n);
    weightedRiskNumerator += scaledBal * RISK_WEIGHT[addr.riskLevel];
  }

  const totalScaled = chain === 'btc' ? Number(totalBalance) : Number(totalBalance / 1_000_000_000n);

  let score = 0;
  let exposedPercentage = 0;

  if (totalScaled > 0) {
    const rawValueRatio = weightedRiskNumerator / totalScaled;
    const reusePenalty = Math.min(0.15, reusedCount * 0.03);
    score = Math.min(100, Math.round((rawValueRatio + (rawValueRatio > 0 ? reusePenalty : 0)) * 100));
    exposedPercentage = Number(((Number(chain === 'btc' ? exposedBalance : exposedBalance / 1_000_000_000n) / totalScaled) * 100).toFixed(2));
  } else {
    // No funds at risk; still flag if exposed addresses exist with 0 balance
    const anyExposed = addresses.some((a) => a.pubkeyExposed);
    score = anyExposed ? 5 : 0;
  }

  const hygieneGrade = computeHygieneGrade(score);
  const formatFn = chain === 'btc' ? formatSatsToBtc : (v: bigint) => formatWeiToEth(v, nativeSymbol);

  const summary =
    exposedAddresses === 0
      ? `All ${addresses.length} scanned address(es) are quantum-safe at rest (no exposed public keys holding funds).`
      : `${exposedAddresses} of ${addresses.length} address(es) have exposed public keys on-chain, putting ${formatFn(exposedBalance)} (${exposedPercentage}%) at risk of Shor's algorithm.`;

  return {
    chain,
    network,
    timestamp: new Date().toISOString(),
    quantumExposureScore: score,
    hygieneGrade,
    totalBalanceSmallestUnit: totalBalance.toString(),
    totalBalanceFormatted: formatFn(totalBalance),
    exposedBalanceSmallestUnit: exposedBalance.toString(),
    exposedBalanceFormatted: formatFn(exposedBalance),
    exposedPercentage,
    totalAddresses: addresses.length,
    exposedAddresses,
    safeAddresses,
    addresses,
    suggestedFreshAddresses,
    summary,
  };
}
