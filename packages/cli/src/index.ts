#!/usr/bin/env node
import { Command } from 'commander';
import chalk from 'chalk';
import fs from 'node:fs';
import path from 'node:path';
import {
  BtcNetwork,
  EvmNetwork,
  PUBLIC_BTC_PRESET_ADDRESSES,
  PUBLIC_EVM_PRESET_ADDRESSES,
  PqcAttestation,
  ScanReport,
  buildEvmBatchSweep,
  buildPrivacyRotationPsbts,
  buildSweepPsbt,
  detectSmartInput,
  fetchLiveBtcFeeRates,
  fetchLiveEvmFeeData,
  scanBtcAddresses,
  scanBtcXpub,
  scanEvmAddresses,
  verifyBtcDestinationFreshness,
  verifyEvmDestinationFreshness,
  verifyPqcAttestation,
} from '@quantum-hygiene/core';

const program = new Command();

function riskBadge(risk: string): string {
  switch (risk) {
    case 'critical':
      return chalk.bgRed.white.bold(' CRITICAL ');
    case 'high':
      return chalk.bgYellow.black.bold(' HIGH ');
    case 'medium':
      return chalk.yellow.bold('MEDIUM');
    default:
      return chalk.green.bold('SAFE');
  }
}

function gradeColor(grade: string): string {
  if (grade === 'A+' || grade === 'A') return chalk.green.bold(grade);
  if (grade === 'B' || grade === 'C') return chalk.yellow.bold(grade);
  return chalk.red.bold(grade);
}

function printScanReport(report: ScanReport, auditId?: string): void {
  console.log('');
  console.log(chalk.yellow.bold('══════════════════════════════════════════════════════════════════'));
  console.log(chalk.yellow.bold('  QUANTUM HYGIENE AUDIT REPORT (LIVE ON-CHAIN DATA)'));
  console.log(chalk.yellow.bold('══════════════════════════════════════════════════════════════════'));
  if (auditId) console.log(`  Attestation ID  : ${chalk.cyan(auditId)}`);
  console.log(`  Chain / Network : ${chalk.white.bold(report.chain.toUpperCase())} (${report.network})`);
  console.log(
    `  Exposure Score  : ${chalk.bold(report.quantumExposureScore + '/100')}  |  Grade: ${gradeColor(report.hygieneGrade)}`
  );
  console.log(`  Total Balance   : ${chalk.white.bold(report.totalBalanceFormatted)}`);
  console.log(
    `  Exposed Value   : ${chalk.red.bold(report.exposedBalanceFormatted)} (${report.exposedPercentage}%)`
  );
  console.log(
    `  Addresses       : ${report.totalAddresses} scanned (${chalk.red(report.exposedAddresses + ' exposed')}, ${chalk.green(report.safeAddresses + ' safe')})`
  );
  console.log(`  Summary         : ${report.summary}`);
  console.log('');

  for (const a of report.addresses) {
    console.log(
      `  ${riskBadge(a.riskLevel)} ${chalk.white.bold(a.address)} ${chalk.gray(`[${a.scriptOrAccountType}]`)}`
    );
    console.log(
      `     Balance: ${chalk.white(a.balanceFormatted)} | Outgoing/Nonce: ${a.outgoingTxCount} | Pubkey Exposed: ${
        a.pubkeyExposed ? chalk.red('YES') : chalk.green('NO')
      }`
    );
    if (a.erc20Balances && a.erc20Balances.length > 0) {
      console.log(
        `     ERC-20 Tokens: ${chalk.yellow(a.erc20Balances.map((t) => t.balanceFormatted).join(', '))}`
      );
    }
    console.log(`     ${chalk.gray(a.explanation)}`);
  }
  console.log('');
}

async function runScan(opts: {
  chain: string;
  network?: string;
  addresses?: string;
  xpub?: string;
  gapLimit?: string;
  rpc?: string;
  preset?: boolean;
}): Promise<ScanReport> {
  const chain = opts.chain.toLowerCase();

  if (chain === 'btc') {
    if (opts.xpub) {
      return await scanBtcXpub({
        xpub: opts.xpub,
        gapLimit: opts.gapLimit ? Number(opts.gapLimit) : 5,
        apiUrl: opts.rpc,
      });
    }
    const addrList = opts.addresses
      ? opts.addresses.split(',')
      : opts.preset
      ? PUBLIC_BTC_PRESET_ADDRESSES
      : null;

    if (!addrList) {
      throw new Error('For BTC, provide --xpub <key>, --addresses <a,b>, or --preset.');
    }
    return await scanBtcAddresses({
      addresses: addrList,
      network: (opts.network as BtcNetwork) || 'mainnet',
      apiUrl: opts.rpc,
    });
  }

  if (chain === 'evm') {
    const addrList = opts.addresses
      ? opts.addresses.split(',')
      : opts.preset
      ? PUBLIC_EVM_PRESET_ADDRESSES
      : null;

    if (!addrList) {
      throw new Error('For EVM, provide --addresses <0x...,vitalik.eth> or --preset.');
    }
    return await scanEvmAddresses({
      addresses: addrList,
      network: (opts.network as EvmNetwork) || 'ethereum',
      rpcUrl: opts.rpc,
    });
  }

  throw new Error(`Unsupported chain "${opts.chain}". Use "btc" or "evm".`);
}

program
  .name('quantum-hygiene')
  .description(
    'Hosted & Local Post-Quantum Exposure Checker, ML-DSA-65 Attestation Verifier & Non-Custodial Sweeper'
  )
  .version('2.0.0');

// Universal HIBP-style instant check
program
  .command('check <input>')
  .description('Auto-detect BTC address, xpub, descriptor, EVM address, or ENS and audit exposure')
  .option('--api <url>', 'Optional hosted Quantum Hygiene API URL (e.g. http://localhost:8787)')
  .option('--api-key <key>', 'Developer API key (qh_live_...)')
  .option('--json', 'Output raw JSON')
  .action(async (input, opts) => {
    try {
      if (opts.api) {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (opts.apiKey) headers['x-api-key'] = opts.apiKey;
        const res = await fetch(`${opts.api.replace(/\/+$/, '')}/v1/exposure/check`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ input }),
        });
        const data = (await res.json()) as {
          error?: string;
          auditId: string;
          report: ScanReport;
          attestation: PqcAttestation;
        };
        if (!res.ok) throw new Error(data.error || `API HTTP ${res.status}`);
        if (opts.json) {
          console.log(JSON.stringify(data, null, 2));
        } else {
          printScanReport(data.report, data.auditId);
          console.log(
            chalk.green(
              `  ✓ Signed with NIST FIPS 204 ML-DSA-65 (rowHash: ${data.attestation.rowHash.slice(0, 16)}...)`
            )
          );
          console.log('');
        }
        return;
      }

      const detected = detectSmartInput(input);
      let report: ScanReport;
      if (detected.chain === 'btc') {
        if (detected.mode === 'xpub' || detected.mode === 'descriptor') {
          report = await scanBtcXpub({
            xpub: detected.values[0],
            masterFingerprintHex: detected.masterFingerprintHex,
          });
        } else {
          report = await scanBtcAddresses({
            addresses: detected.values,
            network: detected.network as BtcNetwork,
          });
        }
      } else {
        report = await scanEvmAddresses({
          addresses: detected.values,
          network: detected.network as EvmNetwork,
        });
      }

      if (opts.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        printScanReport(report);
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${(err as Error).message}`));
      process.exit(1);
    }
  });

// Offline ML-DSA-65 Certificate Verifier
program
  .command('verify <source>')
  .description('Verify a NIST FIPS 204 ML-DSA-65 signed Quantum Hygiene certificate (local JSON file or URL)')
  .action(async (source) => {
    try {
      let data: { report: ScanReport; attestation: PqcAttestation; auditId?: string };
      if (source.startsWith('http://') || source.startsWith('https://')) {
        const res = await fetch(source);
        if (!res.ok) throw new Error(`HTTP ${res.status} fetching certificate`);
        data = (await res.json()) as typeof data;
      } else {
        data = JSON.parse(fs.readFileSync(path.resolve(source), 'utf8'));
      }

      const valid = verifyPqcAttestation(JSON.stringify(data.report), data.attestation);
      if (valid) {
        console.log(chalk.green.bold('\n  ✓ VALID NIST FIPS 204 ML-DSA-65 ATTESTATION'));
        console.log(`    Algorithm : ${data.attestation.algorithm} + ${data.attestation.hashAlgorithm}`);
        console.log(`    Row Hash  : ${data.attestation.rowHash}`);
        console.log(`    Grade     : ${gradeColor(data.report.hygieneGrade)} (${data.report.quantumExposureScore}/100)`);
        console.log(`    Signed At : ${data.attestation.signedAt}\n`);
      } else {
        console.error(chalk.red.bold('\n  ✖ INVALID OR TAMPERED ATTESTATION SIGNATURE\n'));
        process.exit(1);
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${(err as Error).message}`));
      process.exit(1);
    }
  });

program
  .command('scan')
  .description('Scan Bitcoin (xpub/addresses) or EVM addresses for on-chain public key exposure')
  .option('-c, --chain <chain>', 'Blockchain: btc or evm', 'btc')
  .option('-n, --network <network>', 'Network')
  .option('-a, --addresses <list>', 'Comma-separated list of addresses')
  .option('-x, --xpub <key>', 'Bitcoin extended public key')
  .option('-g, --gap-limit <n>', 'xpub gap limit', '5')
  .option('-r, --rpc <url>', 'Custom EVM JSON-RPC URL or Esplora API URL')
  .option('--preset', 'Scan real public mainnet example addresses live')
  .option('--json', 'Output raw JSON report')
  .action(async (opts) => {
    try {
      const report = await runScan(opts);
      if (opts.json) console.log(JSON.stringify(report, null, 2));
      else printScanReport(report);
    } catch (err) {
      console.error(chalk.red(`Error: ${(err as Error).message}`));
      process.exit(1);
    }
  });

program
  .command('sweep')
  .description('Build a ready-to-sign PSBT (BTC) or Batch Transfer (EVM) with live freshness check')
  .option('-c, --chain <chain>', 'Blockchain: btc or evm', 'btc')
  .option('-n, --network <network>', 'Network')
  .option('-a, --addresses <list>', 'Comma-separated list of source addresses')
  .option('-x, --xpub <key>', 'Bitcoin extended public key')
  .option('-g, --gap-limit <n>', 'xpub gap limit', '5')
  .option('-r, --rpc <url>', 'Custom EVM JSON-RPC URL or Esplora API URL')
  .option('-t, --to <addresses>', 'Fresh destination address(es)')
  .option('--privacy-mode <mode>', 'BTC mode: consolidated or one-to-one', 'consolidated')
  .option('--fee-rate <satPerVb>', 'BTC fee rate in sat/vB')
  .option('--gas-price <gwei>', 'EVM maxFeePerGas in gwei')
  .option('--include-safe', 'Also consolidate quantum-safe UTXOs/EOAs', false)
  .option('--skip-freshness-check', 'Skip live on-chain freshness check on destination', false)
  .option('-o, --out <file>', 'Write PSBT base64 or EVM batch JSON to file')
  .option('--preset', 'Scan real public mainnet example addresses live')
  .option('--json', 'Output raw JSON')
  .action(async (opts) => {
    try {
      const report = await runScan(opts);
      const destRaw = opts.to || (report.suggestedFreshAddresses && report.suggestedFreshAddresses.join(','));
      if (!destRaw) {
        throw new Error('Destination address (--to) is required.');
      }
      const destList = destRaw.split(',').map((s: string) => s.trim()).filter(Boolean);

      if (!opts.skipFreshnessCheck) {
        for (const d of destList) {
          const check =
            report.chain === 'btc'
              ? await verifyBtcDestinationFreshness(d, report.network as BtcNetwork, opts.rpc)
              : await verifyEvmDestinationFreshness(d, report.network as EvmNetwork, opts.rpc);
          if (!check.isFresh) {
            throw new Error(`Destination freshness gate blocked ${d}: ${check.reason}`);
          }
        }
      }

      if (report.chain === 'btc') {
        const feeRate = opts.feeRate
          ? Number(opts.feeRate)
          : (await fetchLiveBtcFeeRates(report.network as BtcNetwork, opts.rpc)).halfHourFee;

        if (opts.privacyMode === 'one-to-one') {
          const psbts = buildPrivacyRotationPsbts({
            report,
            destinationAddresses: destList,
            feeRateSatPerVb: feeRate,
          });
          if (opts.out) fs.writeFileSync(path.resolve(opts.out), JSON.stringify(psbts, null, 2));
          if (opts.json) {
            console.log(JSON.stringify({ report, psbts }, null, 2));
            return;
          }
          printScanReport(report);
          console.log(chalk.green.bold(`  ✓ BUILT ${psbts.length} PRIVACY-PRESERVING 1-TO-1 BIP174 PSBT(S)`));
          for (const p of psbts) {
            console.log(`    • Source ${p.sourceAddress} → ${p.sweptSats} sats (Fee: ${p.feeSats} sats)`);
            console.log(`      ${p.psbtBase64}`);
          }
          return;
        }

        const psbtResult = buildSweepPsbt({
          report,
          destinationAddresses: destList,
          feeRateSatPerVb: feeRate,
          includeSafeUtxos: Boolean(opts.includeSafe),
        });
        if (opts.out) fs.writeFileSync(path.resolve(opts.out), psbtResult.psbtBase64, 'utf8');
        if (opts.json) {
          console.log(JSON.stringify({ report, psbt: psbtResult }, null, 2));
          return;
        }
        printScanReport(report);
        console.log(chalk.green.bold('  ✓ READY-TO-SIGN BIP174 PSBT GENERATED (RBF ENABLED, ZERO KEY EXPOSURE)'));
        console.log(`    Inputs: ${psbtResult.inputCount} | Size: ${psbtResult.estimatedVbytes} vB | Fee: ${psbtResult.feeSats} sats | Swept: ${psbtResult.sweptSats} sats`);
        console.log(`\n  ${psbtResult.psbtBase64}\n`);
      } else {
        const dest = destList[0];
        let gasPriceGwei = opts.gasPrice ? Number(opts.gasPrice) : undefined;
        let priorityFeeGwei = 1.5;
        if (!gasPriceGwei) {
          const liveFee = await fetchLiveEvmFeeData(report.network as EvmNetwork, opts.rpc);
          gasPriceGwei = liveFee.maxFeePerGasGwei;
          priorityFeeGwei = liveFee.maxPriorityFeePerGasGwei;
        }
        const batch = buildEvmBatchSweep({
          report,
          destinationAddress: dest,
          gasPriceGwei,
          priorityFeeGwei,
          includeSafeEoas: Boolean(opts.includeSafe),
        });
        if (opts.out) fs.writeFileSync(path.resolve(opts.out), JSON.stringify(batch, null, 2), 'utf8');
        if (opts.json) {
          console.log(JSON.stringify({ report, batch }, null, 2));
          return;
        }
        printScanReport(report);
        console.log(chalk.green.bold('  ✓ READY-TO-SIGN EVM BATCH SWEEP GENERATED (ERC-20 BEFORE ETH)'));
        for (const tx of batch.transactions) {
          console.log(`    • [${tx.assetSymbol}] From ${tx.from} (nonce ${tx.nonce}) → ${tx.valueFormatted}`);
        }
        console.log('');
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${(err as Error).message}`));
      process.exit(1);
    }
  });

program.parse();
