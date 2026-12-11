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
  ScanReport,
  buildEvmBatchSweep,
  buildSweepPsbt,
  fetchLiveBtcFeeRates,
  fetchLiveEvmFeeData,
  scanBtcAddresses,
  scanBtcXpub,
  scanEvmAddresses,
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

function printScanReport(report: ScanReport): void {
  console.log('');
  console.log(chalk.cyan.bold('══════════════════════════════════════════════════════════════════'));
  console.log(chalk.cyan.bold('  QUANTUM HYGIENE AUDIT REPORT (LIVE ON-CHAIN DATA)'));
  console.log(chalk.cyan.bold('══════════════════════════════════════════════════════════════════'));
  console.log(`  Chain / Network : ${chalk.white.bold(report.chain.toUpperCase())} (${report.network})`);
  console.log(`  Exposure Score  : ${chalk.bold(report.quantumExposureScore + '/100')}  |  Grade: ${gradeColor(report.hygieneGrade)}`);
  console.log(`  Total Balance   : ${chalk.white.bold(report.totalBalanceFormatted)}`);
  console.log(
    `  Exposed Value   : ${chalk.red.bold(report.exposedBalanceFormatted)} (${report.exposedPercentage}%)`
  );
  console.log(
    `  Addresses       : ${report.totalAddresses} scanned (${chalk.red(report.exposedAddresses + ' exposed')}, ${chalk.green(report.safeAddresses + ' safe')})`
  );
  console.log(`  Summary         : ${report.summary}`);
  console.log('');

  console.log(chalk.gray('  Address Breakdown:'));
  for (const a of report.addresses) {
    console.log(
      `  ${riskBadge(a.riskLevel)} ${chalk.white.bold(a.address)} ${chalk.gray(`[${a.scriptOrAccountType}]`)}`
    );
    console.log(
      `     Balance: ${chalk.white(a.balanceFormatted)} | Outgoing Txs/Nonce: ${a.outgoingTxCount} | Pubkey Exposed: ${
        a.pubkeyExposed ? chalk.red('YES') : chalk.green('NO')
      }`
    );
    console.log(`     ${chalk.gray(a.explanation)}`);
  }

  if (report.suggestedFreshAddresses && report.suggestedFreshAddresses.length > 0) {
    console.log('');
    console.log(chalk.green.bold('  Suggested Fresh Unexposed Destination(s):'));
    for (const addr of report.suggestedFreshAddresses) {
      console.log(`    → ${addr}`);
    }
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
      throw new Error('For EVM, provide --addresses <0x...,0x...> or --preset.');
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
  .description('Non-custodial Quantum Exposure Scanner & Address Rotation Tool (PSBT / EVM Batch)')
  .version('1.0.0');

program
  .command('scan')
  .description('Scan Bitcoin (xpub/addresses) or EVM addresses for on-chain public key exposure')
  .option('-c, --chain <chain>', 'Blockchain: btc or evm', 'btc')
  .option('-n, --network <network>', 'Network (mainnet, testnet, ethereum, arbitrum, base, polygon, sepolia)')
  .option('-a, --addresses <list>', 'Comma-separated list of addresses')
  .option('-x, --xpub <key>', 'Bitcoin extended public key (xpub/ypub/zpub/tpub/upub/vpub)')
  .option('-g, --gap-limit <n>', 'xpub gap limit', '5')
  .option('-r, --rpc <url>', 'Custom EVM JSON-RPC URL or Esplora API URL')
  .option('--preset', 'Scan real public mainnet example addresses live')
  .option('--json', 'Output raw JSON report')
  .action(async (opts) => {
    try {
      const report = await runScan(opts);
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

program
  .command('sweep')
  .description('Build a ready-to-sign PSBT (BTC) or Batch Transfer (EVM) to rotate exposed funds')
  .option('-c, --chain <chain>', 'Blockchain: btc or evm', 'btc')
  .option('-n, --network <network>', 'Network')
  .option('-a, --addresses <list>', 'Comma-separated list of source addresses')
  .option('-x, --xpub <key>', 'Bitcoin extended public key')
  .option('-g, --gap-limit <n>', 'xpub gap limit', '5')
  .option('-r, --rpc <url>', 'Custom EVM JSON-RPC URL or Esplora API URL')
  .option('-t, --to <addresses>', 'Fresh destination address(es) (comma-separated for BTC)')
  .option('--fee-rate <satPerVb>', 'BTC fee rate in sat/vB (defaults to live Mempool halfHourFee)')
  .option('--gas-price <gwei>', 'EVM maxFeePerGas in gwei (defaults to live RPC fee data)')
  .option('--include-safe', 'Also consolidate quantum-safe UTXOs/EOAs', false)
  .option('-o, --out <file>', 'Write PSBT base64 or EVM batch JSON to file')
  .option('--preset', 'Scan real public mainnet example addresses live')
  .option('--json', 'Output raw JSON')
  .action(async (opts) => {
    try {
      const report = await runScan(opts);
      const destRaw = opts.to || (report.suggestedFreshAddresses && report.suggestedFreshAddresses.join(','));
      if (!destRaw) {
        throw new Error('Destination address (--to) is required when no suggested fresh address is available.');
      }

      if (report.chain === 'btc') {
        let feeRate = opts.feeRate ? Number(opts.feeRate) : undefined;
        if (!feeRate) {
          const liveFees = await fetchLiveBtcFeeRates(report.network as BtcNetwork, opts.rpc);
          feeRate = liveFees.halfHourFee;
        }

        const psbtResult = buildSweepPsbt({
          report,
          destinationAddresses: destRaw.split(','),
          feeRateSatPerVb: feeRate,
          includeSafeUtxos: Boolean(opts.includeSafe),
        });

        if (opts.out) {
          fs.writeFileSync(path.resolve(opts.out), psbtResult.psbtBase64, 'utf8');
        }

        if (opts.json) {
          console.log(JSON.stringify({ report, psbt: psbtResult }, null, 2));
          return;
        }

        printScanReport(report);
        console.log(chalk.green.bold('  ✓ READY-TO-SIGN BIP174 PSBT GENERATED (ZERO PRIVATE KEY EXPOSURE)'));
        console.log(`    Inputs       : ${psbtResult.inputCount} UTXO(s) (${psbtResult.totalInputSats} sats)`);
        console.log(`    Outputs      : ${psbtResult.outputCount} fresh address(es)`);
        console.log(`    Est. Size    : ${psbtResult.estimatedVbytes} vBytes @ ${psbtResult.feeRateSatPerVb} sat/vB`);
        console.log(`    Miner Fee    : ${psbtResult.feeSats} sats`);
        console.log(`    Swept Amount : ${chalk.white.bold(psbtResult.sweptSats + ' sats')}`);
        console.log('');
        console.log(chalk.cyan('  PSBT (Base64):'));
        console.log(`  ${psbtResult.psbtBase64}`);
        if (opts.out) {
          console.log(chalk.green(`\n  Saved PSBT to ${path.resolve(opts.out)}`));
        }
        console.log('');
      } else {
        const dest = destRaw.split(',')[0].trim();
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

        if (opts.out) {
          fs.writeFileSync(path.resolve(opts.out), JSON.stringify(batch, null, 2), 'utf8');
        }

        if (opts.json) {
          console.log(JSON.stringify({ report, batch }, null, 2));
          return;
        }

        printScanReport(report);
        console.log(chalk.green.bold('  ✓ READY-TO-SIGN EVM BATCH SWEEP GENERATED (ZERO PRIVATE KEY EXPOSURE)'));
        console.log(`    Transactions : ${batch.transactions.length}`);
        console.log(`    Total Swept  : ${chalk.white.bold(batch.totalSweptFormatted)}`);
        console.log(`    Gas Price    : ${batch.gasPriceGwei} gwei`);
        console.log(`    Destination  : ${dest}`);
        for (const tx of batch.transactions) {
          console.log(`      • From ${tx.from} (nonce ${tx.nonce}) → ${tx.valueFormatted}`);
        }
        if (opts.out) {
          console.log(chalk.green(`\n  Saved EVM Batch JSON to ${path.resolve(opts.out)}`));
        }
        console.log('');
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${(err as Error).message}`));
      process.exit(1);
    }
  });

program.parse();
