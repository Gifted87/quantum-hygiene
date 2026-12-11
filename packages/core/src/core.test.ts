import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {
  buildEvmBatchSweep,
  buildScanReport,
  buildSweepPsbt,
  classifyBtcAddressExposure,
  classifyEvmAddressExposure,
  computeHygieneGrade,
  formatSatsToBtc,
  formatWeiToEth,
  getScriptPubKeyHexForAddress,
  parseExtendedPubKey,
} from './index.js';

describe('Quantum Hygiene Core Engine', () => {
  it('computes hygiene grades accurately', () => {
    assert.equal(computeHygieneGrade(0), 'A+');
    assert.equal(computeHygieneGrade(10), 'A');
    assert.equal(computeHygieneGrade(30), 'B');
    assert.equal(computeHygieneGrade(55), 'C');
    assert.equal(computeHygieneGrade(75), 'D');
    assert.equal(computeHygieneGrade(95), 'F');
  });

  it('classifies BTC address exposure correctly', () => {
    const spentP2wpkh = classifyBtcAddressExposure({
      scriptType: 'P2WPKH',
      balanceSats: 500_000,
      fundedTxoCount: 2,
      spentTxoCount: 1,
    });
    assert.equal(spentP2wpkh.pubkeyExposed, true);
    assert.equal(spentP2wpkh.riskLevel, 'critical');

    const freshP2wpkh = classifyBtcAddressExposure({
      scriptType: 'P2WPKH',
      balanceSats: 500_000,
      fundedTxoCount: 1,
      spentTxoCount: 0,
    });
    assert.equal(freshP2wpkh.pubkeyExposed, false);
    assert.equal(freshP2wpkh.riskLevel, 'safe');

    const taproot = classifyBtcAddressExposure({
      scriptType: 'P2TR',
      balanceSats: 500_000,
      fundedTxoCount: 1,
      spentTxoCount: 0,
    });
    assert.equal(taproot.pubkeyExposed, true);
    assert.equal(taproot.riskLevel, 'medium');
  });

  it('classifies EVM address exposure correctly', () => {
    const exposedEoa = classifyEvmAddressExposure({
      balanceWei: 1_000_000_000_000_000_000n,
      nonce: 5,
      isContract: false,
    });
    assert.equal(exposedEoa.pubkeyExposed, true);
    assert.equal(exposedEoa.riskLevel, 'critical');

    const freshEoa = classifyEvmAddressExposure({
      balanceWei: 1_000_000_000_000_000_000n,
      nonce: 0,
      isContract: false,
    });
    assert.equal(freshEoa.pubkeyExposed, false);
    assert.equal(freshEoa.riskLevel, 'safe');
  });

  it('parses BIP84 zpub and derives standard BIP32 node', () => {
    const zpub =
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
    const parsed = parseExtendedPubKey(zpub);
    assert.equal(parsed.scriptType, 'p2wpkh');
    assert.equal(parsed.network, 'mainnet');
    assert.ok(parsed.node.fingerprint.length === 4);
  });

  it('builds a valid BIP174 PSBT with witnessUtxo and bip32Derivation', () => {
    const addr = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
    const scriptPubKeyHex = getScriptPubKeyHexForAddress(addr, 'mainnet');
    const c = classifyBtcAddressExposure({
      scriptType: 'P2WPKH',
      balanceSats: 250_000,
      fundedTxoCount: 2,
      spentTxoCount: 1,
    });

    const report = buildScanReport({
      chain: 'btc',
      network: 'mainnet',
      addresses: [
        {
          address: addr,
          chain: 'btc',
          scriptOrAccountType: 'P2WPKH',
          derivationPath: "m/84'/0'/0'/0/0",
          balanceSmallestUnit: '250000',
          balanceFormatted: formatSatsToBtc(250_000),
          outgoingTxCount: 1,
          incomingTxCount: 2,
          pubkeyExposed: c.pubkeyExposed,
          addressReused: c.addressReused,
          riskLevel: c.riskLevel,
          exposureReason: c.exposureReason,
          explanation: c.explanation,
          utxos: [
            {
              txid: '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b',
              vout: 0,
              valueSats: 250_000,
              scriptPubKeyHex,
              address: addr,
              derivationPath: "m/84'/0'/0'/0/0",
              pubkeyHex: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
              masterFingerprintHex: '73c5da0a',
            },
          ],
        },
      ],
    });

    const psbtResult = buildSweepPsbt({
      report,
      destinationAddresses: ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'],
      feeRateSatPerVb: 12,
    });

    assert.ok(psbtResult.psbtBase64.startsWith('cHNidP8'));
    const parsed = bitcoin.Psbt.fromBase64(psbtResult.psbtBase64);
    assert.equal(parsed.txInputs.length, 1);
    assert.equal(parsed.txOutputs.length, 1);
    assert.ok(parsed.data.inputs[0].bip32Derivation?.length === 1);
  });

  it('builds an EVM batch sweep and Safe Batch JSON', () => {
    const bal = 2_000_000_000_000_000_000n;
    const c = classifyEvmAddressExposure({ balanceWei: bal, nonce: 4, isContract: false });
    const report = buildScanReport({
      chain: 'evm',
      network: 'ethereum',
      addresses: [
        {
          address: '0x742d35Cc6634C0532925a3b844Bc454e4438f44e',
          chain: 'evm',
          scriptOrAccountType: 'EOA',
          balanceSmallestUnit: bal.toString(),
          balanceFormatted: formatWeiToEth(bal),
          outgoingTxCount: 4,
          pubkeyExposed: c.pubkeyExposed,
          addressReused: c.addressReused,
          riskLevel: c.riskLevel,
          exposureReason: c.exposureReason,
          explanation: c.explanation,
        },
      ],
    });

    const sweep = buildEvmBatchSweep({
      report,
      destinationAddress: '0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc',
      gasPriceGwei: 20,
    });

    assert.equal(sweep.transactions.length, 1);
    assert.equal(sweep.safeBatchJson.transactions.length, 1);
    assert.ok(BigInt(sweep.totalSweptWei) > 0n);
  });
});
