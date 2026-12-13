import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {
  buildEvmBatchSweep,
  buildPrivacyRotationPsbts,
  buildScanReport,
  buildSweepPsbt,
  classifyBtcAddressExposure,
  classifyEvmAddressExposure,
  computeHygieneGrade,
  createPqcAttestation,
  detectSmartInput,
  formatSatsToBtc,
  formatWeiToEth,
  generateHybridKemKeyPair,
  generateMlDsa65KeyPair,
  getScriptPubKeyHexForAddress,
  isEip7702DelegatedCode,
  openHybridKemEnvelope,
  parseExtendedPubKey,
  parseHardwareWalletExportJson,
  sealHybridKemEnvelope,
  signPqcSessionToken,
  verifyPqcAttestation,
  verifyPqcSessionToken,
} from './index.js';

describe('Quantum Hygiene Core Engine v2', () => {
  it('computes hygiene grades accurately', () => {
    assert.equal(computeHygieneGrade(0), 'A+');
    assert.equal(computeHygieneGrade(10), 'A');
    assert.equal(computeHygieneGrade(30), 'B');
    assert.equal(computeHygieneGrade(55), 'C');
    assert.equal(computeHygieneGrade(75), 'D');
    assert.equal(computeHygieneGrade(95), 'F');
  });

  it('signs and verifies NIST FIPS 204 ML-DSA-65 attestations and session tokens', () => {
    const kp = generateMlDsa65KeyPair();
    const payload = JSON.stringify({ chain: 'btc', score: 0, grade: 'A+' });
    const att = createPqcAttestation(payload, '0'.repeat(64), kp);

    assert.equal(verifyPqcAttestation(payload, att), true);
    assert.equal(verifyPqcAttestation(payload + 'tamper', att), false);

    const token = signPqcSessionToken({ sub: 'user-1', exp: Date.now() + 60_000 }, kp.secretKeyHex);
    const verified = verifyPqcSessionToken<{ sub: string }>(token, kp.publicKeyHex);
    assert.equal(verified?.sub, 'user-1');
    assert.equal(verifyPqcSessionToken(token + '00', kp.publicKeyHex), null);
  });

  it('seals and opens Hybrid X25519 + NIST FIPS 203 ML-KEM-768 envelopes', async () => {
    const recipient = generateHybridKemKeyPair();
    const secretXpub =
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
    const envelope = await sealHybridKemEnvelope(
      secretXpub,
      recipient.x25519PublicKeyHex,
      recipient.mlKemPublicKeyHex
    );
    assert.equal(envelope.algorithm, 'X25519+ML-KEM-768+AES-256-GCM');
    const opened = await openHybridKemEnvelope(envelope, recipient);
    assert.equal(opened, secretXpub);
  });

  it('auto-detects smart inputs and parses Coldcard watch-only JSON', () => {
    const zpub =
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
    assert.equal(detectSmartInput(zpub).mode, 'xpub');
    assert.equal(detectSmartInput('vitalik.eth').mode, 'ens');
    assert.equal(detectSmartInput('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq').chain, 'btc');
    assert.equal(
      detectSmartInput(`wpkh([73c5da0a/84'/0'/0']${zpub}/0/*)`).masterFingerprintHex,
      '73c5da0a'
    );

    const parsedColdcard = parseHardwareWalletExportJson(
      JSON.stringify({ xfp: '73C5DA0A', bip84: { xpub: zpub } })
    );
    assert.equal(parsedColdcard.masterFingerprintHex, '73c5da0a');
    assert.equal(parsedColdcard.xpub, zpub);
  });

  it('classifies BTC and EVM (including EIP-7702 and cross-chain) exposure correctly', () => {
    const spentP2wpkh = classifyBtcAddressExposure({
      scriptType: 'P2WPKH',
      balanceSats: 500_000,
      fundedTxoCount: 2,
      spentTxoCount: 1,
    });
    assert.equal(spentP2wpkh.pubkeyExposed, true);
    assert.equal(spentP2wpkh.riskLevel, 'critical');

    assert.equal(isEip7702DelegatedCode('0xef01001234567890abcdef'), true);
    const eip7702 = classifyEvmAddressExposure({
      balanceWei: 1_000_000_000_000_000_000n,
      nonce: 2,
      isContract: false,
      isEip7702: true,
    });
    assert.equal(eip7702.exposureReason, 'EVM_EIP7702_DELEGATED_EXPOSED');

    const crossChain = classifyEvmAddressExposure({
      balanceWei: 1_000_000_000_000_000_000n,
      nonce: 0,
      isContract: false,
      crossChainExposedNetworks: ['Arbitrum One'],
    });
    assert.equal(crossChain.exposureReason, 'EVM_CROSS_CHAIN_EXPOSED');
    assert.equal(crossChain.pubkeyExposed, true);
  });

  it('builds consolidated and 1-to-1 privacy BIP174 PSBTs with RBF & bip32Derivation', () => {
    const zpub =
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
    assert.equal(parseExtendedPubKey(zpub).scriptType, 'p2wpkh');

    const addr1 = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
    const addr2 = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh';

    const report = buildScanReport({
      chain: 'btc',
      network: 'mainnet',
      addresses: [addr1, addr2].map((addr, idx) => ({
        address: addr,
        chain: 'btc',
        scriptOrAccountType: 'P2WPKH',
        derivationPath: `m/84'/0'/0'/0/${idx}`,
        balanceSmallestUnit: '250000',
        balanceFormatted: formatSatsToBtc(250_000),
        outgoingTxCount: 2,
        incomingTxCount: 3,
        pubkeyExposed: true,
        addressReused: true,
        riskLevel: 'critical',
        exposureReason: 'BTC_SPENT_PUBKEY_EXPOSED',
        explanation: 'Spent P2WPKH',
        utxos: [
          {
            txid: '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b',
            vout: idx,
            valueSats: 250_000,
            scriptPubKeyHex: getScriptPubKeyHexForAddress(addr, 'mainnet'),
            address: addr,
            derivationPath: `m/84'/0'/0'/0/${idx}`,
            pubkeyHex: '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
            masterFingerprintHex: '73c5da0a',
          },
        ],
      })),
    });

    const consolidated = buildSweepPsbt({
      report,
      destinationAddresses: ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'],
      feeRateSatPerVb: 12,
    });
    const parsed = bitcoin.Psbt.fromBase64(consolidated.psbtBase64);
    assert.equal(parsed.txInputs.length, 2);
    assert.equal(parsed.txInputs[0].sequence, 0xfffffffd);

    const privacyPsbts = buildPrivacyRotationPsbts({
      report,
      destinationAddresses: [
        'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
      ],
      feeRateSatPerVb: 12,
    });
    assert.equal(privacyPsbts.length, 2);
  });

  it('orders ERC-20 transfers BEFORE native ETH sweep in buildEvmBatchSweep', () => {
    const bal = 1_000_000_000_000_000_000n;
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
          pubkeyExposed: true,
          addressReused: true,
          riskLevel: 'high',
          exposureReason: 'EVM_NONCE_GT_ZERO',
          explanation: 'Exposed EOA',
          erc20Balances: [
            {
              symbol: 'USDC',
              contractAddress: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
              decimals: 6,
              balanceRaw: '500000000',
              balanceFormatted: '500.0000 USDC',
            },
          ],
        },
      ],
    });

    const sweep = buildEvmBatchSweep({
      report,
      destinationAddress: '0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc',
      gasPriceGwei: 20,
    });

    assert.equal(sweep.transactions.length, 2);
    assert.equal(sweep.transactions[0].assetSymbol, 'USDC');
    assert.equal(sweep.transactions[0].nonce, 4);
    assert.equal(sweep.transactions[1].assetSymbol, 'ETH');
    assert.equal(sweep.transactions[1].nonce, 5);
  });
});
