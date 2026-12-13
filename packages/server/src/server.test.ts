import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildScanReport,
  formatSatsToBtc,
  sealHybridKemEnvelope,
  verifyPqcAttestation,
} from '@quantum-hygiene/core';
import { QuantumHygieneDb } from './db.js';
import { createApp } from './app.js';
import { toPostgresSql } from './sql-driver.js';
import { NotificationPayload, runWatchtowerPass } from './watchtower.js';

function btcReport(opts: { balance: number; incoming: number; outgoing: number; exposed: boolean }) {
  return buildScanReport({
    chain: 'btc',
    network: 'mainnet',
    addresses: [
      {
        address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        chain: 'btc',
        scriptOrAccountType: 'P2WPKH',
        balanceSmallestUnit: String(opts.balance),
        balanceFormatted: formatSatsToBtc(opts.balance),
        outgoingTxCount: opts.outgoing,
        incomingTxCount: opts.incoming,
        pubkeyExposed: opts.exposed,
        addressReused: opts.outgoing > 0,
        riskLevel: opts.exposed ? 'high' : 'safe',
        exposureReason: opts.exposed ? 'BTC_SPENT_PUBKEY_EXPOSED' : 'QUANTUM_SAFE_AT_REST',
        explanation: 'test',
      },
    ],
  });
}

describe('Quantum Hygiene Hosted Server & SQLite PQC Persistence', () => {
  it('persists hash-chained ML-DSA-65 signed audit runs and serves verifiable certificates', async () => {
    const store = await QuantumHygieneDb.open({ dbPath: ':memory:' });
    const app = createApp(store);

    const report = buildScanReport({
      chain: 'btc',
      network: 'mainnet',
      addresses: [
        {
          address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
          chain: 'btc',
          scriptOrAccountType: 'P2WPKH',
          balanceSmallestUnit: '1000000',
          balanceFormatted: formatSatsToBtc(1_000_000),
          outgoingTxCount: 0,
          pubkeyExposed: false,
          addressReused: false,
          riskLevel: 'safe',
          exposureReason: 'QUANTUM_SAFE_AT_REST',
          explanation: 'Safe unspent P2WPKH',
        },
      ],
    });

    const { auditId, attestation } = await store.saveAuditRun({ report });
    assert.equal(verifyPqcAttestation(JSON.stringify(report), attestation), true);

    const res = await app.request(`/v1/attestations/${auditId}`);
    assert.equal(res.status, 200);
    const data = (await res.json()) as { verified: boolean; auditId: string };
    assert.equal(data.verified, true);
    assert.equal(data.auditId, auditId);

    await store.close();
  });

  it('supports passwordless magic-link ML-DSA-65 auth, Developer API keys, and Hybrid ML-KEM-768 wallet onboarding', async () => {
    const store = await QuantumHygieneDb.open({ dbPath: ':memory:' });
    const app = createApp(store);

    // 1. Magic-link login -> ML-DSA-65 signed session token
    const mlRes = await app.request('/api/auth/magic-link', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com' }),
    });
    assert.equal(mlRes.status, 200);
    const { devToken } = (await mlRes.json()) as { devToken: string };
    assert.ok(devToken);

    const verifyRes = await app.request('/api/auth/verify-magic-link', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: devToken }),
    });
    assert.equal(verifyRes.status, 200);
    const authData = (await verifyRes.json()) as { token: string; tokenAlgorithm: string };
    assert.equal(authData.tokenAlgorithm, 'ML-DSA-65');

    // 2. Create Developer API Key using ML-DSA-65 Bearer session
    const keyRes = await app.request('/api/keys', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${authData.token}`,
      },
      body: JSON.stringify({ name: 'Exchange Withdrawal Check' }),
    });
    assert.equal(keyRes.status, 201);
    const keyData = (await keyRes.json()) as { rawKey: string };
    assert.ok(keyData.rawKey.startsWith('qh_live_'));

    // 3. Submit watch-only xpub via Hybrid X25519 + ML-KEM-768 envelope authenticated by API key
    const pubRes = await app.request('/api/pqc/public-keys');
    const pubKeys = (await pubRes.json()) as {
      x25519PublicKeyHex: string;
      mlKem768PublicKeyHex: string;
    };

    const envelope = await sealHybridKemEnvelope(
      JSON.stringify({
        label: 'Coldcard Vault',
        input:
          'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
      }),
      pubKeys.x25519PublicKeyHex,
      pubKeys.mlKem768PublicKeyHex
    );

    const walRes = await app.request('/api/wallets', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': keyData.rawKey,
      },
      body: JSON.stringify({ envelope }),
    });
    assert.equal(walRes.status, 201);
    const walData = (await walRes.json()) as { usedPqcEnvelope: boolean };
    assert.equal(walData.usedPqcEnvelope, true);

    await store.close();
  });

  it('Notify Me: double opt-in, change-only alerts, fee cooldown, and one-click unsubscribe', async () => {
    const store = await QuantumHygieneDb.open({ dbPath: ':memory:' });
    const app = createApp(store, { baselineOnConfirm: false });
    const sent: NotificationPayload[] = [];
    const notify = async (p: NotificationPayload) => {
      sent.push(p);
      return 'logged' as const;
    };

    // Missing address for exposure alerts is rejected
    const bad = await app.request('/v1/notify/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@example.com', ruleType: 'address_reuse' }),
    });
    assert.equal(bad.status, 400);

    const subRes = await app.request('/v1/notify/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'bob@example.com',
        ruleType: 'address_reuse',
        address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
      }),
    });
    assert.equal(subRes.status, 200);
    const { devConfirmUrl } = (await subRes.json()) as { devConfirmUrl: string };
    assert.ok(devConfirmUrl);

    // Unconfirmed subscriptions are never evaluated
    let scanned = 0;
    let current = btcReport({ balance: 100_000, incoming: 1, outgoing: 0, exposed: false });
    const scanWallet = async () => {
      scanned += 1;
      return current;
    };
    let r = await runWatchtowerPass(store, undefined, { scanWallet, notify });
    assert.equal(r.checkedSubscriptions, 0);
    assert.equal(scanned, 0);

    // Confirm via the emailed link
    const token = new URL(devConfirmUrl).searchParams.get('token')!;
    const confirmRes = await app.request(`/v1/notify/confirm?token=${token}`);
    assert.equal(confirmRes.status, 302);
    assert.match(confirmRes.headers.get('location') || '', /notify=confirmed/);
    // Reused token is invalid
    const again = await app.request(`/v1/notify/confirm?token=${token}`);
    assert.match(again.headers.get('location') || '', /notify=invalid/);

    // First pass records a baseline only (no alert)
    r = await runWatchtowerPass(store, undefined, { scanWallet, notify });
    assert.equal(r.checkedSubscriptions, 1);
    assert.equal(r.triggeredAlerts, 0);

    // Unchanged state -> still no alert
    r = await runWatchtowerPass(store, undefined, { scanWallet, notify });
    assert.equal(r.triggeredAlerts, 0);

    // Address spends (public key exposed) while funds remain -> one alert
    current = btcReport({ balance: 60_000, incoming: 1, outgoing: 1, exposed: true });
    r = await runWatchtowerPass(store, undefined, { scanWallet, notify });
    assert.equal(r.triggeredAlerts, 1);
    assert.match(sent.at(-1)!.subject, /newly exposed/);
    assert.ok(sent.at(-1)!.unsubscribeUrl);

    // Same exposed state again -> no duplicate alert
    r = await runWatchtowerPass(store, undefined, { scanWallet, notify });
    assert.equal(r.triggeredAlerts, 0);

    // New deposit to the exposed address -> reuse alert
    current = btcReport({ balance: 90_000, incoming: 2, outgoing: 1, exposed: true });
    r = await runWatchtowerPass(store, undefined, { scanWallet, notify });
    assert.equal(r.triggeredAlerts, 1);
    assert.match(sent.at(-1)!.subject, /deposit to an exposed address/);

    // Unsubscribe with a forged token fails, real token works
    const unsubUrl = new URL(sent.at(-1)!.unsubscribeUrl!);
    const subId = unsubUrl.searchParams.get('sub')!;
    const forged = await app.request(`/v1/notify/unsubscribe?sub=${subId}&token=${'0'.repeat(40)}`);
    assert.match(forged.headers.get('location') || '', /notify=invalid/);
    const unsub = await app.request(`/v1/notify/unsubscribe${unsubUrl.search}`);
    assert.match(unsub.headers.get('location') || '', /notify=unsubscribed/);
    r = await runWatchtowerPass(store, undefined, { scanWallet, notify });
    assert.equal(r.checkedSubscriptions, 0);

    // Fee window: edge-triggered + cooldown
    const feeRes = await app.request('/v1/notify/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'carol@example.com', ruleType: 'low_fee_window', chain: 'btc', thresholdValue: 5 }),
    });
    const feeConfirm = new URL(((await feeRes.json()) as { devConfirmUrl: string }).devConfirmUrl);
    await app.request(`/v1/notify/confirm${feeConfirm.search}`);

    let fee = 3;
    const fetchBtcFees = async () => ({ fastestFee: fee, halfHourFee: fee, hourFee: fee, minimumFee: 1 });
    r = await runWatchtowerPass(store, undefined, { fetchBtcFees, notify });
    assert.equal(r.triggeredAlerts, 1); // dropped below 5
    r = await runWatchtowerPass(store, undefined, { fetchBtcFees, notify });
    assert.equal(r.triggeredAlerts, 0); // still below: no repeat
    fee = 9;
    await runWatchtowerPass(store, undefined, { fetchBtcFees, notify });
    fee = 2;
    r = await runWatchtowerPass(store, undefined, { fetchBtcFees, notify });
    assert.equal(r.triggeredAlerts, 0); // crossed again but within 24h cooldown

    await store.close();
  });
});
