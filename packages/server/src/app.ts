import { Hono } from 'hono';
import { cors } from 'hono/cors';
import crypto from 'node:crypto';
import { ethers } from 'ethers';
import {
  BtcNetwork,
  EvmNetwork,
  HybridKemEnvelope,
  detectSmartInput,
  fetchLiveBtcFeeRates,
  fetchLiveEvmFeeData,
  openHybridKemEnvelope,
  scanBtcAddresses,
  scanBtcXpub,
  scanEvmAddresses,
  sha3Hex,
  signPqcSessionToken,
  verifyBtcDestinationFreshness,
  verifyEvmDestinationFreshness,
  verifyPqcAttestation,
  verifyPqcSessionToken,
} from '@quantum-hygiene/core';
import { QuantumHygieneDb } from './db.js';
import {
  activeEmailProvider,
  baselineWallet,
  dispatchNotification,
  publicBaseUrl,
  runWatchtowerPass,
  unsubscribeUrlFor,
} from './watchtower.js';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const subscribeAttempts = new Map<string, number[]>();

/** Max 5 subscribe requests per email per hour (protects inboxes from abuse). */
function allowSubscribeAttempt(email: string): boolean {
  const now = Date.now();
  const recent = (subscribeAttempts.get(email) ?? []).filter((t) => now - t < 3_600_000);
  if (recent.length >= 5) {
    subscribeAttempts.set(email, recent);
    return false;
  }
  recent.push(now);
  subscribeAttempts.set(email, recent);
  return true;
}

function describeRule(ruleType: string, chain: string, threshold?: number | null): string {
  const chainName = chain === 'btc' ? 'Bitcoin' : 'Ethereum/EVM';
  if (ruleType === 'low_fee_window') {
    return `${chainName} fees dropping to ${threshold} ${chain === 'btc' ? 'sat/vB' : 'Gwei'} or lower`;
  }
  if (ruleType === 'exposure_flip') return `${chainName} public-key exposure`;
  return `${chainName} public-key exposure and deposits to exposed addresses`;
}

export interface CreateAppOptions {
  /** Scan the watched wallet right after email confirmation (default true). */
  baselineOnConfirm?: boolean;
}

export function createApp(store: QuantumHygieneDb, options: CreateAppOptions = {}) {
  const baselineOnConfirm = options.baselineOnConfirm ?? true;
  const app = new Hono();

  app.use('*', cors({ origin: '*', allowMethods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'] }));

  // Simple in-memory IP rate limiter for public endpoints
  const rateWindow = new Map<string, { count: number; resetAt: number }>();
  function checkRateLimit(ip: string, limit = 60): boolean {
    const now = Date.now();
    const rec = rateWindow.get(ip);
    if (!rec || now > rec.resetAt) {
      rateWindow.set(ip, { count: 1, resetAt: now + 60_000 });
      return true;
    }
    rec.count += 1;
    return rec.count <= limit;
  }

  function resolveWorkspaceContext(c: { req: { header: (name: string) => string | undefined } }): {
    workspaceId: string;
    userId: string;
    authenticated: boolean;
  } {
    const apiKey = c.req.header('x-api-key');
    if (apiKey) {
      const verified = store.verifyApiKey(apiKey);
      if (verified) {
        return {
          workspaceId: verified.workspaceId,
          userId: store.defaultUserId,
          authenticated: true,
        };
      }
    }

    const authHeader = c.req.header('authorization');
    if (authHeader?.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      const payload = verifyPqcSessionToken<{ sub: string; ws: string }>(
        token,
        store.keys.mldsa.publicKeyHex
      );
      if (payload?.ws && payload?.sub) {
        return {
          workspaceId: payload.ws,
          userId: payload.sub,
          authenticated: true,
        };
      }
    }

    return {
      workspaceId: store.defaultWorkspaceId,
      userId: store.defaultUserId,
      authenticated: false,
    };
  }

  // Health & PQC Public Keys
  app.get('/api/health', (c) =>
    c.json({
      status: 'ok',
      version: '2.0.0',
      pqcAlgorithms: ['ML-DSA-65 (FIPS 204)', 'X25519+ML-KEM-768 (FIPS 203)', 'SHA3-256'],
      storage: 'SQLite WAL (watch-only, zero private keys)',
    })
  );

  app.get('/api/pqc/public-keys', (c) =>
    c.json({
      mldsa65PublicKeyHex: store.keys.mldsa.publicKeyHex,
      x25519PublicKeyHex: store.keys.kem.x25519PublicKeyHex,
      mlKem768PublicKeyHex: store.keys.kem.mlKemPublicKeyHex,
    })
  );

  app.get('/api/stats/global', (c) => c.json(store.getGlobalMetrics()));

  // Live Fee Endpoints
  app.get('/v1/fees/btc', async (c) => {
    try {
      const network = (c.req.query('network') as BtcNetwork) || 'mainnet';
      const fees = await fetchLiveBtcFeeRates(network);
      return c.json(fees);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 502);
    }
  });

  app.get('/v1/fees/evm', async (c) => {
    try {
      const network = (c.req.query('network') as EvmNetwork) || 'ethereum';
      const fees = await fetchLiveEvmFeeData(network);
      return c.json(fees);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 502);
    }
  });

  // HIBP-Style Universal Public Exposure Checker
  app.post('/v1/exposure/check', async (c) => {
    const ip = c.req.header('x-forwarded-for') || 'local';
    if (!checkRateLimit(ip, 60)) {
      return c.json({ error: 'Rate limit exceeded. Use an API key for higher throughput.' }, 429);
    }

    try {
      const body = (await c.req.json()) as {
        input: string;
        evmNetwork?: EvmNetwork;
        btcNetwork?: BtcNetwork;
        gapLimit?: number;
        checkCrossChain?: boolean;
        includeErc20?: boolean;
        saveToWorkspace?: boolean;
        rpcUrl?: string;
      };

      const ctx = resolveWorkspaceContext(c);
      const detected = detectSmartInput(body.input, body.evmNetwork || 'ethereum');

      let report;
      if (detected.chain === 'btc') {
        if (detected.mode === 'xpub' || detected.mode === 'descriptor') {
          report = await scanBtcXpub({
            xpub: detected.values[0],
            gapLimit: body.gapLimit ?? 5,
            masterFingerprintHex: detected.masterFingerprintHex,
            apiUrl: body.rpcUrl,
          });
        } else {
          report = await scanBtcAddresses({
            addresses: detected.values,
            network: (body.btcNetwork || detected.network) as BtcNetwork,
            apiUrl: body.rpcUrl,
          });
        }
      } else {
        report = await scanEvmAddresses({
          addresses: detected.values,
          network: (body.evmNetwork || detected.network) as EvmNetwork,
          rpcUrl: body.rpcUrl,
          checkCrossChain: body.checkCrossChain ?? true,
          includeErc20: body.includeErc20 ?? true,
        });
      }

      const { auditId, attestation } = store.saveAuditRun({
        report,
        workspaceId: body.saveToWorkspace === false ? null : ctx.workspaceId,
        isPublicCert: true,
      });

      return c.json({
        auditId,
        detected,
        report,
        attestation,
        certificateUrl: `/v1/attestations/${auditId}`,
      });
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  // Public single-address REST endpoints (HIBP developer API style)
  app.get('/v1/exposure/btc/:address', async (c) => {
    try {
      const address = c.req.param('address');
      const network = (c.req.query('network') as BtcNetwork) || 'mainnet';
      const report = await scanBtcAddresses({ addresses: [address], network });
      const ctx = resolveWorkspaceContext(c);
      const { auditId, attestation } = store.saveAuditRun({ report, workspaceId: ctx.workspaceId });
      return c.json({ auditId, report, attestation });
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  app.get('/v1/exposure/evm/:addressOrEns', async (c) => {
    try {
      const target = c.req.param('addressOrEns');
      const network = (c.req.query('network') as EvmNetwork) || 'ethereum';
      const report = await scanEvmAddresses({ addresses: [target], network });
      const ctx = resolveWorkspaceContext(c);
      const { auditId, attestation } = store.saveAuditRun({ report, workspaceId: ctx.workspaceId });
      return c.json({ auditId, report, attestation });
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  // Live On-Chain Fresh Destination Verification Gate
  app.post('/v1/verify-destination', async (c) => {
    try {
      const body = (await c.req.json()) as {
        chain: 'btc' | 'evm';
        address: string;
        network?: string;
        rpcUrl?: string;
      };
      if (body.chain === 'btc') {
        const res = await verifyBtcDestinationFreshness(
          body.address,
          (body.network as BtcNetwork) || 'mainnet',
          body.rpcUrl
        );
        return c.json(res);
      } else {
        const res = await verifyEvmDestinationFreshness(
          body.address,
          (body.network as EvmNetwork) || 'ethereum',
          body.rpcUrl
        );
        return c.json(res);
      }
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  // Public Shareable ML-DSA-65 Attestation Certificate
  app.get('/v1/attestations/:auditId', (c) => {
    const audit = store.getAuditById(c.req.param('auditId'));
    if (!audit) return c.json({ error: 'Attestation not found.' }, 404);
    const attestation = {
      algorithm: 'ML-DSA-65' as const,
      hashAlgorithm: 'SHA3-256' as const,
      prevHash: audit.prevHash,
      rowHash: audit.rowHash,
      signatureHex: audit.mldsaSigHex,
      publicKeyHex: audit.mldsaPubkeyHex,
      signedAt: audit.createdAt,
    };
    const verified = verifyPqcAttestation(audit.reportJson, attestation);
    return c.json({
      auditId: audit.id,
      verified,
      report: JSON.parse(audit.reportJson),
      attestation,
    });
  });

  // Public "Notify Me" Subscription (HIBP model, double opt-in)
  app.post('/v1/notify/subscribe', async (c) => {
    try {
      const body = (await c.req.json()) as {
        email: string;
        chain?: 'btc' | 'evm';
        address?: string;
        ruleType?: 'address_reuse' | 'exposure_flip' | 'low_fee_window';
        thresholdValue?: number;
      };
      const email = (body.email || '').trim().toLowerCase();
      if (!EMAIL_RE.test(email)) {
        return c.json({ error: 'Enter a valid email address.' }, 400);
      }
      const ruleType = body.ruleType || 'address_reuse';
      if (!['address_reuse', 'exposure_flip', 'low_fee_window'].includes(ruleType)) {
        return c.json({ error: 'Unknown alert type.' }, 400);
      }

      const address = body.address?.trim() || '';
      let chain: 'btc' | 'evm' = body.chain === 'evm' ? 'evm' : 'btc';
      let detected: ReturnType<typeof detectSmartInput> | null = null;

      if (ruleType !== 'low_fee_window') {
        if (!address) {
          return c.json(
            { error: 'Enter the address or xpub you want us to watch for public-key exposure.' },
            400
          );
        }
        try {
          detected = detectSmartInput(address);
        } catch (err) {
          return c.json({ error: (err as Error).message }, 400);
        }
        chain = detected.chain as 'btc' | 'evm';
      } else {
        const t = Number(body.thresholdValue);
        if (!Number.isFinite(t) || t <= 0) {
          return c.json({ error: 'Enter a fee threshold greater than 0.' }, 400);
        }
      }

      if (!allowSubscribeAttempt(email)) {
        return c.json({ error: 'Too many requests for this email. Try again in an hour.' }, 429);
      }

      const user = store.getOrCreateUserByEmail(email);
      const watchTarget = detected ? detected.values.join(',') : null;
      const rawToken = crypto.randomBytes(24).toString('hex');
      const tokenSha3 = sha3Hex(rawToken);
      const confirmUrl = `${publicBaseUrl()}/v1/notify/confirm?token=${rawToken}`;
      const ruleText = describeRule(ruleType, chain, body.thresholdValue);

      const existing = store.findPendingDuplicateSubscription({
        destination: email,
        ruleType,
        chain,
        watchTarget,
      });

      let subId: string;
      if (existing && Number(existing.verified) === 1) {
        // Already active: tell the inbox owner, but give the requester the same response
        // so the endpoint can't be used to discover who is subscribed.
        subId = existing.id as string;
        await dispatchNotification({
          channel: 'email',
          destination: email,
          subject: 'You are already subscribed to Quantum Hygiene alerts',
          body: `Someone (hopefully you) asked to subscribe this email to alerts for ${ruleText}${
            watchTarget ? ` on ${watchTarget}` : ''
          }. This subscription is already active, so nothing has changed.`,
          unsubscribeUrl: unsubscribeUrlFor(store, subId),
        });
        return c.json({ ok: true, pendingConfirmation: true });
      }

      if (existing) {
        subId = existing.id as string;
        store.replaceConfirmToken(subId, tokenSha3);
      } else {
        let walletId: string | null = null;
        if (detected) {
          walletId = store.saveWallet({
            workspaceId: user.workspaceId,
            label: `Watched ${address.slice(0, 12)}...`,
            chain: detected.chain,
            network: detected.network,
            sourceType: detected.mode === 'xpub' ? 'xpub' : 'address_list',
            xpubOrDescriptor: detected.mode === 'xpub' ? detected.values[0] : undefined,
            addresses: detected.mode === 'xpub' ? undefined : detected.values,
          }).id;
        }
        subId = store.createAlertSubscription({
          workspaceId: user.workspaceId,
          ruleType,
          chain,
          thresholdValue: ruleType === 'low_fee_window' ? Number(body.thresholdValue) : undefined,
          channel: 'email',
          destination: email,
          walletId,
          verified: false,
          confirmTokenSha3: tokenSha3,
        }).id;
      }

      const delivery = await dispatchNotification({
        channel: 'email',
        destination: email,
        subject: 'Confirm your Quantum Hygiene alert subscription',
        body:
          `Please confirm you want alerts for ${ruleText}${watchTarget ? ` on:\n${watchTarget}` : '.'}\n\n` +
          `Confirm: ${confirmUrl}\n\n` +
          `This link expires in 72 hours. If you didn't request this, ignore this email and nothing will happen.`,
      });
      if (delivery === 'failed') {
        return c.json(
          {
            error:
              'Email delivery failed on the server (Render Free Tier blocks SMTP ports 465/587 — set RESEND_API_KEY or BREVO_API_KEY for HTTPS email delivery).',
          },
          502
        );
      }

      const exposeDevLink = activeEmailProvider() === 'console' && process.env.NODE_ENV !== 'production';
      return c.json({
        ok: true,
        pendingConfirmation: true,
        devConfirmUrl: exposeDevLink ? confirmUrl : undefined,
      });
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  // Double opt-in confirmation link (from email)
  app.get('/v1/notify/confirm', async (c) => {
    const token = c.req.query('token') || '';
    const sub = token ? store.confirmSubscriptionByToken(token) : null;
    if (!sub) {
      return c.redirect(`${publicBaseUrl()}/?notify=invalid`, 302);
    }

    // Snapshot current on-chain state so only future changes trigger alerts,
    // then send a welcome email describing the current exposure (best effort, async).
    void (async () => {
      let statusLine = '';
      if (sub.wallet_id && baselineOnConfirm) {
        try {
          const report = await baselineWallet(store, sub.wallet_id as string);
          if (report) {
            statusLine =
              report.exposedAddresses > 0
                ? `\n\nHeads up: right now ${report.exposedAddresses} of ${report.totalAddresses} watched address(es) already have an exposed public key, holding ${report.exposedBalanceFormatted}. We recommend sweeping these funds to a fresh address today: ${publicBaseUrl()}`
                : `\n\nCurrent status: no exposed public keys holding funds (${report.totalBalanceFormatted} watched).`;
          }
        } catch {
          // Baseline will be taken on the next watchtower pass instead
        }
      }
      await dispatchNotification({
        channel: sub.channel as string,
        destination: sub.destination as string,
        subject: 'Quantum Hygiene alerts are active',
        body: `You're subscribed to alerts for ${describeRule(
          sub.rule_type as string,
          sub.chain as string,
          sub.threshold_value as number | null
        )}. We'll email you only when something changes.${statusLine}`,
        unsubscribeUrl: unsubscribeUrlFor(store, sub.id as string),
      });
    })();

    return c.redirect(`${publicBaseUrl()}/?notify=confirmed`, 302);
  });

  // One-click unsubscribe (GET from email link, POST for RFC 8058 List-Unsubscribe-Post)
  const handleUnsubscribe = (subId: string, token: string) =>
    subId && token ? store.unsubscribeWithToken(subId, token) : false;

  app.get('/v1/notify/unsubscribe', (c) => {
    const ok = handleUnsubscribe(c.req.query('sub') || '', c.req.query('token') || '');
    return c.redirect(`${publicBaseUrl()}/?notify=${ok ? 'unsubscribed' : 'invalid'}`, 302);
  });

  app.post('/v1/notify/unsubscribe', (c) => {
    const ok = handleUnsubscribe(c.req.query('sub') || '', c.req.query('token') || '');
    return c.json({ ok }, ok ? 200 : 400);
  });

  // Passwordless Email Magic-Link Auth (issues ML-DSA-65 signed session tokens)
  app.post('/api/auth/magic-link', async (c) => {
    const body = (await c.req.json()) as { email: string };
    if (!body.email || !body.email.includes('@')) {
      return c.json({ error: 'Valid email required.' }, 400);
    }
    const rawToken = crypto.randomBytes(24).toString('hex');
    const tokenSha3 = sha3Hex(rawToken);
    const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
    store.db
      .prepare('INSERT INTO magic_links (token_sha3, email, expires_at) VALUES (?, ?, ?)')
      .run(tokenSha3, body.email.trim().toLowerCase(), expiresAt);

    const delivery = await dispatchNotification({
      channel: 'email',
      destination: body.email.trim().toLowerCase(),
      subject: 'Your Quantum Hygiene Sign-In Token',
      body: `Use this one-time token to sign in: ${rawToken}`,
    });

    if (delivery === 'failed') {
      return c.json(
        {
          error:
            'Email delivery failed on the server (Render Free Tier blocks SMTP ports 465/587 — set RESEND_API_KEY or BREVO_API_KEY for HTTPS email delivery).',
        },
        502
      );
    }

    return c.json({
      ok: true,
      message: 'One-time sign-in token sent to your email.',
      // Expose token in non-production for seamless local dev testing
      devToken:
        activeEmailProvider() === 'console' && process.env.NODE_ENV !== 'production'
          ? rawToken
          : undefined,
    });
  });

  app.post('/api/auth/verify-magic-link', async (c) => {
    const body = (await c.req.json()) as { token: string };
    const tokenSha3 = sha3Hex((body.token || '').trim());
    const row = store.db
      .prepare(
        'SELECT email, expires_at, consumed_at FROM magic_links WHERE token_sha3 = ?'
      )
      .get(tokenSha3) as { email: string; expires_at: string; consumed_at: string | null } | undefined;

    if (!row || row.consumed_at || new Date(row.expires_at).getTime() < Date.now()) {
      return c.json({ error: 'Invalid or expired magic-link token.' }, 401);
    }

    store.db
      .prepare('UPDATE magic_links SET consumed_at = ? WHERE token_sha3 = ?')
      .run(new Date().toISOString(), tokenSha3);

    const user = store.getOrCreateUserByEmail(row.email);
    const sessionToken = signPqcSessionToken(
      { sub: user.id, ws: user.workspaceId, email: user.email, exp: Date.now() + 7 * 86400_000 },
      store.keys.mldsa.secretKeyHex
    );
    return c.json({
      token: sessionToken,
      tokenAlgorithm: 'ML-DSA-65',
      user,
    });
  });

  // Wallet-Native Auth (EIP-4361 / EVM Signature -> ML-DSA-65 Session Token)
  app.post('/api/auth/wallet-challenge', async (c) => {
    const body = (await c.req.json()) as { address: string };
    if (!body.address || !ethers.isAddress(body.address)) {
      return c.json({ error: 'Valid EVM address required.' }, 400);
    }
    const nonce = crypto.randomBytes(16).toString('hex');
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    store.db
      .prepare('INSERT INTO auth_challenges (nonce, address, expires_at) VALUES (?, ?, ?)')
      .run(nonce, body.address.toLowerCase(), expiresAt);

    return c.json({
      nonce,
      message: `Quantum Hygiene Sign-In\nAddress: ${body.address}\nNonce: ${nonce}\nNo private key exposure; watch-only session authentication.`,
    });
  });

  app.post('/api/auth/wallet-verify', async (c) => {
    const body = (await c.req.json()) as { address: string; nonce: string; message: string; signature: string };
    const row = store.db
      .prepare('SELECT address, expires_at FROM auth_challenges WHERE nonce = ?')
      .get(body.nonce) as { address: string; expires_at: string } | undefined;

    if (!row || new Date(row.expires_at).getTime() < Date.now()) {
      return c.json({ error: 'Invalid or expired challenge nonce.' }, 401);
    }
    try {
      const recovered = ethers.verifyMessage(body.message, body.signature);
      if (recovered.toLowerCase() !== row.address.toLowerCase()) {
        return c.json({ error: 'Signature does not match address.' }, 401);
      }
      store.db.prepare('DELETE FROM auth_challenges WHERE nonce = ?').run(body.nonce);
      const user = store.getOrCreateUserByWallet(recovered);
      const sessionToken = signPqcSessionToken(
        { sub: user.id, ws: user.workspaceId, wallet: user.walletAddress, exp: Date.now() + 7 * 86400_000 },
        store.keys.mldsa.secretKeyHex
      );
      return c.json({ token: sessionToken, tokenAlgorithm: 'ML-DSA-65', user });
    } catch (err) {
      return c.json({ error: (err as Error).message }, 401);
    }
  });

  app.get('/api/auth/me', (c) => {
    const ctx = resolveWorkspaceContext(c);
    return c.json(ctx);
  });

  // Developer API Keys (HIBP Model)
  app.get('/api/keys', (c) => {
    const ctx = resolveWorkspaceContext(c);
    return c.json({ keys: store.listApiKeys(ctx.workspaceId) });
  });

  app.post('/api/keys', async (c) => {
    const ctx = resolveWorkspaceContext(c);
    const body = (await c.req.json()) as { name?: string };
    const created = store.createApiKey(ctx.workspaceId, body.name?.trim() || 'Default API Key');
    return c.json(created, 201);
  });

  app.delete('/api/keys/:id', (c) => {
    const ctx = resolveWorkspaceContext(c);
    store.revokeApiKey(ctx.workspaceId, c.req.param('id'));
    return c.json({ ok: true });
  });

  // Workspace Watch-Only Wallets (CBOM) — supports Hybrid X25519+ML-KEM-768 Envelope!
  app.get('/api/wallets', (c) => {
    const ctx = resolveWorkspaceContext(c);
    return c.json({ wallets: store.listWallets(ctx.workspaceId) });
  });

  app.post('/api/wallets', async (c) => {
    try {
      const ctx = resolveWorkspaceContext(c);
      const rawBody = (await c.req.json()) as {
        envelope?: HybridKemEnvelope;
        label?: string;
        input?: string;
        evmNetwork?: EvmNetwork;
        gapLimit?: number;
      };

      let payload = rawBody;
      let usedPqcEnvelope = false;
      if (rawBody.envelope) {
        const opened = await openHybridKemEnvelope(rawBody.envelope, store.keys.kem);
        payload = JSON.parse(opened);
        usedPqcEnvelope = true;
      }

      if (!payload.input) return c.json({ error: 'Wallet input (address, xpub, or descriptor) is required.' }, 400);
      const detected = detectSmartInput(payload.input, payload.evmNetwork || 'ethereum');
      const created = store.saveWallet({
        workspaceId: ctx.workspaceId,
        label: payload.label?.trim() || `${detected.chain.toUpperCase()} ${detected.mode}`,
        chain: detected.chain,
        network: detected.network,
        sourceType: detected.mode,
        xpubOrDescriptor:
          detected.mode === 'xpub' || detected.mode === 'descriptor' ? detected.values[0] : undefined,
        masterFingerprintHex: detected.masterFingerprintHex,
        addresses:
          detected.mode === 'xpub' || detected.mode === 'descriptor' ? undefined : detected.values,
        gapLimit: payload.gapLimit ?? 5,
      });

      return c.json({ ...created, detected, usedPqcEnvelope }, 201);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  app.delete('/api/wallets/:id', (c) => {
    const ctx = resolveWorkspaceContext(c);
    store.deleteWallet(ctx.workspaceId, c.req.param('id'));
    return c.json({ ok: true });
  });

  // Audit History (SQLite Hash-Chained)
  app.get('/api/audits', (c) => {
    const ctx = resolveWorkspaceContext(c);
    const limit = Number(c.req.query('limit') || 25);
    const runs = store.listAuditRuns(ctx.workspaceId, limit).map((r) => ({
      ...r,
      verified: verifyPqcAttestation(r.reportJson, {
        algorithm: 'ML-DSA-65',
        hashAlgorithm: 'SHA3-256',
        prevHash: r.prevHash,
        rowHash: r.rowHash,
        signatureHex: r.mldsaSigHex,
        publicKeyHex: r.mldsaPubkeyHex,
        signedAt: r.createdAt,
      }),
    }));
    return c.json({ audits: runs });
  });

  // Migration Plans (PSBT / EVM Batch Integrity Envelope)
  app.get('/api/migrations', (c) => {
    const ctx = resolveWorkspaceContext(c);
    return c.json({ migrations: store.listMigrationPlans(ctx.workspaceId) });
  });

  app.post('/api/migrations', async (c) => {
    try {
      const ctx = resolveWorkspaceContext(c);
      const body = (await c.req.json()) as {
        auditRunId?: string;
        chain: string;
        network: string;
        privacyMode: string;
        sourceAddresses: string[];
        destAddresses: string[];
        feeRateLabel: string;
        estimatedFeeRaw: string;
        payloadFormat: string;
        payloadText: string;
      };
      const saved = store.saveMigrationPlan({
        workspaceId: ctx.workspaceId,
        ...body,
      });
      return c.json({ ...saved, mldsaPublicKeyHex: store.keys.mldsa.publicKeyHex }, 201);
    } catch (err) {
      return c.json({ error: (err as Error).message }, 400);
    }
  });

  app.patch('/api/migrations/:id', async (c) => {
    const ctx = resolveWorkspaceContext(c);
    const body = (await c.req.json()) as { status: string; txids?: string[] };
    store.updateMigrationStatus(ctx.workspaceId, c.req.param('id'), body.status, body.txids);
    return c.json({ ok: true });
  });

  // Watchtower Alert Subscriptions & Manual Trigger
  app.get('/api/alerts', (c) => {
    const ctx = resolveWorkspaceContext(c);
    return c.json({
      subscriptions: store.listAlertSubscriptions(ctx.workspaceId),
      events: store.listAlertEvents(ctx.workspaceId),
    });
  });

  app.post('/api/alerts', async (c) => {
    const ctx = resolveWorkspaceContext(c);
    const body = (await c.req.json()) as {
      ruleType: string;
      chain: string;
      thresholdValue?: number;
      channel: string;
      destination: string;
    };
    const sub = store.createAlertSubscription({
      workspaceId: ctx.workspaceId,
      ...body,
    });
    return c.json(sub, 201);
  });

  app.delete('/api/alerts/:id', (c) => {
    const ctx = resolveWorkspaceContext(c);
    store.deleteAlertSubscription(ctx.workspaceId, c.req.param('id'));
    return c.json({ ok: true });
  });

  app.post('/api/watchtower/run', async (c) => {
    const ctx = resolveWorkspaceContext(c);
    const result = await runWatchtowerPass(store, ctx.workspaceId);
    return c.json(result);
  });

  // Public Health & Watchtower Status
  app.get('/v1/health', (c) => {
    const rawInterval = process.env.WATCHTOWER_INTERVAL_MINS;
    const watchtowerIntervalMins =
      rawInterval === undefined || rawInterval === '' ? 30 : Number(rawInterval);
    const metrics = store.getGlobalMetrics();
    return c.json({
      status: 'ok',
      emailProvider: activeEmailProvider(),
      watchtowerIntervalMins,
      publicUrl: publicBaseUrl(),
      activeVerifiedSubscriptions: metrics.activeAlertSubscriptions,
      pqc: {
        signature: 'ML-DSA-65 (NIST FIPS 204)',
        kem: 'X25519+ML-KEM-768 (NIST FIPS 203)',
        hashChain: 'SHA3-256',
      },
      timestamp: new Date().toISOString(),
    });
  });

  // External Cron Trigger (evaluates ALL verified workspaces; ideal for GitHub Actions / Render Cron)
  app.post('/v1/cron/watchtower', async (c) => {
    const expected = process.env.WATCHTOWER_CRON_SECRET;
    if (expected) {
      const auth = c.req.header('authorization') || '';
      const provided =
        c.req.header('x-cron-secret') || (auth.startsWith('Bearer ') ? auth.slice(7).trim() : '');
      const a = Buffer.from(expected);
      const b = Buffer.from(provided);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return c.json({ error: 'Unauthorized cron trigger.' }, 401);
      }
    }
    const result = await runWatchtowerPass(store);
    return c.json({ ok: true, ...result, timestamp: new Date().toISOString() });
  });

  return app;
}
