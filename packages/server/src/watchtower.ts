import nodemailer, { type Transporter } from 'nodemailer';
import {
  AddressAudit,
  BtcFeeRates,
  BtcNetwork,
  EvmFeeDataGwei,
  EvmNetwork,
  ScanReport,
  fetchLiveBtcFeeRates,
  fetchLiveEvmFeeData,
  scanBtcAddresses,
  scanBtcXpub,
  scanEvmAddresses,
} from '@quantum-hygiene/core';
import { QuantumHygieneDb } from './db.js';

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

export function publicBaseUrl(): string {
  return (process.env.QH_PUBLIC_URL || 'http://localhost:5173').replace(/\/+$/, '');
}

function feeCooldownHours(): number {
  const v = Number(process.env.QH_FEE_ALERT_COOLDOWN_HOURS);
  return Number.isFinite(v) && v > 0 ? v : 24;
}

// ---------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------

export interface NotificationPayload {
  channel: string;
  destination: string;
  subject: string;
  body: string;
  /** One-click unsubscribe URL (RFC 8058 List-Unsubscribe). */
  unsubscribeUrl?: string;
}

export type DeliveryResult = 'sent' | 'logged' | 'failed';

export function activeEmailProvider(): 'resend' | 'brevo' | 'smtp' | 'console' {
  if (process.env.RESEND_API_KEY) return 'resend';
  if (process.env.BREVO_API_KEY) return 'brevo';
  if (process.env.SMTP_USER && process.env.SMTP_PASS) return 'smtp';
  return 'console';
}

let cachedSmtpTransport: Transporter | null = null;

function getSmtpTransport(): Transporter {
  if (!cachedSmtpTransport) {
    const host = process.env.SMTP_HOST || 'smtp.gmail.com';
    const port = Number(process.env.SMTP_PORT || 465);
    const secure = process.env.SMTP_SECURE ? process.env.SMTP_SECURE === 'true' : port === 465;
    cachedSmtpTransport = nodemailer.createTransport({
      host,
      port,
      secure,
      connectionTimeout: 8_000,
      greetingTimeout: 8_000,
      socketTimeout: 10_000,
      auth: {
        user: process.env.SMTP_USER,
        // Strip spaces from 16-character Gmail App Passwords automatically
        pass: (process.env.SMTP_PASS || '').replace(/\s+/g, ''),
      },
    });
  }
  return cachedSmtpTransport;
}

export async function dispatchNotification(payload: NotificationPayload): Promise<DeliveryResult> {
  if (payload.channel === 'webhook' && payload.destination.startsWith('http')) {
    try {
      const res = await fetch(payload.destination, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: 'quantum-hygiene-watchtower',
          subject: payload.subject,
          body: payload.body,
          timestamp: new Date().toISOString(),
        }),
        signal: AbortSignal.timeout(10_000),
      });
      return res.ok ? 'sent' : 'failed';
    } catch {
      return 'failed';
    }
  }

  const body = payload.unsubscribeUrl
    ? `${payload.body}\n\n—\nUnsubscribe instantly: ${payload.unsubscribeUrl}`
    : payload.body;

  // 1. Resend HTTPS API (Port 443 — works on Render Free Tier)
  if (payload.channel === 'email' && process.env.RESEND_API_KEY) {
    try {
      const headers: Record<string, string> = {};
      if (payload.unsubscribeUrl) {
        headers['List-Unsubscribe'] = `<${payload.unsubscribeUrl}>`;
        headers['List-Unsubscribe-Post'] = 'List-Unsubscribe=One-Click';
      }
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: process.env.QH_FROM_EMAIL || 'Quantum Hygiene <onboarding@resend.dev>',
          to: [payload.destination],
          subject: payload.subject,
          text: body,
          headers,
        }),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => '');
        console.error(
          `[Watchtower] Resend rejected email to ${payload.destination}: HTTP ${res.status} ${errText}`
        );
        return 'failed';
      }
      return 'sent';
    } catch (err) {
      console.error(`[Watchtower] Resend email delivery failed: ${(err as Error).message}`);
      return 'failed';
    }
  }

  // 2. Brevo HTTPS API (Port 443 — works on Render Free Tier with a verified Gmail address)
  if (payload.channel === 'email' && process.env.BREVO_API_KEY) {
    try {
      const senderEmail =
        process.env.BREVO_SENDER_EMAIL ||
        process.env.SMTP_USER ||
        'alerts@quantumhygiene.io';
      const headers: Record<string, string> = {};
      if (payload.unsubscribeUrl) {
        headers['List-Unsubscribe'] = `<${payload.unsubscribeUrl}>`;
        headers['List-Unsubscribe-Post'] = 'List-Unsubscribe=One-Click';
      }
      const res = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'api-key': process.env.BREVO_API_KEY,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          sender: { name: 'Quantum Hygiene', email: senderEmail },
          to: [{ email: payload.destination }],
          subject: payload.subject,
          textContent: body,
          headers,
        }),
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => '');
        console.error(
          `[Watchtower] Brevo rejected email to ${payload.destination}: HTTP ${res.status} ${errText}`
        );
        return 'failed';
      }
      return 'sent';
    } catch (err) {
      console.error(`[Watchtower] Brevo email delivery failed: ${(err as Error).message}`);
      return 'failed';
    }
  }

  // 3. Direct SMTP (works on VPS / Paid Render; blocked on Render Free Tier)
  if (payload.channel === 'email' && process.env.SMTP_USER && process.env.SMTP_PASS) {
    try {
      const headers: Record<string, string> = {};
      if (payload.unsubscribeUrl) {
        headers['List-Unsubscribe'] = `<${payload.unsubscribeUrl}>`;
        headers['List-Unsubscribe-Post'] = 'List-Unsubscribe=One-Click';
      }
      await getSmtpTransport().sendMail({
        from: process.env.QH_FROM_EMAIL || `Quantum Hygiene <${process.env.SMTP_USER}>`,
        to: payload.destination,
        subject: payload.subject,
        text: body,
        headers,
      });
      return 'sent';
    } catch (err) {
      console.error(`[Watchtower] SMTP email delivery failed: ${(err as Error).message}`);
      return 'failed';
    }
  }

  // No email provider configured (local development): print the message to the server log.
  console.log(
    `\n[Watchtower:${payload.channel}] -> ${payload.destination}\nSubject: ${payload.subject}\n${body}\n`
  );
  return 'logged';
}

// ---------------------------------------------------------------------------
// Change detection
// ---------------------------------------------------------------------------

export interface WatchEvent {
  kind: 'exposure_flip' | 'reuse_deposit' | 'new_exposed_address';
  address: string;
  detail: string;
}

interface PrevState {
  balanceRaw: string;
  incomingCount: number;
  outgoingCount: number;
  pubkeyExposed: boolean;
}

/**
 * Compares a fresh audit against the last stored snapshot for the same address.
 * Returns only *new* events, so the same exposure never triggers twice.
 */
export function diffAddressState(
  prev: PrevState | undefined,
  cur: AddressAudit,
  walletHasBaseline: boolean
): WatchEvent[] {
  const curBalance = BigInt(cur.balanceSmallestUnit || '0');
  const curIncoming = cur.incomingTxCount ?? 0;

  if (!prev) {
    // First time we see this address. Only alert if the wallet was already baselined
    // (i.e. a newly derived xpub address appeared already exposed while holding funds).
    if (walletHasBaseline && cur.pubkeyExposed && curBalance > 0n) {
      return [
        {
          kind: 'new_exposed_address',
          address: cur.address,
          detail: `Newly active address ${cur.address} already has an exposed public key and holds ${cur.balanceFormatted}.`,
        },
      ];
    }
    return [];
  }

  const events: WatchEvent[] = [];
  const prevBalance = BigInt(prev.balanceRaw || '0');

  if (!prev.pubkeyExposed && cur.pubkeyExposed && curBalance > 0n) {
    events.push({
      kind: 'exposure_flip',
      address: cur.address,
      detail: `${cur.address} just broadcast its public key on-chain (outgoing spends: ${cur.outgoingTxCount}) and still holds ${cur.balanceFormatted}. Move the remaining funds to a fresh address.`,
    });
  }

  const receivedNewDeposit = curIncoming > prev.incomingCount || curBalance > prevBalance;
  if (prev.pubkeyExposed && cur.pubkeyExposed && receivedNewDeposit && curBalance > 0n) {
    events.push({
      kind: 'reuse_deposit',
      address: cur.address,
      detail: `${cur.address} received a new deposit even though its public key is already exposed. Balance is now ${cur.balanceFormatted}. Stop reusing this address and sweep it.`,
    });
  }

  return events;
}

// ---------------------------------------------------------------------------
// Watchtower pass
// ---------------------------------------------------------------------------

export interface WatchtowerDeps {
  scanWallet?: (wallet: Record<string, unknown>) => Promise<ScanReport | null>;
  fetchBtcFees?: () => Promise<BtcFeeRates>;
  fetchEvmFees?: () => Promise<EvmFeeDataGwei>;
  notify?: (payload: NotificationPayload) => Promise<DeliveryResult>;
}

export interface WatchtowerResult {
  checkedWallets: number;
  checkedSubscriptions: number;
  triggeredAlerts: number;
  errors: number;
}

async function defaultScanWallet(w: Record<string, unknown>): Promise<ScanReport | null> {
  const chain = w.chain as string;
  const network = w.network as string;
  if (chain === 'btc') {
    if (w.xpub_or_descriptor) {
      return scanBtcXpub({
        xpub: w.xpub_or_descriptor as string,
        gapLimit: (w.gap_limit as number) || 5,
        masterFingerprintHex: (w.master_fingerprint_hex as string) || undefined,
      });
    }
    if (w.addresses_json) {
      return scanBtcAddresses({
        addresses: JSON.parse(w.addresses_json as string),
        network: network as BtcNetwork,
      });
    }
  } else if (chain === 'evm' && w.addresses_json) {
    return scanEvmAddresses({
      addresses: JSON.parse(w.addresses_json as string),
      network: network as EvmNetwork,
    });
  }
  return null;
}

function buildCheckUrl(wallet: Record<string, unknown> | null): string {
  if (!wallet) return publicBaseUrl();
  const target =
    (wallet.xpub_or_descriptor as string) ||
    (wallet.addresses_json ? (JSON.parse(wallet.addresses_json as string) as string[])[0] : '');
  return target ? `${publicBaseUrl()}/?q=${encodeURIComponent(target)}` : publicBaseUrl();
}

/**
 * Evaluates every verified subscription (optionally scoped to one workspace):
 *  - low_fee_window: edge-triggered when fees cross below the threshold, with a cooldown.
 *  - address_reuse / exposure_flip: compares each watched address against its last
 *    stored snapshot and only alerts on new exposure flips or new deposits to exposed keys.
 */
export async function runWatchtowerPass(
  store: QuantumHygieneDb,
  scope?: string | { workspaceId?: string },
  deps: WatchtowerDeps = {}
): Promise<WatchtowerResult> {
  const workspaceId = typeof scope === 'string' ? scope : scope?.workspaceId;
  const scanWallet = deps.scanWallet ?? defaultScanWallet;
  const notify = deps.notify ?? dispatchNotification;
  const subs = await store.listActiveSubscriptions(workspaceId);

  const result: WatchtowerResult = {
    checkedWallets: 0,
    checkedSubscriptions: subs.length,
    triggeredAlerts: 0,
    errors: 0,
  };

  // ---- 1. Fee window rules (fees fetched at most once per chain per pass) ----
  let btcFees: BtcFeeRates | null | undefined;
  let evmFees: EvmFeeDataGwei | null | undefined;
  const cooldownMs = feeCooldownHours() * 3_600_000;

  for (const sub of subs.filter((s) => s.rule_type === 'low_fee_window')) {
    const threshold = Number(sub.threshold_value);
    if (!Number.isFinite(threshold)) continue;
    try {
      let current: number | null = null;
      let unit = '';
      if (sub.chain === 'btc') {
        if (btcFees === undefined) {
          btcFees = await (deps.fetchBtcFees ?? (() => fetchLiveBtcFeeRates('mainnet')))().catch(() => null);
        }
        if (btcFees) {
          current = btcFees.halfHourFee;
          unit = 'sat/vB';
        }
      } else {
        if (evmFees === undefined) {
          evmFees = await (deps.fetchEvmFees ?? (() => fetchLiveEvmFeeData('ethereum')))().catch(() => null);
        }
        if (evmFees) {
          current = evmFees.maxFeePerGasGwei;
          unit = 'Gwei';
        }
      }
      if (current === null) {
        result.errors += 1;
        continue;
      }

      const conditionMet = current <= threshold;
      const wasMet = Boolean(Number(sub.last_condition_met));
      const lastNotified = sub.last_notified_at ? new Date(sub.last_notified_at as string).getTime() : 0;
      const cooledDown = Date.now() - lastNotified >= cooldownMs;

      // Edge-triggered: alert when the fee newly drops below the threshold, and never
      // more than once per cooldown window even if fees oscillate around the line.
      if (conditionMet && !wasMet && cooledDown) {
        const chainName = sub.chain === 'btc' ? 'Bitcoin' : 'Ethereum';
        const title = `Low ${chainName} fee window: ${current} ${unit}`;
        const details =
          `${chainName} fees are now ${current} ${unit}, at or below your ${threshold} ${unit} target. ` +
          `This is a cheap moment to sweep exposed funds to a fresh address.\n\nOpen the sweep tool: ${publicBaseUrl()}`;
        await store.recordAlertEvent({
          workspaceId: sub.workspace_id as string,
          subscriptionId: sub.id as string,
          severity: 'medium',
          title,
          details,
        });
        await notify({
          channel: sub.channel as string,
          destination: sub.destination as string,
          subject: title,
          body: details,
          unsubscribeUrl: unsubscribeUrlFor(store, sub.id as string),
        });
        await store.markSubscriptionEvaluated(sub.id as string, true, true);
        result.triggeredAlerts += 1;
      } else {
        await store.markSubscriptionEvaluated(sub.id as string, conditionMet, false);
      }
    } catch {
      result.errors += 1;
    }
  }

  // ---- 2. Exposure / reuse rules (each wallet scanned at most once per pass) ----
  const exposureSubs = subs.filter(
    (s) => s.rule_type === 'address_reuse' || s.rule_type === 'exposure_flip'
  );

  // Map wallet -> subscriptions that watch it. Legacy subscriptions without a wallet_id
  // watch every wallet in their workspace with the same chain.
  const walletSubs = new Map<string, { wallet: Record<string, unknown>; subs: Array<Record<string, unknown>> }>();
  for (const sub of exposureSubs) {
    const wallets = sub.wallet_id
      ? [await store.getWalletById(sub.wallet_id as string)].filter(Boolean)
      : (await store.listWallets(sub.workspace_id as string)).filter((w) => w.chain === sub.chain);
    for (const w of wallets as Array<Record<string, unknown>>) {
      const entry = walletSubs.get(w.id as string) ?? { wallet: w, subs: [] };
      entry.subs.push(sub);
      walletSubs.set(w.id as string, entry);
    }
  }

  for (const { wallet, subs: watchers } of walletSubs.values()) {
    let report: ScanReport | null = null;
    try {
      report = await scanWallet(wallet);
    } catch {
      result.errors += 1;
      continue;
    }
    if (!report) continue;
    result.checkedWallets += 1;

    const walletId = wallet.id as string;
    const prevStates = await store.getWatchState(walletId);
    const walletHasBaseline = prevStates.size > 0;
    const events: WatchEvent[] = [];

    for (const audit of report.addresses) {
      events.push(...diffAddressState(prevStates.get(audit.address), audit, walletHasBaseline));
      await store.upsertWatchState({
        walletId,
        address: audit.address,
        balanceRaw: audit.balanceSmallestUnit,
        incomingCount: audit.incomingTxCount ?? 0,
        outgoingCount: audit.outgoingTxCount,
        pubkeyExposed: audit.pubkeyExposed,
      });
    }
    await store.markWalletPolled(walletId);
    await store.saveAuditRun({
      report,
      workspaceId: wallet.workspace_id as string,
      walletId,
      isPublicCert: false,
    });

    if (events.length === 0) continue;

    for (const sub of watchers) {
      const relevant =
        sub.rule_type === 'exposure_flip'
          ? events.filter((e) => e.kind !== 'reuse_deposit')
          : events;
      if (relevant.length === 0) continue;

      const title =
        relevant.length === 1
          ? relevant[0].kind === 'reuse_deposit'
            ? 'Quantum Hygiene alert: deposit to an exposed address'
            : 'Quantum Hygiene alert: public key newly exposed'
          : `Quantum Hygiene alert: ${relevant.length} exposure events`;
      const details =
        relevant.map((e) => `• ${e.detail}`).join('\n') +
        `\n\nWatched wallet: ${wallet.label}\nCurrent exposure: ${report.exposedAddresses}/${report.totalAddresses} address(es), ` +
        `${report.exposedBalanceFormatted} at risk (Grade ${report.hygieneGrade}).\n\n` +
        `Review and sweep: ${buildCheckUrl(wallet)}`;

      await store.recordAlertEvent({
        workspaceId: sub.workspace_id as string,
        subscriptionId: sub.id as string,
        severity: 'critical',
        title,
        details,
      });
      await notify({
        channel: sub.channel as string,
        destination: sub.destination as string,
        subject: title,
        body: details,
        unsubscribeUrl: unsubscribeUrlFor(store, sub.id as string),
      });
      await store.markSubscriptionEvaluated(sub.id as string, true, true);
      result.triggeredAlerts += 1;
    }
  }

  return result;
}

export function unsubscribeUrlFor(store: QuantumHygieneDb, subId: string): string {
  return `${publicBaseUrl()}/v1/notify/unsubscribe?sub=${encodeURIComponent(subId)}&token=${store.unsubscribeToken(subId)}`;
}

/**
 * Records the current state of a newly confirmed subscription's wallet so that
 * future passes only alert on changes (not on pre-existing exposure).
 * Returns the report so the confirmation email can describe the current status.
 */
export async function baselineWallet(
  store: QuantumHygieneDb,
  walletId: string,
  scanWallet: WatchtowerDeps['scanWallet'] = defaultScanWallet
): Promise<ScanReport | null> {
  const wallet = await store.getWalletById(walletId);
  if (!wallet) return null;
  const report = await scanWallet(wallet);
  if (!report) return null;
  for (const audit of report.addresses) {
    await store.upsertWatchState({
      walletId,
      address: audit.address,
      balanceRaw: audit.balanceSmallestUnit,
      incomingCount: audit.incomingTxCount ?? 0,
      outgoingCount: audit.outgoingTxCount,
      pubkeyExposed: audit.pubkeyExposed,
    });
  }
  await store.markWalletPolled(walletId);
  return report;
}

/** Background scheduler that never runs two passes concurrently. */
export function startWatchtowerScheduler(store: QuantumHygieneDb, intervalMins: number): () => void {
  let running = false;
  const tick = async () => {
    if (running) return;
    running = true;
    const started = Date.now();
    try {
      const r = await runWatchtowerPass(store);
      console.log(
        `[Watchtower] pass done in ${Date.now() - started}ms: ${r.checkedSubscriptions} subscription(s), ` +
          `${r.checkedWallets} wallet(s), ${r.triggeredAlerts} alert(s), ${r.errors} error(s)`
      );
    } catch (err) {
      console.error(`[Watchtower] pass failed: ${(err as Error).message}`);
    } finally {
      running = false;
    }
  };
  const first = setTimeout(tick, 15_000);
  const timer = setInterval(tick, intervalMins * 60_000);
  return () => {
    clearTimeout(first);
    clearInterval(timer);
  };
}
