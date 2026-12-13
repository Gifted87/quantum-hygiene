import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import {
  HybridKemKeyPair,
  MlDsaKeyPair,
  PqcAttestation,
  ScanReport,
  createPqcAttestation,
  generateHybridKemKeyPair,
  generateMlDsa65KeyPair,
  sha3Hex,
  signMlDsa65,
} from '@quantum-hygiene/core';

export interface ServerKeys {
  mldsa: MlDsaKeyPair;
  kem: HybridKemKeyPair;
}

export interface StoredAuditRun {
  id: string;
  workspaceId: string | null;
  walletId: string | null;
  chain: string;
  network: string;
  exposureScore: number;
  hygieneGrade: string;
  totalBalanceRaw: string;
  totalBalanceFormatted: string;
  exposedBalanceRaw: string;
  exposedBalanceFormatted: string;
  exposedPercentage: number;
  totalAddresses: number;
  exposedAddresses: number;
  reportJson: string;
  prevHash: string;
  rowHash: string;
  mldsaSigHex: string;
  mldsaPubkeyHex: string;
  isPublicCert: boolean;
  createdAt: string;
}

export class QuantumHygieneDb {
  public readonly db: DatabaseSync;
  public readonly keys: ServerKeys;
  public readonly defaultWorkspaceId = 'ws-default';
  public readonly defaultUserId = 'usr-local-owner';

  constructor(dbPath?: string) {
    const resolved =
      dbPath || process.env.QH_DB_PATH || path.resolve(process.cwd(), 'quantum-hygiene.db');
    if (resolved !== ':memory:') {
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
    }
    this.db = new DatabaseSync(resolved);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();
    this.keys = this.loadOrCreateServerKeys();
    this.ensureDefaultWorkspace();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS server_keys (
        id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE,
        email_verified INTEGER NOT NULL DEFAULT 0,
        wallet_address TEXT UNIQUE,
        mldsa_pubkey_hex TEXT,
        plan_tier TEXT NOT NULL DEFAULT 'free',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS magic_links (
        token_sha3 TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS auth_challenges (
        nonce TEXT PRIMARY KEY,
        address TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_label TEXT,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS workspaces (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        owner_user_id TEXT NOT NULL REFERENCES users(id),
        privacy_mode INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS workspace_members (
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        PRIMARY KEY (workspace_id, user_id)
      );

      CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_sha3 TEXT NOT NULL UNIQUE,
        rate_limit_rpm INTEGER NOT NULL DEFAULT 60,
        monthly_quota INTEGER NOT NULL DEFAULT 30000,
        requests_this_month INTEGER NOT NULL DEFAULT 0,
        last_used_at TEXT,
        revoked_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS wallets (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        label TEXT NOT NULL,
        chain TEXT NOT NULL,
        network TEXT NOT NULL,
        source_type TEXT NOT NULL,
        xpub_or_descriptor TEXT,
        master_fingerprint_hex TEXT,
        addresses_json TEXT,
        gap_limit INTEGER NOT NULL DEFAULT 5,
        poll_interval_mins INTEGER NOT NULL DEFAULT 1440,
        last_polled_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_runs (
        id TEXT PRIMARY KEY,
        workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
        wallet_id TEXT REFERENCES wallets(id) ON DELETE SET NULL,
        chain TEXT NOT NULL,
        network TEXT NOT NULL,
        exposure_score INTEGER NOT NULL,
        hygiene_grade TEXT NOT NULL,
        total_balance_raw TEXT NOT NULL,
        total_balance_formatted TEXT NOT NULL,
        exposed_balance_raw TEXT NOT NULL,
        exposed_balance_formatted TEXT NOT NULL,
        exposed_percentage REAL NOT NULL,
        total_addresses INTEGER NOT NULL,
        exposed_addresses INTEGER NOT NULL,
        report_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        row_hash TEXT NOT NULL,
        mldsa_sig_hex TEXT NOT NULL,
        mldsa_pubkey_hex TEXT NOT NULL,
        is_public_cert INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS migration_plans (
        id TEXT PRIMARY KEY,
        workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
        audit_run_id TEXT REFERENCES audit_runs(id) ON DELETE SET NULL,
        chain TEXT NOT NULL,
        network TEXT NOT NULL,
        privacy_mode TEXT NOT NULL,
        source_addresses_json TEXT NOT NULL,
        dest_addresses_json TEXT NOT NULL,
        fee_rate_label TEXT NOT NULL,
        estimated_fee_raw TEXT NOT NULL,
        payload_format TEXT NOT NULL,
        payload_sha3 TEXT NOT NULL,
        mldsa_sig_hex TEXT NOT NULL,
        status TEXT NOT NULL,
        broadcast_txids_json TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS alert_subscriptions (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        rule_type TEXT NOT NULL,
        chain TEXT NOT NULL,
        threshold_value REAL,
        channel TEXT NOT NULL,
        destination TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS alert_events (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        subscription_id TEXT REFERENCES alert_subscriptions(id) ON DELETE SET NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        details TEXT NOT NULL,
        delivered_at TEXT,
        acknowledged INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS watch_address_state (
        wallet_id TEXT NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        balance_raw TEXT NOT NULL,
        incoming_count INTEGER NOT NULL DEFAULT 0,
        outgoing_count INTEGER NOT NULL DEFAULT 0,
        pubkey_exposed INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (wallet_id, address)
      );

      CREATE INDEX IF NOT EXISTS idx_audit_runs_ws ON audit_runs(workspace_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_wallets_ws ON wallets(workspace_id);
      CREATE INDEX IF NOT EXISTS idx_alerts_ws ON alert_events(workspace_id, created_at DESC);
    `);

    // Additive migrations for databases created by earlier versions
    const subCols = new Set(
      (this.db.prepare('PRAGMA table_info(alert_subscriptions)').all() as Array<{ name: string }>).map(
        (c) => c.name
      )
    );
    const addSubCol = (name: string, ddl: string) => {
      if (!subCols.has(name)) this.db.exec(`ALTER TABLE alert_subscriptions ADD COLUMN ${ddl}`);
    };
    // Legacy rows predate double opt-in; treat them as already verified.
    addSubCol('verified', 'verified INTEGER NOT NULL DEFAULT 1');
    addSubCol('wallet_id', 'wallet_id TEXT REFERENCES wallets(id) ON DELETE CASCADE');
    addSubCol('confirm_token_sha3', 'confirm_token_sha3 TEXT');
    addSubCol('confirmed_at', 'confirmed_at TEXT');
    addSubCol('last_notified_at', 'last_notified_at TEXT');
    addSubCol('last_condition_met', 'last_condition_met INTEGER NOT NULL DEFAULT 0');
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_subs_confirm ON alert_subscriptions(confirm_token_sha3);'
    );
  }

  private loadOrCreateServerKeys(): ServerKeys {
    const row = this.db
      .prepare('SELECT payload_json FROM server_keys WHERE id = ?')
      .get('primary') as { payload_json: string } | undefined;

    if (row) {
      return JSON.parse(row.payload_json) as ServerKeys;
    }

    const keys: ServerKeys = {
      mldsa: generateMlDsa65KeyPair(),
      kem: generateHybridKemKeyPair(),
    };
    this.db
      .prepare('INSERT INTO server_keys (id, payload_json, created_at) VALUES (?, ?, ?)')
      .run('primary', JSON.stringify(keys), new Date().toISOString());
    return keys;
  }

  private ensureDefaultWorkspace(): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT OR IGNORE INTO users (id, email, email_verified, plan_tier, created_at)
         VALUES (?, ?, 1, 'pro', ?)`
      )
      .run(this.defaultUserId, 'local@quantumhygiene.local', now);

    this.db
      .prepare(
        `INSERT OR IGNORE INTO workspaces (id, name, owner_user_id, created_at)
         VALUES (?, ?, ?, ?)`
      )
      .run(this.defaultWorkspaceId, 'Personal Vault', this.defaultUserId, now);

    this.db
      .prepare(
        `INSERT OR IGNORE INTO workspace_members (workspace_id, user_id, role)
         VALUES (?, ?, 'admin')`
      )
      .run(this.defaultWorkspaceId, this.defaultUserId);
  }

  public getOrCreateUserByEmail(email: string): { id: string; email: string; workspaceId: string; planTier: string } {
    const clean = email.trim().toLowerCase();
    const existing = this.db
      .prepare('SELECT id, email, plan_tier FROM users WHERE email = ?')
      .get(clean) as { id: string; email: string; plan_tier: string } | undefined;

    if (existing) {
      const ws = this.db
        .prepare('SELECT id FROM workspaces WHERE owner_user_id = ? LIMIT 1')
        .get(existing.id) as { id: string } | undefined;
      return {
        id: existing.id,
        email: existing.email,
        workspaceId: ws?.id || this.defaultWorkspaceId,
        planTier: existing.plan_tier,
      };
    }

    const userId = `usr_${crypto.randomUUID().slice(0, 12)}`;
    const wsId = `ws_${crypto.randomUUID().slice(0, 12)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO users (id, email, email_verified, plan_tier, created_at) VALUES (?, ?, 1, 'free', ?)`
      )
      .run(userId, clean, now);
    this.db
      .prepare(`INSERT INTO workspaces (id, name, owner_user_id, created_at) VALUES (?, ?, ?, ?)`)
      .run(wsId, `${clean.split('@')[0]}'s Vault`, userId, now);
    this.db
      .prepare(`INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (?, ?, 'admin')`)
      .run(wsId, userId);

    return { id: userId, email: clean, workspaceId: wsId, planTier: 'free' };
  }

  public getOrCreateUserByWallet(address: string): { id: string; walletAddress: string; workspaceId: string; planTier: string } {
    const clean = address.trim().toLowerCase();
    const existing = this.db
      .prepare('SELECT id, wallet_address, plan_tier FROM users WHERE lower(wallet_address) = ?')
      .get(clean) as { id: string; wallet_address: string; plan_tier: string } | undefined;

    if (existing) {
      const ws = this.db
        .prepare('SELECT id FROM workspaces WHERE owner_user_id = ? LIMIT 1')
        .get(existing.id) as { id: string } | undefined;
      return {
        id: existing.id,
        walletAddress: existing.wallet_address,
        workspaceId: ws?.id || this.defaultWorkspaceId,
        planTier: existing.plan_tier,
      };
    }

    const userId = `usr_${crypto.randomUUID().slice(0, 12)}`;
    const wsId = `ws_${crypto.randomUUID().slice(0, 12)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(`INSERT INTO users (id, wallet_address, plan_tier, created_at) VALUES (?, ?, 'free', ?)`)
      .run(userId, address.trim(), now);
    this.db
      .prepare(`INSERT INTO workspaces (id, name, owner_user_id, created_at) VALUES (?, ?, ?, ?)`)
      .run(wsId, `Vault ${address.slice(0, 6)}...${address.slice(-4)}`, userId, now);
    this.db
      .prepare(`INSERT INTO workspace_members (workspace_id, user_id, role) VALUES (?, ?, 'admin')`)
      .run(wsId, userId);

    return { id: userId, walletAddress: address.trim(), workspaceId: wsId, planTier: 'free' };
  }

  public saveAuditRun(params: {
    report: ScanReport;
    workspaceId?: string | null;
    walletId?: string | null;
    isPublicCert?: boolean;
  }): { auditId: string; attestation: PqcAttestation } {
    const { report, workspaceId = this.defaultWorkspaceId, walletId = null, isPublicCert = true } = params;
    const auditId = `aud_${crypto.randomUUID().slice(0, 12)}`;
    const canonicalJson = JSON.stringify(report);

    const prev = this.db
      .prepare(
        'SELECT row_hash FROM audit_runs WHERE workspace_id IS ? ORDER BY created_at DESC LIMIT 1'
      )
      .get(workspaceId) as { row_hash: string } | undefined;

    const prevHash = prev?.row_hash || '0'.repeat(64);
    const attestation = createPqcAttestation(canonicalJson, prevHash, this.keys.mldsa);

    this.db
      .prepare(
        `INSERT INTO audit_runs (
          id, workspace_id, wallet_id, chain, network, exposure_score, hygiene_grade,
          total_balance_raw, total_balance_formatted, exposed_balance_raw, exposed_balance_formatted,
          exposed_percentage, total_addresses, exposed_addresses, report_json,
          prev_hash, row_hash, mldsa_sig_hex, mldsa_pubkey_hex, is_public_cert, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        auditId,
        workspaceId,
        walletId,
        report.chain,
        report.network,
        report.quantumExposureScore,
        report.hygieneGrade,
        report.totalBalanceSmallestUnit,
        report.totalBalanceFormatted,
        report.exposedBalanceSmallestUnit,
        report.exposedBalanceFormatted,
        report.exposedPercentage,
        report.totalAddresses,
        report.exposedAddresses,
        canonicalJson,
        attestation.prevHash,
        attestation.rowHash,
        attestation.signatureHex,
        attestation.publicKeyHex,
        isPublicCert ? 1 : 0,
        attestation.signedAt
      );

    return { auditId, attestation };
  }

  public listAuditRuns(workspaceId: string, limit = 25): StoredAuditRun[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM audit_runs WHERE workspace_id = ? ORDER BY created_at DESC LIMIT ?`
      )
      .all(workspaceId, limit) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: r.id as string,
      workspaceId: r.workspace_id as string | null,
      walletId: r.wallet_id as string | null,
      chain: r.chain as string,
      network: r.network as string,
      exposureScore: r.exposure_score as number,
      hygieneGrade: r.hygiene_grade as string,
      totalBalanceRaw: r.total_balance_raw as string,
      totalBalanceFormatted: r.total_balance_formatted as string,
      exposedBalanceRaw: r.exposed_balance_raw as string,
      exposedBalanceFormatted: r.exposed_balance_formatted as string,
      exposedPercentage: r.exposed_percentage as number,
      totalAddresses: r.total_addresses as number,
      exposedAddresses: r.exposed_addresses as number,
      reportJson: r.report_json as string,
      prevHash: r.prev_hash as string,
      rowHash: r.row_hash as string,
      mldsaSigHex: r.mldsa_sig_hex as string,
      mldsaPubkeyHex: r.mldsa_pubkey_hex as string,
      isPublicCert: Boolean(r.is_public_cert),
      createdAt: r.created_at as string,
    }));
  }

  public getAuditById(auditId: string): StoredAuditRun | null {
    const r = this.db
      .prepare('SELECT * FROM audit_runs WHERE id = ?')
      .get(auditId) as Record<string, unknown> | undefined;
    if (!r) return null;
    return {
      id: r.id as string,
      workspaceId: r.workspace_id as string | null,
      walletId: r.wallet_id as string | null,
      chain: r.chain as string,
      network: r.network as string,
      exposureScore: r.exposure_score as number,
      hygieneGrade: r.hygiene_grade as string,
      totalBalanceRaw: r.total_balance_raw as string,
      totalBalanceFormatted: r.total_balance_formatted as string,
      exposedBalanceRaw: r.exposed_balance_raw as string,
      exposedBalanceFormatted: r.exposed_balance_formatted as string,
      exposedPercentage: r.exposed_percentage as number,
      totalAddresses: r.total_addresses as number,
      exposedAddresses: r.exposed_addresses as number,
      reportJson: r.report_json as string,
      prevHash: r.prev_hash as string,
      rowHash: r.row_hash as string,
      mldsaSigHex: r.mldsa_sig_hex as string,
      mldsaPubkeyHex: r.mldsa_pubkey_hex as string,
      isPublicCert: Boolean(r.is_public_cert),
      createdAt: r.created_at as string,
    };
  }

  public createApiKey(workspaceId: string, name: string): { id: string; rawKey: string; keyPrefix: string } {
    const id = `key_${crypto.randomUUID().slice(0, 10)}`;
    const randomPart = crypto.randomBytes(24).toString('hex');
    const rawKey = `qh_live_${randomPart}`;
    const keyPrefix = rawKey.slice(0, 14);
    const keySha3 = sha3Hex(rawKey);
    this.db
      .prepare(
        `INSERT INTO api_keys (id, workspace_id, name, key_prefix, key_sha3, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(id, workspaceId, name, keyPrefix, keySha3, new Date().toISOString());
    return { id, rawKey, keyPrefix };
  }

  public listApiKeys(workspaceId: string): Array<Record<string, unknown>> {
    return this.db
      .prepare(
        `SELECT id, name, key_prefix, rate_limit_rpm, monthly_quota, requests_this_month, last_used_at, revoked_at, created_at
         FROM api_keys WHERE workspace_id = ? ORDER BY created_at DESC`
      )
      .all(workspaceId) as Array<Record<string, unknown>>;
  }

  public verifyApiKey(rawKey: string): { id: string; workspaceId: string } | null {
    const hash = sha3Hex(rawKey.trim());
    const row = this.db
      .prepare(
        `SELECT id, workspace_id, requests_this_month, monthly_quota FROM api_keys
         WHERE key_sha3 = ? AND revoked_at IS NULL`
      )
      .get(hash) as { id: string; workspace_id: string; requests_this_month: number; monthly_quota: number } | undefined;

    if (!row || row.requests_this_month >= row.monthly_quota) return null;

    this.db
      .prepare(
        `UPDATE api_keys SET requests_this_month = requests_this_month + 1, last_used_at = ? WHERE id = ?`
      )
      .run(new Date().toISOString(), row.id);

    return { id: row.id, workspaceId: row.workspace_id };
  }

  public revokeApiKey(workspaceId: string, keyId: string): void {
    this.db
      .prepare(`UPDATE api_keys SET revoked_at = ? WHERE id = ? AND workspace_id = ?`)
      .run(new Date().toISOString(), keyId, workspaceId);
  }

  public saveWallet(params: {
    workspaceId: string;
    label: string;
    chain: string;
    network: string;
    sourceType: string;
    xpubOrDescriptor?: string;
    masterFingerprintHex?: string;
    addresses?: string[];
    gapLimit?: number;
  }): { id: string } {
    const id = `wal_${crypto.randomUUID().slice(0, 10)}`;
    this.db
      .prepare(
        `INSERT INTO wallets (
          id, workspace_id, label, chain, network, source_type,
          xpub_or_descriptor, master_fingerprint_hex, addresses_json, gap_limit, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.workspaceId,
        params.label,
        params.chain,
        params.network,
        params.sourceType,
        params.xpubOrDescriptor ?? null,
        params.masterFingerprintHex ?? null,
        params.addresses ? JSON.stringify(params.addresses) : null,
        params.gapLimit ?? 5,
        new Date().toISOString()
      );
    return { id };
  }

  public listWallets(workspaceId: string): Array<Record<string, unknown>> {
    return this.db
      .prepare('SELECT * FROM wallets WHERE workspace_id = ? ORDER BY created_at DESC')
      .all(workspaceId) as Array<Record<string, unknown>>;
  }

  public deleteWallet(workspaceId: string, walletId: string): void {
    this.db
      .prepare('DELETE FROM wallets WHERE id = ? AND workspace_id = ?')
      .run(walletId, workspaceId);
  }

  public saveMigrationPlan(params: {
    workspaceId: string;
    auditRunId?: string | null;
    chain: string;
    network: string;
    privacyMode: string;
    sourceAddresses: string[];
    destAddresses: string[];
    feeRateLabel: string;
    estimatedFeeRaw: string;
    payloadFormat: string;
    payloadText: string;
  }): { id: string; payloadSha3: string; mldsaSigHex: string } {
    const id = `mig_${crypto.randomUUID().slice(0, 10)}`;
    const payloadSha3 = sha3Hex(params.payloadText);
    const mldsaSigHex = signMlDsa65(payloadSha3, this.keys.mldsa.secretKeyHex);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO migration_plans (
          id, workspace_id, audit_run_id, chain, network, privacy_mode,
          source_addresses_json, dest_addresses_json, fee_rate_label, estimated_fee_raw,
          payload_format, payload_sha3, mldsa_sig_hex, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'exported', ?, ?)`
      )
      .run(
        id,
        params.workspaceId,
        params.auditRunId ?? null,
        params.chain,
        params.network,
        params.privacyMode,
        JSON.stringify(params.sourceAddresses),
        JSON.stringify(params.destAddresses),
        params.feeRateLabel,
        params.estimatedFeeRaw,
        params.payloadFormat,
        payloadSha3,
        mldsaSigHex,
        now,
        now
      );
    return { id, payloadSha3, mldsaSigHex };
  }

  public listMigrationPlans(workspaceId: string): Array<Record<string, unknown>> {
    return this.db
      .prepare('SELECT * FROM migration_plans WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 30')
      .all(workspaceId) as Array<Record<string, unknown>>;
  }

  public updateMigrationStatus(
    workspaceId: string,
    planId: string,
    status: string,
    txids?: string[]
  ): void {
    this.db
      .prepare(
        `UPDATE migration_plans SET status = ?, broadcast_txids_json = COALESCE(?, broadcast_txids_json), updated_at = ?
         WHERE id = ? AND workspace_id = ?`
      )
      .run(
        status,
        txids ? JSON.stringify(txids) : null,
        new Date().toISOString(),
        planId,
        workspaceId
      );
  }

  public createAlertSubscription(params: {
    workspaceId: string;
    ruleType: string;
    chain: string;
    thresholdValue?: number;
    channel: string;
    destination: string;
    walletId?: string | null;
    verified?: boolean;
    confirmTokenSha3?: string | null;
  }): { id: string } {
    const id = `sub_${crypto.randomUUID().slice(0, 10)}`;
    const verified = params.verified ?? true;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO alert_subscriptions (
           id, workspace_id, rule_type, chain, threshold_value, channel, destination,
           wallet_id, verified, confirm_token_sha3, confirmed_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.workspaceId,
        params.ruleType,
        params.chain,
        params.thresholdValue ?? null,
        params.channel,
        params.destination,
        params.walletId ?? null,
        verified ? 1 : 0,
        params.confirmTokenSha3 ?? null,
        verified ? now : null,
        now
      );
    return { id };
  }

  /** Pending (unconfirmed) subscription with identical target, used to avoid duplicate sign-ups. */
  public findPendingDuplicateSubscription(params: {
    destination: string;
    ruleType: string;
    chain: string;
    watchTarget: string | null;
  }): Record<string, unknown> | null {
    const rows = this.db
      .prepare(
        `SELECT s.*, w.xpub_or_descriptor, w.addresses_json FROM alert_subscriptions s
         LEFT JOIN wallets w ON w.id = s.wallet_id
         WHERE s.destination = ? AND s.rule_type = ? AND s.chain = ? AND s.enabled = 1`
      )
      .all(params.destination, params.ruleType, params.chain) as Array<Record<string, unknown>>;
    for (const r of rows) {
      const target =
        (r.xpub_or_descriptor as string | null) ||
        (r.addresses_json ? (JSON.parse(r.addresses_json as string) as string[]).join(',') : null);
      if ((target ?? null) === (params.watchTarget ?? null)) return r;
    }
    return null;
  }

  public replaceConfirmToken(subId: string, confirmTokenSha3: string): void {
    this.db
      .prepare('UPDATE alert_subscriptions SET confirm_token_sha3 = ? WHERE id = ?')
      .run(confirmTokenSha3, subId);
  }

  public getSubscriptionById(subId: string): Record<string, unknown> | null {
    return (
      (this.db.prepare('SELECT * FROM alert_subscriptions WHERE id = ?').get(subId) as
        | Record<string, unknown>
        | undefined) ?? null
    );
  }

  /** Confirms a double opt-in token. Returns the subscription, or null if invalid/expired. */
  public confirmSubscriptionByToken(
    rawToken: string,
    maxAgeHours = 72
  ): Record<string, unknown> | null {
    const hash = sha3Hex(rawToken.trim());
    const row = this.db
      .prepare('SELECT * FROM alert_subscriptions WHERE confirm_token_sha3 = ? AND enabled = 1')
      .get(hash) as Record<string, unknown> | undefined;
    if (!row) return null;
    const ageMs = Date.now() - new Date(row.created_at as string).getTime();
    if (!Number(row.verified) && ageMs > maxAgeHours * 3_600_000) return null;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE alert_subscriptions SET verified = 1, confirmed_at = COALESCE(confirmed_at, ?), confirm_token_sha3 = NULL
         WHERE id = ?`
      )
      .run(now, row.id as string);
    this.db
      .prepare('UPDATE users SET email_verified = 1 WHERE email = ?')
      .run(row.destination as string);
    return this.getSubscriptionById(row.id as string);
  }

  /** Deterministic, unguessable unsubscribe token (keyed SHA3 over the subscription id). */
  public unsubscribeToken(subId: string): string {
    return sha3Hex(`qh-unsubscribe:${subId}:${this.keys.mldsa.secretKeyHex}`).slice(0, 40);
  }

  public unsubscribeWithToken(subId: string, token: string): boolean {
    const expected = Buffer.from(this.unsubscribeToken(subId));
    const provided = Buffer.from(token.trim());
    if (expected.length !== provided.length || !crypto.timingSafeEqual(expected, provided)) {
      return false;
    }
    const sub = this.getSubscriptionById(subId);
    if (!sub) return true; // already removed
    this.db.prepare('DELETE FROM alert_subscriptions WHERE id = ?').run(subId);
    // Remove the watch-only wallet created for this public subscription if nothing else uses it
    if (sub.wallet_id) {
      const others = this.db
        .prepare('SELECT COUNT(*) as cnt FROM alert_subscriptions WHERE wallet_id = ?')
        .get(sub.wallet_id as string) as { cnt: number };
      if (others.cnt === 0) {
        this.db.prepare('DELETE FROM wallets WHERE id = ?').run(sub.wallet_id as string);
      }
    }
    return true;
  }

  /** All verified, enabled subscriptions (optionally scoped to one workspace). */
  public listActiveSubscriptions(workspaceId?: string): Array<Record<string, unknown>> {
    if (workspaceId) {
      return this.db
        .prepare(
          'SELECT * FROM alert_subscriptions WHERE enabled = 1 AND verified = 1 AND workspace_id = ?'
        )
        .all(workspaceId) as Array<Record<string, unknown>>;
    }
    return this.db
      .prepare('SELECT * FROM alert_subscriptions WHERE enabled = 1 AND verified = 1')
      .all() as Array<Record<string, unknown>>;
  }

  public markSubscriptionEvaluated(subId: string, conditionMet: boolean, notified: boolean): void {
    if (notified) {
      this.db
        .prepare(
          'UPDATE alert_subscriptions SET last_condition_met = ?, last_notified_at = ? WHERE id = ?'
        )
        .run(conditionMet ? 1 : 0, new Date().toISOString(), subId);
    } else {
      this.db
        .prepare('UPDATE alert_subscriptions SET last_condition_met = ? WHERE id = ?')
        .run(conditionMet ? 1 : 0, subId);
    }
  }

  public getWalletById(walletId: string): Record<string, unknown> | null {
    return (
      (this.db.prepare('SELECT * FROM wallets WHERE id = ?').get(walletId) as
        | Record<string, unknown>
        | undefined) ?? null
    );
  }

  public markWalletPolled(walletId: string): void {
    this.db
      .prepare('UPDATE wallets SET last_polled_at = ? WHERE id = ?')
      .run(new Date().toISOString(), walletId);
  }

  public getWatchState(walletId: string): Map<
    string,
    { balanceRaw: string; incomingCount: number; outgoingCount: number; pubkeyExposed: boolean }
  > {
    const rows = this.db
      .prepare('SELECT * FROM watch_address_state WHERE wallet_id = ?')
      .all(walletId) as Array<Record<string, unknown>>;
    const map = new Map<
      string,
      { balanceRaw: string; incomingCount: number; outgoingCount: number; pubkeyExposed: boolean }
    >();
    for (const r of rows) {
      map.set(r.address as string, {
        balanceRaw: r.balance_raw as string,
        incomingCount: Number(r.incoming_count),
        outgoingCount: Number(r.outgoing_count),
        pubkeyExposed: Boolean(Number(r.pubkey_exposed)),
      });
    }
    return map;
  }

  public upsertWatchState(params: {
    walletId: string;
    address: string;
    balanceRaw: string;
    incomingCount: number;
    outgoingCount: number;
    pubkeyExposed: boolean;
  }): void {
    this.db
      .prepare(
        `INSERT INTO watch_address_state (wallet_id, address, balance_raw, incoming_count, outgoing_count, pubkey_exposed, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(wallet_id, address) DO UPDATE SET
           balance_raw = excluded.balance_raw,
           incoming_count = excluded.incoming_count,
           outgoing_count = excluded.outgoing_count,
           pubkey_exposed = excluded.pubkey_exposed,
           updated_at = excluded.updated_at`
      )
      .run(
        params.walletId,
        params.address,
        params.balanceRaw,
        params.incomingCount,
        params.outgoingCount,
        params.pubkeyExposed ? 1 : 0,
        new Date().toISOString()
      );
  }

  public listAlertSubscriptions(workspaceId: string): Array<Record<string, unknown>> {
    return this.db
      .prepare('SELECT * FROM alert_subscriptions WHERE workspace_id = ? ORDER BY created_at DESC')
      .all(workspaceId) as Array<Record<string, unknown>>;
  }

  public deleteAlertSubscription(workspaceId: string, subId: string): void {
    this.db
      .prepare('DELETE FROM alert_subscriptions WHERE id = ? AND workspace_id = ?')
      .run(subId, workspaceId);
  }

  public recordAlertEvent(params: {
    workspaceId: string;
    subscriptionId?: string | null;
    severity: string;
    title: string;
    details: string;
  }): { id: string } {
    const id = `evt_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO alert_events (id, workspace_id, subscription_id, severity, title, details, delivered_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        params.workspaceId,
        params.subscriptionId ?? null,
        params.severity,
        params.title,
        params.details,
        now,
        now
      );
    return { id };
  }

  public listAlertEvents(workspaceId: string, limit = 20): Array<Record<string, unknown>> {
    return this.db
      .prepare('SELECT * FROM alert_events WHERE workspace_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(workspaceId, limit) as Array<Record<string, unknown>>;
  }

  public getGlobalMetrics(): {
    totalAuditsRun: number;
    totalAddressesChecked: number;
    totalExposedAddressesFound: number;
    totalMigrationsDrafted: number;
    activeAlertSubscriptions: number;
  } {
    const audits = this.db
      .prepare(
        `SELECT COUNT(*) as cnt, COALESCE(SUM(total_addresses), 0) as addrs, COALESCE(SUM(exposed_addresses), 0) as exp FROM audit_runs`
      )
      .get() as { cnt: number; addrs: number; exp: number };
    const migs = this.db
      .prepare(`SELECT COUNT(*) as cnt FROM migration_plans`)
      .get() as { cnt: number };
    const subs = this.db
      .prepare(`SELECT COUNT(*) as cnt FROM alert_subscriptions WHERE enabled = 1 AND verified = 1`)
      .get() as { cnt: number };

    return {
      totalAuditsRun: audits.cnt,
      totalAddressesChecked: audits.addrs,
      totalExposedAddressesFound: audits.exp,
      totalMigrationsDrafted: migs.cnt,
      activeAlertSubscriptions: subs.cnt,
    };
  }

  public close(): void {
    this.db.close();
  }
}
