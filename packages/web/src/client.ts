import {
  BtcNetwork,
  DestinationFreshnessResult,
  EvmNetwork,
  PqcAttestation,
  ScanReport,
  SmartInputDetection,
  sealHybridKemEnvelope,
} from '@quantum-hygiene/core';

export const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

let authToken: string | null =
  typeof window !== 'undefined' ? window.sessionStorage.getItem('qh_session') : null;

export function setAuthToken(token: string | null) {
  authToken = token;
  if (typeof window !== 'undefined') {
    if (token) window.sessionStorage.setItem('qh_session', token);
    else window.sessionStorage.removeItem('qh_session');
  }
}

export function getAuthToken(): string | null {
  return authToken;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string>) || {}),
  };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;

  const fullUrl = url.startsWith('http') ? url : `${API_BASE}${url}`;
  const res = await fetch(fullUrl, { cache: 'no-store', ...init, headers });
  const data = (await res.json()) as T & { error?: string };
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

export interface CheckResult {
  auditId: string;
  detected: SmartInputDetection;
  report: ScanReport;
  attestation: PqcAttestation;
  certificateUrl: string;
}

export const client = {
  getGlobalStats: () =>
    requestJson<{
      totalAuditsRun: number;
      totalAddressesChecked: number;
      totalExposedAddressesFound: number;
      totalMigrationsDrafted: number;
      activeAlertSubscriptions: number;
    }>('/api/stats/global'),

  getPqcKeys: () =>
    requestJson<{
      mldsa65PublicKeyHex: string;
      x25519PublicKeyHex: string;
      mlKem768PublicKeyHex: string;
    }>('/api/pqc/public-keys'),

  checkExposure: (input: string, evmNetwork: EvmNetwork = 'ethereum', btcNetwork?: BtcNetwork) =>
    requestJson<CheckResult>('/v1/exposure/check', {
      method: 'POST',
      body: JSON.stringify({ input, evmNetwork, btcNetwork }),
    }),

  verifyDestination: (chain: 'btc' | 'evm', address: string, network: string) =>
    requestJson<DestinationFreshnessResult>('/v1/verify-destination', {
      method: 'POST',
      body: JSON.stringify({ chain, address, network }),
    }),

  subscribeEmail: (params: {
    email: string;
    chain: 'btc' | 'evm';
    address?: string;
    ruleType?: 'address_reuse' | 'exposure_flip' | 'low_fee_window';
    thresholdValue?: number;
  }) =>
    requestJson<{ ok: boolean; pendingConfirmation: boolean; devConfirmUrl?: string }>('/v1/notify/subscribe', {
      method: 'POST',
      body: JSON.stringify(params),
    }),

  listWallets: () => requestJson<{ wallets: Array<Record<string, unknown>> }>('/api/wallets'),

  addEncryptedWallet: async (label: string, input: string) => {
    const keys = await client.getPqcKeys();
    const envelope = await sealHybridKemEnvelope(
      JSON.stringify({ label, input }),
      keys.x25519PublicKeyHex,
      keys.mlKem768PublicKeyHex
    );
    return requestJson<{ id: string; usedPqcEnvelope: boolean }>('/api/wallets', {
      method: 'POST',
      body: JSON.stringify({ envelope }),
    });
  },

  removeWallet: (id: string) => requestJson<{ ok: boolean }>(`/api/wallets/${id}`, { method: 'DELETE' }),

  listAudits: () => requestJson<{ audits: Array<Record<string, unknown>> }>('/api/audits'),

  saveMigration: (body: Record<string, unknown>) =>
    requestJson<{ id: string; payloadSha3: string; mldsaSigHex: string }>('/api/migrations', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  listApiKeys: () => requestJson<{ keys: Array<Record<string, unknown>> }>('/api/keys'),

  createApiKey: (name: string) =>
    requestJson<{ id: string; rawKey: string; keyPrefix: string }>('/api/keys', {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),

  revokeApiKey: (id: string) => requestJson<{ ok: boolean }>(`/api/keys/${id}`, { method: 'DELETE' }),

  listAlerts: () =>
    requestJson<{
      subscriptions: Array<Record<string, unknown>>;
      events: Array<Record<string, unknown>>;
    }>('/api/alerts'),

  deleteAlert: (id: string) => requestJson<{ ok: boolean }>(`/api/alerts/${id}`, { method: 'DELETE' }),

  triggerWatchtower: () =>
    requestJson<{ checkedWallets: number; triggeredAlerts: number }>('/api/watchtower/run', {
      method: 'POST',
    }),

  sendMagicLink: (email: string) =>
    requestJson<{ ok: boolean; devToken?: string }>('/api/auth/magic-link', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),

  verifyMagicLink: (token: string) =>
    requestJson<{ token: string; tokenAlgorithm: string; user: { email: string } }>(
      '/api/auth/verify-magic-link',
      { method: 'POST', body: JSON.stringify({ token }) }
    ),
};
