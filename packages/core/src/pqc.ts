import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { HybridKemEnvelope, HybridKemKeyPair, MlDsaKeyPair, PqcAttestation } from './types.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error('Invalid hex string length.');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toBytes(input: string | Uint8Array): Uint8Array {
  return typeof input === 'string' ? encoder.encode(input) : input;
}

export function sha3Hex(input: string | Uint8Array): string {
  return bytesToHex(sha3_256(toBytes(input)));
}

/**
 * Generates a NIST FIPS 204 ML-DSA-65 signing keypair.
 */
export function generateMlDsa65KeyPair(): MlDsaKeyPair {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  return {
    algorithm: 'ML-DSA-65',
    publicKeyHex: bytesToHex(publicKey),
    secretKeyHex: bytesToHex(secretKey),
  };
}

/**
 * Signs a UTF-8 string or raw bytes with NIST FIPS 204 ML-DSA-65.
 */
export function signMlDsa65(message: string | Uint8Array, secretKeyHex: string): string {
  const sig = ml_dsa65.sign(toBytes(message), hexToBytes(secretKeyHex));
  return bytesToHex(sig);
}

/**
 * Verifies a NIST FIPS 204 ML-DSA-65 signature.
 */
export function verifyMlDsa65(
  signatureHex: string,
  message: string | Uint8Array,
  publicKeyHex: string
): boolean {
  try {
    return ml_dsa65.verify(hexToBytes(signatureHex), toBytes(message), hexToBytes(publicKeyHex));
  } catch {
    return false;
  }
}

/**
 * Creates a SHA3-256 hash-chained & ML-DSA-65 signed attestation record.
 */
export function createPqcAttestation(
  canonicalPayload: string,
  prevHash: string,
  keyPair: MlDsaKeyPair
): PqcAttestation {
  const rowHash = sha3Hex(`${prevHash}:${canonicalPayload}`);
  const signatureHex = signMlDsa65(rowHash, keyPair.secretKeyHex);
  return {
    algorithm: 'ML-DSA-65',
    hashAlgorithm: 'SHA3-256',
    prevHash,
    rowHash,
    signatureHex,
    publicKeyHex: keyPair.publicKeyHex,
    signedAt: new Date().toISOString(),
  };
}

/**
 * Independently verifies both the SHA3-256 hash chain link and the ML-DSA-65 signature.
 */
export function verifyPqcAttestation(
  canonicalPayload: string,
  attestation: PqcAttestation
): boolean {
  const expectedHash = sha3Hex(`${attestation.prevHash}:${canonicalPayload}`);
  if (expectedHash !== attestation.rowHash) return false;
  return verifyMlDsa65(attestation.signatureHex, attestation.rowHash, attestation.publicKeyHex);
}

function base64UrlEncode(str: string): string {
  const bytes = encoder.encode(str);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(b64u: string): string {
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4);
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return decoder.decode(bytes);
}

/**
 * Issues a stateless ML-DSA-65 signed session token (PQC replacement for classical RS256/ES256 JWTs).
 */
export function signPqcSessionToken(
  payload: Record<string, unknown>,
  secretKeyHex: string
): string {
  const headerB64 = base64UrlEncode(JSON.stringify({ alg: 'ML-DSA-65', typ: 'PQT' }));
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigHex = signMlDsa65(signingInput, secretKeyHex);
  return `${signingInput}.${sigHex}`;
}

/**
 * Verifies a stateless ML-DSA-65 session token and checks `exp` if present.
 */
export function verifyPqcSessionToken<T extends Record<string, unknown>>(
  token: string,
  publicKeyHex: string
): T | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigHex] = parts;
  const signingInput = `${headerB64}.${payloadB64}`;
  if (!verifyMlDsa65(sigHex, signingInput, publicKeyHex)) return null;
  try {
    const payload = JSON.parse(base64UrlDecode(payloadB64)) as T;
    if (typeof payload.exp === 'number' && Date.now() > payload.exp) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

/**
 * Generates a hybrid X25519 + NIST FIPS 203 ML-KEM-768 keypair for in-transit HNDL defense.
 */
export function generateHybridKemKeyPair(): HybridKemKeyPair {
  const xPriv = x25519.utils.randomSecretKey();
  const xPub = x25519.getPublicKey(xPriv);
  const kem = ml_kem768.keygen();

  return {
    algorithm: 'X25519+ML-KEM-768',
    x25519PublicKeyHex: bytesToHex(xPub),
    x25519SecretKeyHex: bytesToHex(xPriv),
    mlKemPublicKeyHex: bytesToHex(kem.publicKey),
    mlKemSecretKeyHex: bytesToHex(kem.secretKey),
  };
}

async function deriveAesKeyFromHybridSecrets(
  ecdhSecret: Uint8Array,
  kemSecret: Uint8Array
): Promise<CryptoKey> {
  const combined = new Uint8Array(ecdhSecret.length + kemSecret.length);
  combined.set(ecdhSecret, 0);
  combined.set(kemSecret, ecdhSecret.length);
  const keyMaterial = sha3_256(combined);
  return await globalThis.crypto.subtle.importKey(
    'raw',
    keyMaterial.buffer as ArrayBuffer,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Seals sensitive watch-only data (e.g., xpub submission) in a Hybrid X25519 + ML-KEM-768 + AES-256-GCM envelope.
 */
export async function sealHybridKemEnvelope(
  plaintext: string,
  recipientX25519PubHex: string,
  recipientMlKemPubHex: string
): Promise<HybridKemEnvelope> {
  const ephPriv = x25519.utils.randomSecretKey();
  const ephPub = x25519.getPublicKey(ephPriv);
  const ecdhSecret = x25519.getSharedSecret(ephPriv, hexToBytes(recipientX25519PubHex));

  const { cipherText: kemCiphertext, sharedSecret: kemSecret } = ml_kem768.encapsulate(
    hexToBytes(recipientMlKemPubHex)
  );

  const aesKey = await deriveAesKeyFromHybridSecrets(ecdhSecret, kemSecret);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    encoder.encode(plaintext)
  );

  return {
    algorithm: 'X25519+ML-KEM-768+AES-256-GCM',
    ephemeralX25519PubHex: bytesToHex(ephPub),
    kemCiphertextHex: bytesToHex(kemCiphertext),
    ivHex: bytesToHex(iv),
    ciphertextHex: bytesToHex(new Uint8Array(encrypted)),
  };
}

/**
 * Opens a Hybrid X25519 + ML-KEM-768 + AES-256-GCM transport envelope.
 */
export async function openHybridKemEnvelope(
  envelope: HybridKemEnvelope,
  recipientKeys: HybridKemKeyPair
): Promise<string> {
  const ecdhSecret = x25519.getSharedSecret(
    hexToBytes(recipientKeys.x25519SecretKeyHex),
    hexToBytes(envelope.ephemeralX25519PubHex)
  );
  const kemSecret = ml_kem768.decapsulate(
    hexToBytes(envelope.kemCiphertextHex),
    hexToBytes(recipientKeys.mlKemSecretKeyHex)
  );
  const aesKey = await deriveAesKeyFromHybridSecrets(ecdhSecret, kemSecret);
  const decrypted = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(envelope.ivHex) as unknown as BufferSource },
    aesKey,
    hexToBytes(envelope.ciphertextHex) as unknown as BufferSource
  );
  return decoder.decode(decrypted);
}
