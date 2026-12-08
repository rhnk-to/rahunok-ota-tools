// @ts-check
// RS256 (RSASSA-PKCS1-v1_5 + SHA-256) = Expo `rsa-v1_5-sha256`.
// Подписывается 32-байтный SHA-256 точных UTF-8 байтов JSON part — ровно то, что делает
// Key Vault `sign` с alg RS256. Локальный подписант нужен только для тестов и стенда.

import { createHash, constants, privateEncrypt, verify, X509Certificate } from 'node:crypto';

import { SIGNATURE_ALG } from './contract.mjs';
import { serializeExpoSignature } from './sfv.mjs';

/** @typedef {{ signDigest: (digest: Buffer) => Promise<Buffer>, describe: string }} Signer */

export const sha256 = (/** @type {Buffer | string} */ data) =>
  createHash('sha256').update(data).digest();
export const sha256Hex = (/** @type {Buffer | string} */ data) => sha256(data).toString('hex');
export const sha256Base64Url = (/** @type {Buffer | string} */ data) =>
  sha256(data).toString('base64url');
export const md5Hex = (/** @type {Buffer} */ data) => createHash('md5').update(data).digest('hex');

// DER DigestInfo для SHA-256 (RFC 8017, 9.2): PKCS#1 v1.5 подписывает его, а не голый хэш.
const SHA256_DIGEST_INFO = Buffer.from('3031300d060960864801650304020105000420', 'hex');

/**
 * Подписант на локальном PEM (тесты, изолированный стенд). Подписывает готовый digest,
 * как Key Vault, а не данные: так тест проверяет тот же путь, что и рабочий контур.
 * @param {string} privateKeyPem
 * @returns {Signer}
 */
export function localSigner(privateKeyPem) {
  return {
    describe: 'local-pem',
    async signDigest(digest) {
      if (digest.length !== 32) throw new Error('digest must be 32 bytes');
      return privateEncrypt(
        { key: privateKeyPem, padding: constants.RSA_PKCS1_PADDING },
        Buffer.concat([SHA256_DIGEST_INFO, digest]),
      );
    },
  };
}

/** Версионированный идентификатор ключа Key Vault (не `kid` Expo). */
export const VAULT_KEY_ID_RE =
  /^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/keys\/[A-Za-z0-9-]{1,127}\/[0-9a-f]{32}$/;

/**
 * Key Vault REST `sign` (RS256) над digest. Токен — от identity Sign job (WIF), без
 * секретов в процессе: ключ неэкспортируемый, приватные байты сюда не попадают.
 * @param {{ keyId: string, getToken: () => Promise<string>, fetchImpl?: typeof fetch }} options
 * @returns {Signer}
 */
export function keyVaultSigner({ keyId, getToken, fetchImpl = fetch }) {
  if (!VAULT_KEY_ID_RE.test(keyId)) throw new Error('vault key id must be a versioned key URL');
  return {
    describe: keyId,
    async signDigest(digest) {
      if (digest.length !== 32) throw new Error('digest must be 32 bytes');
      const response = await fetchImpl(`${keyId}/sign?api-version=7.5`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${await getToken()}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ alg: 'RS256', value: digest.toString('base64url') }),
      });
      if (!response.ok) {
        throw new Error(`key vault sign failed: HTTP ${response.status}`);
      }
      const result = /** @type {{ kid?: unknown, value?: unknown }} */ (await response.json());
      if (result.kid !== keyId) throw new Error('key vault answered for a different key version');
      if (typeof result.value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(result.value)) {
        throw new Error('key vault returned no base64url signature');
      }
      return Buffer.from(result.value, 'base64url');
    },
  };
}

/**
 * Подписать точные байты part и вернуть значение `expo-signature`.
 * @param {Signer} signer
 * @param {Buffer} partBody
 * @param {string} keyid
 */
export async function signPart(signer, partBody, keyid) {
  const signature = await signer.signDigest(sha256(partBody));
  return serializeExpoSignature({ sig: signature.toString('base64'), keyid, alg: SIGNATURE_ALG });
}

/**
 * Проверка, как у клиента: подпись над байтами part открытым ключом сертификата.
 * @param {Buffer} partBody
 * @param {string} sigBase64
 * @param {X509Certificate} certificate
 */
export function verifyPart(partBody, sigBase64, certificate) {
  return verify('sha256', partBody, certificate.publicKey, Buffer.from(sigBase64, 'base64'));
}

/** SHA-256 DER SubjectPublicKeyInfo — идентичность ключа для реестра. */
export function spkiSha256(/** @type {X509Certificate} */ certificate) {
  return sha256Hex(certificate.publicKey.export({ type: 'spki', format: 'der' }));
}

/** SHA-256 DER сертификата. */
export function certificateSha256(/** @type {X509Certificate} */ certificate) {
  return sha256Hex(certificate.raw);
}
