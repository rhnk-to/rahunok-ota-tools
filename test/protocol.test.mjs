// @ts-check
import assert from 'node:assert/strict';
import { constants, createHash, publicDecrypt, verify } from 'node:crypto';
import { test } from 'node:test';

import { buildMultipart, parseMultipart, partName } from '../lib/multipart.mjs';
import { parseDictionary, serializeExpoSignature } from '../lib/sfv.mjs';
import { keyVaultSigner, localSigner, sha256 } from '../lib/signing.mjs';
import { buildSignedResponse, verifySignedResponse } from '../lib/response.mjs';
import { makeKeyPair, tempDir } from './helpers.mjs';

const dir = tempDir();
const pair = makeKeyPair(dir, 'unit');

test('expo-expect-signature from the SDK parses to keyid and alg', () => {
  const dict = parseDictionary('sig, keyid="preview-ios-l1", alg="rsa-v1_5-sha256"');
  assert.equal(dict.get('sig'), true);
  assert.equal(dict.get('keyid'), 'preview-ios-l1');
  assert.equal(dict.get('alg'), 'rsa-v1_5-sha256');
  assert.equal(parseDictionary('').size, 0);
  assert.equal(parseDictionary('a="x\\"y\\\\z"').get('a'), 'x"y\\z');
});

test('malformed SFV is rejected instead of guessed', () => {
  for (const bad of ['keyid="x', 'Keyid="x"', 'a=1;p=2', 'a="x",', 'a="x" b="y"', 'a="\u00e9"']) {
    assert.throws(() => parseDictionary(bad), SyntaxError, bad);
  }
});

test('expo-signature carries padded standard base64, not base64url', () => {
  const header = serializeExpoSignature({ sig: 'ab+/cd==', keyid: 'k', alg: 'rsa-v1_5-sha256' });
  assert.equal(header, 'sig="ab+/cd==", keyid="k", alg="rsa-v1_5-sha256"');
  assert.throws(() => serializeExpoSignature({ sig: 'ab-_', keyid: 'k', alg: 'a' }));
});

test('multipart round trip keeps the part bytes exactly', () => {
  const body = Buffer.from('{"a":"тест"}', 'utf8');
  const built = buildMultipart({
    boundary: 'b-1',
    parts: [{ headers: [['Content-Disposition', 'form-data; name="manifest"']], body }],
  });
  assert.equal(built.contentType, 'multipart/mixed; boundary=b-1');
  assert.equal(
    built.body.toString('utf8'),
    '--b-1\r\nContent-Disposition: form-data; name="manifest"\r\n\r\n{"a":"тест"}\r\n--b-1--\r\n',
  );
  const [part] = parseMultipart(built.body, built.contentType);
  assert.ok(part.body.equals(body));
  assert.equal(partName(part), 'manifest');
  assert.throws(() =>
    buildMultipart({ boundary: 'b-1', parts: [{ headers: [], body: Buffer.from('x--b-1') }] }),
  );
  assert.throws(() =>
    buildMultipart({ boundary: 'b', parts: [{ headers: [['x', 'a\r\ny: z']], body }] }),
  );
});

test('digest signing (Key Vault RS256 path) verifies as PKCS#1 v1.5 SHA-256 over the bytes', async () => {
  const data = Buffer.from('{"id":"x"}');
  const signature = await localSigner(pair.keyPem).signDigest(sha256(data));
  assert.ok(verify('sha256', data, pair.x509.publicKey, signature));
  // Не PSS и не «голый» хэш: внутри — DigestInfo SHA-256.
  const recovered = publicDecrypt(
    { key: pair.x509.publicKey, padding: constants.RSA_PKCS1_PADDING },
    signature,
  );
  assert.equal(recovered.subarray(0, 19).toString('hex'), '3031300d060960864801650304020105000420');
});

test('Key Vault signer sends base64url digest with RS256 and returns raw bytes', async () => {
  const keyId = `https://rhnk-kv-ota-stg.vault.azure.net/keys/preview-ios-l1/${'c'.repeat(32)}`;
  const local = localSigner(pair.keyPem);
  /** @type {{ url: string, body: any, auth: string | null }[]} */
  const seen = [];
  /** @type {typeof fetch} */
  const fetchImpl = async (input, init) => {
    const body = JSON.parse(String(init?.body));
    seen.push({ url: String(input), body, auth: new Headers(init?.headers).get('authorization') });
    const raw = await local.signDigest(Buffer.from(body.value, 'base64url'));
    return Response.json({ kid: keyId, value: raw.toString('base64url') });
  };
  const signer = keyVaultSigner({ keyId, getToken: async () => 'tok', fetchImpl });
  const data = Buffer.from('payload');
  const signature = await signer.signDigest(sha256(data));
  assert.equal(seen[0].url, `${keyId}/sign?api-version=7.5`);
  assert.equal(seen[0].body.alg, 'RS256');
  assert.equal(seen[0].body.value, createHash('sha256').update(data).digest('base64url'));
  assert.equal(seen[0].auth, 'Bearer tok');
  assert.ok(verify('sha256', data, pair.x509.publicKey, signature));

  const otherKid = keyVaultSigner({
    keyId,
    getToken: async () => 'tok',
    fetchImpl: async () => Response.json({ kid: `${keyId.slice(0, -1)}d`, value: 'AA' }),
  });
  await assert.rejects(otherKid.signDigest(sha256(data)), /different key version/);
  const denied = keyVaultSigner({
    keyId,
    getToken: async () => 'tok',
    fetchImpl: async () => new Response('', { status: 403 }),
  });
  await assert.rejects(denied.signDigest(sha256(data)), /HTTP 403/);
  assert.throws(() =>
    keyVaultSigner({ keyId: 'https://x.vault.azure.net/keys/k', getToken: async () => '' }),
  );
});

test('signed response verifies; edited JSON, foreign key or wrong part name do not', async () => {
  const other = makeKeyPair(dir, 'other');
  const signed = await buildSignedResponse({
    kind: 'directive',
    json: { type: 'rollBackToEmbedded', parameters: { commitTime: '2026-12-08T10:00:00.000Z' } },
    signer: localSigner(pair.keyPem),
    keyid: 'k1',
  });
  const ok = verifySignedResponse({
    ...signed,
    kind: 'directive',
    keyid: 'k1',
    certificate: pair.x509,
  });
  assert.equal(ok.json.type, 'rollBackToEmbedded');
  assert.throws(
    () =>
      verifySignedResponse({ ...signed, kind: 'directive', keyid: 'k1', certificate: other.x509 }),
    /does not verify/,
  );
  assert.throws(
    () =>
      verifySignedResponse({ ...signed, kind: 'manifest', keyid: 'k1', certificate: pair.x509 }),
    /part must be "manifest"/,
  );
  assert.throws(
    () =>
      verifySignedResponse({ ...signed, kind: 'directive', keyid: 'k2', certificate: pair.x509 }),
    /keyid mismatch/,
  );
  const tampered = Buffer.from(
    signed.body.toString('utf8').replace('10:00:00', '11:00:00'),
    'utf8',
  );
  assert.throws(
    () =>
      verifySignedResponse({
        body: tampered,
        contentType: signed.contentType,
        kind: 'directive',
        keyid: 'k1',
        certificate: pair.x509,
      }),
    /does not verify/,
  );
});
