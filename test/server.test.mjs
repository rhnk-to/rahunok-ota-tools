// @ts-check
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';

import { BlobClient } from '../lib/blob.mjs';
import { CONTAINERS, pointerPath, responsePath } from '../lib/contract.mjs';
import { POINTER_SCHEMA } from '../lib/pointer.mjs';
import { buildSignedResponse } from '../lib/response.mjs';
import { localSigner, sha256Base64Url, sha256Hex } from '../lib/signing.mjs';
import { acceptsMultipart, createHandlers } from '../server/src/handlers.mjs';
import { BrokenBlob, FakeBlob, RUNTIME_IOS, makeKeyPair, tempDir } from './helpers.mjs';

const pair = makeKeyPair(tempDir(), 'server');
const triple = {
  channel: 'preview',
  runtimeVersion: RUNTIME_IOS,
  platform: /** @type {const} */ ('ios'),
};
const KEYID = 'preview-ios-l1';

/** @param {Record<string, string | undefined>} overrides */
function headers(overrides = {}) {
  /** @type {Record<string, string | undefined>} */
  const all = {
    'expo-protocol-version': '1',
    accept: 'multipart/mixed,application/expo+json,application/json',
    'expo-platform': 'ios',
    'expo-runtime-version': RUNTIME_IOS,
    'expo-channel-name': 'preview',
    'expo-expect-signature': `sig, keyid="${KEYID}", alg="rsa-v1_5-sha256"`,
    ...overrides,
  };
  return { get: (/** @type {string} */ name) => all[name.toLowerCase()] ?? null };
}

/**
 * @param {FakeBlob} blob
 * @param {'manifest' | 'directive'} kind
 */
async function publishFixture(blob, kind) {
  const id = randomUUID();
  const time = '2026-12-08T10:00:00.000Z';
  const json =
    kind === 'manifest'
      ? {
          id,
          createdAt: time,
          runtimeVersion: RUNTIME_IOS,
          launchAsset: {},
          assets: [],
          metadata: {},
          extra: {},
        }
      : { type: 'rollBackToEmbedded', parameters: { commitTime: time } };
  const signed = await buildSignedResponse({
    kind,
    json,
    signer: localSigner(pair.keyPem),
    keyid: KEYID,
  });
  const path = responsePath(triple, id);
  blob.seed(CONTAINERS.manifests, path, signed.body, signed.contentType);
  const pointer = {
    schema: POINTER_SCHEMA,
    ...triple,
    kind,
    id,
    time,
    keyid: KEYID,
    responsePath: path,
    contentType: signed.contentType,
    responseSha256: sha256Hex(signed.body),
    operationId: randomUUID(),
  };
  blob.seed(CONTAINERS.manifests, pointerPath(triple), JSON.stringify(pointer));
  return { id, signed, pointer };
}

const common = {
  'expo-protocol-version': '1',
  'expo-sfv-version': '0',
  'expo-manifest-filters': '',
  'expo-server-defined-headers': '',
  'cache-control': 'private, no-store',
};

test('serves the stored multipart bytes unchanged with protocol headers', async () => {
  const blob = new FakeBlob();
  const { signed } = await publishFixture(blob, 'manifest');
  const handlers = createHandlers({ blob, channels: new Set(['preview']) });
  const res = await handlers.manifest(headers());
  assert.equal(res.status, 200);
  assert.deepEqual(res.headers, { ...common, 'content-type': signed.contentType });
  assert.ok(Buffer.isBuffer(res.body) && res.body.equals(signed.body));
});

test('no release for a valid triple is 204 without body or content type', async () => {
  const handlers = createHandlers({ blob: new FakeBlob(), channels: new Set(['preview']) });
  const res = await handlers.manifest(headers());
  assert.equal(res.status, 204);
  assert.deepEqual(res.headers, common);
  assert.equal(res.body, undefined);
});

test('client already on the current OTA gets 204; a rollback directive is served regardless', async () => {
  const blob = new FakeBlob();
  const { id } = await publishFixture(blob, 'manifest');
  const handlers = createHandlers({ blob, channels: new Set(['preview']) });
  assert.equal((await handlers.manifest(headers({ 'expo-current-update-id': id }))).status, 204);

  const rollback = new FakeBlob();
  const directive = await publishFixture(rollback, 'directive');
  const h2 = createHandlers({ blob: rollback, channels: new Set(['preview']) });
  for (const current of [directive.id, 'embedded-id', undefined]) {
    const res = await h2.manifest(
      headers({ 'expo-current-update-id': current, 'expo-embedded-update-id': current }),
    );
    assert.equal(res.status, 200, String(current));
    assert.ok(Buffer.isBuffer(res.body) && res.body.equals(directive.signed.body));
  }
});

test('request validation: 406 for protocol/accept, 400 for bad params, 404 for foreign channel', async () => {
  const blob = new FakeBlob();
  await publishFixture(blob, 'manifest');
  const handlers = createHandlers({ blob, channels: new Set(['preview']) });
  /** @type {[Record<string, string | undefined>, number][]} */
  const cases = [
    [{ 'expo-protocol-version': '0' }, 406],
    [{ 'expo-protocol-version': undefined }, 406],
    [{ accept: 'application/expo+json, application/json' }, 406],
    [{ accept: 'multipart/mixed;q=0, application/json' }, 406],
    [{ 'expo-platform': 'web' }, 400],
    [{ 'expo-platform': undefined }, 400],
    [{ 'expo-runtime-version': '1.0.0' }, 400],
    [{ 'expo-runtime-version': undefined }, 400],
    [{ 'expo-channel-name': '../production' }, 400],
    [{ 'expo-channel-name': 'production' }, 404],
    [{ 'expo-expect-signature': undefined }, 400],
    [{ 'expo-expect-signature': 'sig, keyid="x", alg="rsa-pss"' }, 400],
    [{ 'expo-expect-signature': 'sig, keyid="x' }, 400],
    [{ 'expo-expect-signature': 'sig, keyid="preview-ios-l0", alg="rsa-v1_5-sha256"' }, 404],
  ];
  for (const [override, status] of cases) {
    const res = await handlers.manifest(headers(override));
    assert.equal(res.status, status, JSON.stringify(override));
    assert.equal(res.body, undefined);
  }
  assert.equal((await handlers.manifest(headers({ accept: undefined }))).status, 200);
  assert.equal((await handlers.manifest(headers({ accept: '*/*' }))).status, 200);
});

test('other platform or runtime never falls back to a neighbour release', async () => {
  const blob = new FakeBlob();
  await publishFixture(blob, 'manifest');
  const handlers = createHandlers({ blob, channels: new Set(['preview']) });
  assert.equal((await handlers.manifest(headers({ 'expo-platform': 'android' }))).status, 204);
  assert.equal(
    (await handlers.manifest(headers({ 'expo-runtime-version': 'c'.repeat(40) }))).status,
    204,
  );
});

test('storage failures and broken pointers are 5xx, never a normal 204', async () => {
  const broken = createHandlers({
    blob: /** @type {any} */ (new BrokenBlob()),
    channels: new Set(['preview']),
  });
  assert.equal((await broken.manifest(headers())).status, 503);

  const missing = new FakeBlob();
  const { pointer } = await publishFixture(missing, 'manifest');
  missing.objects.delete(`${CONTAINERS.manifests}/${pointer.responsePath}`);
  const h1 = createHandlers({ blob: missing, channels: new Set(['preview']) });
  assert.equal((await h1.manifest(headers())).status, 500);

  const corrupt = new FakeBlob();
  const fixture = await publishFixture(corrupt, 'manifest');
  corrupt.seed(
    CONTAINERS.manifests,
    fixture.pointer.responsePath,
    Buffer.concat([fixture.signed.body, Buffer.from(' ')]),
  );
  const h2 = createHandlers({ blob: corrupt, channels: new Set(['preview']) });
  assert.equal((await h2.manifest(headers())).status, 500);

  const foreign = new FakeBlob();
  const other = await publishFixture(foreign, 'manifest');
  foreign.seed(
    CONTAINERS.manifests,
    pointerPath(triple),
    JSON.stringify({ ...other.pointer, platform: 'android' }),
  );
  const h3 = createHandlers({ blob: foreign, channels: new Set(['preview']) });
  assert.equal((await h3.manifest(headers())).status, 500);

  const garbage = new FakeBlob();
  garbage.seed(CONTAINERS.manifests, pointerPath(triple), '{');
  const h4 = createHandlers({ blob: garbage, channels: new Set(['preview']) });
  assert.equal((await h4.manifest(headers())).status, 500);
});

test('assets: immutable cache on 200, no-store on 404/5xx, stored type passed through', async () => {
  const blob = new FakeBlob();
  const bytes = Buffer.from('png-bytes');
  const hash = sha256Base64Url(bytes);
  blob.seed(CONTAINERS.assets, hash, bytes, 'image/png');
  const handlers = createHandlers({ blob, channels: new Set(['preview']) });

  const ok = await handlers.asset(hash);
  assert.equal(ok.status, 200);
  assert.deepEqual(ok.headers, {
    'content-type': 'image/png',
    'cache-control': 'public, max-age=31536000, immutable',
    'content-length': String(bytes.length),
  });
  const streamed = Buffer.from(
    await new Response(/** @type {ReadableStream} */ (ok.body)).arrayBuffer(),
  );
  assert.ok(streamed.equals(bytes));

  const missing = await handlers.asset(sha256Base64Url('other'));
  assert.equal(missing.status, 404);
  assert.equal(missing.headers['cache-control'], 'no-store');
  assert.equal((await handlers.asset('../secret')).status, 404);
  assert.equal((await handlers.asset(`${hash}.png`)).status, 404);

  const broken = createHandlers({
    blob: /** @type {any} */ (new BrokenBlob()),
    channels: new Set(),
  });
  const failed = await broken.asset(hash);
  assert.equal(failed.status, 503);
  assert.equal(failed.headers['cache-control'], 'no-store');
});

test('Accept parsing', () => {
  assert.ok(acceptsMultipart(null));
  assert.ok(acceptsMultipart('multipart/*'));
  assert.ok(acceptsMultipart('application/json, multipart/mixed;q=0.5'));
  assert.ok(!acceptsMultipart('application/json'));
  assert.ok(!acceptsMultipart('multipart/mixed;q=0'));
  assert.ok(!acceptsMultipart('multipart/mixed;q=0, */*;q=1'));
  assert.ok(!acceptsMultipart('*/*;q=1, multipart/*;q=0'));
  assert.ok(acceptsMultipart('multipart/*;q=0, multipart/mixed;q=0.5'));
});

test('REST Blob treats missing objects, not missing containers, as absence', async () => {
  for (const code of ['BlobNotFound', 'ContainerNotFound', null]) {
    const blob = new BlobClient({
      accountUrl: 'https://storage.blob.core.windows.net',
      getToken: async () => 'fixture',
      fetchImpl: async () =>
        new Response(null, { status: 404, headers: code ? { 'x-ms-error-code': code } : {} }),
    });
    const handlers = createHandlers({ blob, channels: new Set(['preview']) });
    const missingBlob = code === 'BlobNotFound';
    assert.equal((await handlers.manifest(headers())).status, missingBlob ? 204 : 503);
    assert.equal((await handlers.asset('A'.repeat(43))).status, missingBlob ? 404 : 503);
  }
});
