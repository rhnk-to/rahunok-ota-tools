// @ts-check
// Prepare → Sign → Publish → сервер на одном in-memory Blob, тестовые ключи.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { CONTAINERS, journalName, journalPrefix, pointerPath } from '../lib/contract.mjs';
import { keyFor, loadRegistry } from '../lib/registry.mjs';
import { verifySignedResponse } from '../lib/response.mjs';
import {
  certificateSha256,
  localSigner,
  sha256Base64Url,
  sha256Hex,
  spkiSha256,
} from '../lib/signing.mjs';
import { prepareDescriptor } from '../publisher/prepare-descriptor.mjs';
import { publish } from '../publisher/publish.mjs';
import { sign } from '../publisher/sign.mjs';
import { createHandlers } from '../server/src/handlers.mjs';
import {
  APP_SHA,
  FakeBlob,
  ORIGIN,
  RUNTIME_ANDROID,
  RUNTIME_IOS,
  adoRun,
  expoClient,
  makeExport,
  makeKeyPair,
  makeRegistry,
  tempDir,
} from './helpers.mjs';

const quiet = () => {};

/** @param {{ platform?: 'ios' | 'android' }} [options] */
async function world({ platform = 'ios' } = {}) {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  writeFileSync(join(dir, 'preview-ios-l1.crt'), readFileSync(reg.ios.certPath));
  const registry = await loadRegistry(reg.path);
  const blob = new FakeBlob();
  const runs = new Map();
  const pems = { 'preview-ios-l1': reg.ios.keyPem, 'preview-android-l1': reg.android.keyPem };
  /** @param {import('../lib/registry.mjs').LoadedKey} key */
  const makeSigner = (key) => localSigner(pems[/** @type {keyof typeof pems} */ (key.keyid)]);
  const server = createHandlers({ blob, channels: new Set(['preview']) });
  /** @type {typeof fetch} */
  const originFetch = async (input, init) => {
    const url = new URL(String(input));
    assert.equal(url.origin, ORIGIN);
    const h = new Headers(init?.headers);
    const res =
      url.pathname === '/manifest'
        ? await server.manifest(h)
        : await server.asset(url.pathname.slice('/assets/'.length));
    return new Response(/** @type {any} */ (res.body ?? null), {
      status: res.status,
      headers: res.headers,
    });
  };
  return { dir, reg, registry, blob, makeSigner, server, originFetch, platform, runs };
}

/**
 * Один прогон пайплайна: Prepare из запроса, который читает Sign.
 * @param {Awaited<ReturnType<typeof world>>} w
 * @param {{
 *   buildId: string,
 *   operation?: import('../lib/contract.mjs').Operation,
 *   platform?: 'ios' | 'android',
 *   source?: { descriptorPath: string, payloadDir: string, buildId: string, publishJobId: string },
 *   expo?: Record<string, unknown>,
 *   serial?: number,
 * }} options
 */
async function prepareRun(
  w,
  { buildId, operation = 'publish', platform = 'ios', source, expo, serial = Number(buildId) },
) {
  const runDir = join(w.dir, `run-${buildId}`);
  const prepareJobId = randomUUID();
  const runtime = platform === 'ios' ? RUNTIME_IOS : RUNTIME_ANDROID;
  const keyid = `preview-${platform}-l1`;
  const certificatePath = platform === 'ios' ? w.reg.ios.certPath : w.reg.android.certPath;
  const env = {
    BUILD_REPOSITORY_NAME: 'rhnk-to/rahunok-rn',
    BUILD_SOURCEBRANCH: 'refs/heads/staging',
    BUILD_SOURCEVERSION: APP_SHA,
    BUILD_BUILDID: buildId,
    SYSTEM_JOBID: prepareJobId,
  };
  let exportDir;
  let expoConfigPath;
  if (operation === 'publish') {
    exportDir = join(runDir, 'export');
    makeExport(exportDir, platform);
    expoConfigPath = join(runDir, 'expo-config.json');
    writeFileSync(expoConfigPath, JSON.stringify(expo ?? expoClient(keyid)));
  }
  const outDir = join(runDir, 'prepare');
  const prepared = await prepareDescriptor({
    environment: 'staging',
    platform,
    operation,
    runtimeVersion: runtime,
    certificatePath,
    outDir,
    exportDir,
    expoConfigPath,
    source,
    env,
  });
  const request = {
    operation,
    keyid,
    serial,
    expectRuntime: runtime,
    ...(prepared.descriptor.republishOf && {
      source: {
        buildId: prepared.descriptor.republishOf.buildId,
        prepareJobId: prepared.descriptor.republishOf.prepareJobId,
        publishJobId: prepared.descriptor.republishOf.publishJobId,
      },
    }),
  };
  const requests = { [platform]: request };
  const ado = adoRun({
    buildId,
    pipelineId: 42,
    prepareJobId,
    platform,
    requests,
    descriptor: readFileSync(join(outDir, 'descriptor.json')),
  });
  w.runs.set(buildId, ado);
  const jobEnv = {
    ...env,
    BUILD_REASON: 'IndividualCI',
    OTA_PLATFORM: platform,
    OTA_PREPARE_JOB_ID: prepareJobId,
    OTA_PREPARE_DIGEST: prepared.sha256,
    SYSTEM_JOBID: randomUUID(),
    SYSTEM_STAGEATTEMPT: '1',
    SYSTEM_ACCESSTOKEN: 'job',
  };
  const triple = { channel: 'preview', runtimeVersion: runtime, platform };
  return {
    runDir,
    descriptorPath: join(outDir, 'descriptor.json'),
    payloadDir: operation === 'rollback-embedded' ? null : join(outDir, 'payload'),
    signedDir: join(runDir, 'signed'),
    ado,
    jobEnv,
    buildId,
    prepareJobId,
    request,
    requests,
    triple,
    prepared,
  };
}

/** @param {Awaited<ReturnType<typeof world>>} w @param {Awaited<ReturnType<typeof prepareRun>>} run */
function artifactFetch(w, run) {
  /** @type {typeof fetch} */
  const fetchImpl = async (input, init) => {
    const url = new URL(String(input));
    const buildId =
      url.pathname.match(/\/(?:runs|builds)\/(\d+)(?:\/|$)/)?.[1] ??
      (url.hostname === 'artifact.vsassets.io' ? url.pathname.split('/')[1] : null);
    const ado = buildId && buildId !== run.buildId ? w.runs.get(buildId) : run.ado;
    return ado ? ado.fetchImpl(input, init) : new Response(null, { status: 404 });
  };
  return fetchImpl;
}

/**
 * @param {Awaited<ReturnType<typeof world>>} w
 * @param {Awaited<ReturnType<typeof prepareRun>>} run
 * @param {{ now?: () => Date }} [options]
 */
function signRun(w, run, { now } = {}) {
  return sign({
    environment: 'staging',
    registry: w.registry,
    descriptorPath: run.descriptorPath,
    outDir: run.signedDir,
    blob: w.blob,
    makeSigner: w.makeSigner,
    env: run.jobEnv,
    fetchImpl: artifactFetch(w, run),
    now,
    log: quiet,
  }).then((metadata) => {
    assert.ok(metadata, 'expected a fresh request to be signed');
    return metadata;
  });
}

/** @param {Awaited<ReturnType<typeof world>>} w @param {Awaited<ReturnType<typeof prepareRun>>} run */
async function publishRun(w, run) {
  const outcome = await publish({
    environment: 'staging',
    registry: w.registry,
    descriptorPath: run.descriptorPath,
    signedDir: run.signedDir,
    payloadDir: run.payloadDir,
    journalOut: join(run.runDir, 'journal.json'),
    blob: w.blob,
    env: run.jobEnv,
    fetchImpl: artifactFetch(w, run),
    originFetch: w.originFetch,
    log: quiet,
  });
  run.ado.recordPublication(outcome.publishJobId, outcome);
  return outcome;
}

/** @param {Awaited<ReturnType<typeof world>>} w @param {string} [current] @param {'ios' | 'android'} [platform] */
async function clientFetch(w, current, platform = 'ios') {
  const keyid = `preview-${platform}-l1`;
  /** @type {Record<string, string>} */
  const h = {
    'expo-protocol-version': '1',
    accept: 'multipart/mixed',
    'expo-platform': platform,
    'expo-runtime-version': platform === 'ios' ? RUNTIME_IOS : RUNTIME_ANDROID,
    'expo-channel-name': 'preview',
    'expo-expect-signature': `sig, keyid="${keyid}", alg="rsa-v1_5-sha256"`,
  };
  if (current) h['expo-current-update-id'] = current;
  const res = await w.server.manifest(new Headers(h));
  if (res.status !== 200) return { status: res.status, json: null };
  const { key } = keyFor(w.registry, 'staging', {
    channel: 'preview',
    runtimeVersion: h['expo-runtime-version'],
    platform,
  });
  const { json } = verifySignedResponse({
    body: /** @type {Buffer} */ (res.body),
    contentType: res.headers['content-type'],
    kind:
      res.headers['content-type'] && /** @type {Buffer} */ (res.body).includes('name="directive"')
        ? 'directive'
        : 'manifest',
    keyid,
    certificate: key.x509,
  });
  return { status: 200, json: /** @type {any} */ (json) };
}

test('publish → rollback → republish: what the client receives at every step', async () => {
  const w = await world();
  const first = await prepareRun(w, { buildId: '100' });
  const signed = await signRun(w, first);
  const outcome = await publishRun(w, first);
  assert.equal(outcome.status, 'published');

  const served = await clientFetch(w);
  assert.equal(served.status, 200);
  const manifest = served.json;
  assert.equal(manifest.id, signed.id);
  assert.equal(manifest.createdAt, signed.time);
  assert.equal(manifest.runtimeVersion, RUNTIME_IOS);
  const d = first.prepared.descriptor;
  assert.deepEqual(manifest.launchAsset, {
    hash: d.launchAsset?.sha256,
    key: d.launchAsset?.md5,
    contentType: 'application/javascript',
    url: `${ORIGIN}/assets/${d.launchAsset?.sha256}`,
  });
  assert.deepEqual(
    manifest.assets.map((/** @type {any} */ a) => [a.key, a.fileExtension, a.contentType]),
    d.assets.map((a) => [a.md5, `.${a.ext}`, a.contentType]),
  );
  assert.equal(manifest.extra.expoClient.extra.appEnv, 'staging');
  for (const asset of [manifest.launchAsset, ...manifest.assets]) {
    const res = await w.originFetch(asset.url);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), asset.contentType);
    assert.equal(sha256Base64Url(Buffer.from(await res.arrayBuffer())), asset.hash);
  }
  assert.equal((await clientFetch(w, signed.id)).status, 204);
  assert.equal((await clientFetch(w, undefined, 'android')).status, 204);

  // Откат на встроенный бандл: директива позже релиза, отдаётся даже клиенту на embedded.
  const rollback = await prepareRun(w, { buildId: '101', operation: 'rollback-embedded' });
  const rb = await signRun(w, rollback, { now: () => new Date(Date.parse(signed.time) + 60_000) });
  await publishRun(w, rollback);
  for (const current of [undefined, signed.id, randomUUID()]) {
    const r = await clientFetch(w, current);
    assert.equal(r.json.type, 'rollBackToEmbedded');
    assert.equal(r.json.parameters.commitTime, rb.time);
    assert.ok(r.json.parameters.commitTime > manifest.createdAt);
  }
  // Only Sentry was retried. The original successful Publish is still the source.
  first.ado.retryRelease();

  // Republish прошлого хорошего экспорта: те же байты, новый UUID и более позднее время.
  const again = await prepareRun(w, {
    buildId: '102',
    operation: 'republish',
    source: {
      descriptorPath: first.descriptorPath,
      payloadDir: /** @type {string} */ (first.payloadDir),
      buildId: '100',
      publishJobId: outcome.publishJobId,
    },
  });
  const re = await signRun(w, again, { now: () => new Date(Date.parse(rb.time) + 60_000) });
  await publishRun(w, again);
  const republished = (await clientFetch(w)).json;
  assert.notEqual(republished.id, manifest.id);
  assert.equal(republished.id, re.id);
  assert.ok(republished.createdAt > rb.time);
  assert.deepEqual(republished.launchAsset, manifest.launchAsset);

  const journal = await w.blob.list(CONTAINERS.journal, journalPrefix(first.triple));
  assert.equal(journal.length, 6);
});

test('Sign refuses when the descriptor bytes differ from the Prepare digest', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '200' });
  const text = readFileSync(run.descriptorPath, 'utf8');
  // Тот же JSON, другие байты: digest уже не тот, что подготовил Prepare.
  writeFileSync(run.descriptorPath, `${text} `);
  await assert.rejects(signRun(w, run), /descriptorSha256/);
});

test('Sign refuses an absent or mismatching committed request', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '201' });
  run.request.expectRuntime = RUNTIME_ANDROID;
  await assert.rejects(signRun(w, run), /committed release request/);
  run.request.expectRuntime = RUNTIME_IOS;
  run.request.keyid = 'preview-ios-l2';
  await assert.rejects(signRun(w, run), /keyid does not match the registry/);
  delete run.requests.ios;
  await assert.rejects(signRun(w, run), /committed release request/);
});

test('Sign rejects wrong ADO provenance and another Prepare attempt', async () => {
  const w = await world();
  /** @type {[Partial<Parameters<typeof adoRun>[0]>, RegExp][]} */
  const cases = [
    [{ toolsRef: 'refs/heads/main' }, /tools ref/],
    [{ selfRef: 'refs/heads/dev' }, /self ref/],
    [{ toolsSha: 'not-a-commit' }, /tools version/],
    [{ appSha: '4'.repeat(40) }, /app commit of this run/],
    [{ prepareResult: 'failed' }, /successful ADO Prepare job/],
    [{ releaseAttempt: 2 }, /different Release attempt/],
    [{ platform: 'android' }, /successful ADO Prepare job/],
    [{ callerPath: 'another.yml' }, /caller path/],
    [{ caller: 'variables: { unexpected: value }' }, /reviewed YAML/],
  ];
  for (const [i, [override, error]] of cases.entries()) {
    const run = await prepareRun(w, { buildId: String(300 + i) });
    const ado = adoRun({
      buildId: run.buildId,
      pipelineId: 42,
      prepareJobId: run.prepareJobId,
      ...override,
    });
    run.ado.fetchImpl = ado.fetchImpl;
    await assert.rejects(signRun(w, run), error, JSON.stringify(override));
  }
  const foreignPipeline = await prepareRun(w, { buildId: '398' });
  foreignPipeline.ado.run.pipeline.id = 7;
  await assert.rejects(signRun(w, foreignPipeline), /pipeline id/);
  // Другая попытка Prepare не может заменить артефакт незаметно для Sign.
  const rerun = await prepareRun(w, { buildId: '399' });
  rerun.ado.retryPrepare();
  await assert.rejects(signRun(w, rerun), /successful ADO Prepare job/);
});

test('Sign refuses a request removed after Prepare, before emitting a signed artifact', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '403' });
  run.ado.head.requests = {};
  await assert.rejects(
    signRun(w, run),
    /ios request was removed or changed on refs\/heads\/staging/,
  );
  assert.equal(await w.blob.getBuffer(CONTAINERS.manifests, pointerPath(run.triple)), null);
  // The same signed output directory is still unused, and reauthorizing identical inputs can sign.
  run.ado.head.requests = { ios: run.request };
  await signRun(w, run);
});

for (const [status, expectedError] of /** @type {const} */ ([
  ['revoked', /ios request was removed or changed/],
  ['indeterminate-check', /filecontents: HTTP 503/],
])) {
  test(`Publish records ${status} in the artifact and Blob journal without attempting CAS`, async () => {
    const w = await world();
    const run = await prepareRun(w, { buildId: '404', serial: 8 });
    const signed = await signRun(w, run);
    const reservation = 'requests/preview/ios/8.json';
    let reserved = false;
    const fetchImpl = run.ado.fetchImpl;
    run.ado.fetchImpl = async (input, init) => {
      const url = new URL(String(input));
      if (
        status === 'indeterminate-check' &&
        reserved &&
        url.searchParams.get('commitOrBranch') === 'refs/heads/staging'
      ) {
        return new Response(null, { status: 503 });
      }
      return fetchImpl(input, init);
    };
    if (status === 'revoked') {
      run.ado.head.requests = { ios: { ...run.request, serial: 9 } };
      await assert.rejects(publishRun(w, run), expectedError);
      assert.equal(await w.blob.getBuffer(CONTAINERS.journal, reservation), null);
      run.ado.head.requests = { ios: run.request };
    }
    w.blob.hook = (op, key) => {
      if (op !== 'put') return;
      assert.notEqual(key, `${CONTAINERS.manifests}/${pointerPath(run.triple)}`);
      if (key === `${CONTAINERS.journal}/${reservation}`) {
        reserved = true;
        if (status === 'revoked') run.ado.head.requests = {};
      }
    };
    await assert.rejects(publishRun(w, run), expectedError);
    const local = JSON.parse(readFileSync(join(run.runDir, 'journal.json'), 'utf8'));
    assert.equal(local.status, status);
    assert.equal(local.operationId, signed.operationId);
    const stored = await w.blob.getBuffer(
      CONTAINERS.journal,
      journalName(run.triple, signed.time, signed.id, 'outcome'),
    );
    assert.ok(stored);
    assert.deepEqual(JSON.parse(stored.body.toString()), {
      schema: 'rahunok-ota-journal/1',
      stage: 'outcome',
      ...local,
    });
    assert.ok(await w.blob.getBuffer(CONTAINERS.journal, reservation));
    assert.equal(await w.blob.getBuffer(CONTAINERS.manifests, pointerPath(run.triple)), null);
  });
}

test('Sign skips consumed or superseded platform serials; the other platform can use the same serial', async () => {
  const w = await world();
  const published = await prepareRun(w, { buildId: '410', serial: 3 });
  await signRun(w, published);
  await publishRun(w, published);
  for (const [buildId, serial] of [
    ['411', 3],
    ['412', 2],
  ]) {
    const run = await prepareRun(w, {
      buildId: String(buildId),
      serial: Number(serial),
      operation: 'rollback-embedded',
    });
    let signRequested = false;
    const result = await sign({
      environment: 'staging',
      registry: w.registry,
      descriptorPath: run.descriptorPath,
      outDir: run.signedDir,
      blob: w.blob,
      env: run.jobEnv,
      fetchImpl: artifactFetch(w, run),
      log: quiet,
      makeSigner: (key) => {
        signRequested = true;
        return w.makeSigner(key);
      },
    });
    assert.equal(result, null);
    assert.equal(signRequested, false);
  }
  const android = await prepareRun(w, { buildId: '413', serial: 3, platform: 'android' });
  await signRun(w, android);
  assert.equal((await publishRun(w, android)).status, 'published');
});

test('Sign refuses an export with foreign public config or certificate', async () => {
  const w = await world();
  const wrongOrigin = expoClient('preview-ios-l1');
  wrongOrigin.updates.url = 'https://u.expo.dev/x';
  await assert.rejects(
    signRun(w, await prepareRun(w, { buildId: '400', expo: wrongOrigin })),
    /updates\.url/,
  );
  const devLogin = expoClient('preview-ios-l1');
  devLogin.extra.qrpayDevEmail = 'dev@example.com';
  await assert.rejects(
    signRun(w, await prepareRun(w, { buildId: '401', expo: devLogin })),
    /dev sign-in/,
  );
  await assert.rejects(
    signRun(w, await prepareRun(w, { buildId: '402', expo: expoClient('preview-android-l1') })),
    /codeSigningMetadata/,
  );
});

test('Sign and Publish refuse a time not later than the journal of the triple', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '500' });
  w.blob.seed(
    CONTAINERS.journal,
    journalName(run.triple, '2099-01-01T00:00:00.000Z', randomUUID(), 'intent'),
    '{}',
  );
  await assert.rejects(signRun(w, run), /not later than the latest/);
});

test('Publish refuses tampered Sign output or payload and leaves the pointer alone', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '600' });
  await signRun(w, run);
  const responseFile = join(run.signedDir, 'response.multipart');
  const original = readFileSync(responseFile);
  writeFileSync(
    responseFile,
    Buffer.from(original.toString('utf8').replace('"metadata":{}', '"metadata":{"a":"b"}')),
  );
  await assert.rejects(publishRun(w, run), /responseSha256/);

  const meta = JSON.parse(readFileSync(join(run.signedDir, 'signed.json'), 'utf8'));
  meta.responseSha256 = sha256Hex(readFileSync(responseFile));
  writeFileSync(join(run.signedDir, 'signed.json'), JSON.stringify(meta));
  await assert.rejects(publishRun(w, run), /does not verify/);

  writeFileSync(responseFile, original);
  meta.responseSha256 = sha256Hex(original);
  writeFileSync(join(run.signedDir, 'signed.json'), JSON.stringify(meta));
  const bundle = /** @type {string} */ (run.prepared.descriptor.launchAsset?.path);
  writeFileSync(join(/** @type {string} */ (run.payloadDir), bundle), 'evil();');
  await assert.rejects(publishRun(w, run), /payload file differs/);

  assert.equal(await w.blob.getBuffer(CONTAINERS.manifests, pointerPath(run.triple)), null);
  assert.equal((await w.blob.list(CONTAINERS.assets, '')).length, 0);
});

test('CAS: a concurrent switch wins, this run stops without overwriting', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '700' });
  await signRun(w, run);
  const pointerKey = `${CONTAINERS.manifests}/${pointerPath(run.triple)}`;
  w.blob.hook = (op, key) => {
    if (op === 'put' && key === pointerKey) {
      w.blob.hook = null;
      w.blob.seed(CONTAINERS.manifests, pointerPath(run.triple), '{"someone":"else"}');
    }
  };
  await assert.rejects(publishRun(w, run), /another release won/);
  const after = await w.blob.getBuffer(CONTAINERS.manifests, pointerPath(run.triple));
  assert.equal(
    JSON.parse(readFileSync(join(run.runDir, 'journal.json'), 'utf8')).status,
    'conflict',
  );
  assert.equal(after?.body.toString(), '{"someone":"else"}');
});

test('CAS: a timeout after a successful write is reconciled by operation id', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '701' });
  await signRun(w, run);
  const pointerKey = `${CONTAINERS.manifests}/${pointerPath(run.triple)}`;
  const realPut = w.blob.put.bind(w.blob);
  w.blob.put = async (container, name, body, options) => {
    const result = await realPut(container, name, body, options);
    if (`${container}/${name}` === pointerKey) throw new Error('socket hang up');
    return result;
  };
  const outcome = await publishRun(w, run);
  assert.equal(outcome.status, 'published');

  const w2 = await world();
  const run2 = await prepareRun(w2, { buildId: '702' });
  await signRun(w2, run2);
  w2.blob.put = async (container, name, body, options) => {
    if (`${container}/${name}` === `${CONTAINERS.manifests}/${pointerPath(run2.triple)}`) {
      throw new Error('socket hang up');
    }
    return FakeBlob.prototype.put.call(w2.blob, container, name, body, options);
  };
  await assert.rejects(publishRun(w2, run2), /indeterminate/);
});

test('an existing asset with other bytes or type stops the publish', async () => {
  const w = await world();
  const run = await prepareRun(w, { buildId: '800' });
  await signRun(w, run);
  const asset = run.prepared.descriptor.assets[0];
  w.blob.seed(CONTAINERS.assets, asset.sha256, 'not the same bytes', asset.contentType);
  await assert.rejects(publishRun(w, run), /differs from its hash/);

  const w2 = await world();
  const run2 = await prepareRun(w2, { buildId: '801' });
  await signRun(w2, run2);
  const a2 = run2.prepared.descriptor.assets[0];
  const bytes = readFileSync(join(/** @type {string} */ (run2.payloadDir), a2.path));
  w2.blob.seed(CONTAINERS.assets, a2.sha256, bytes, 'application/octet-stream');
  await assert.rejects(publishRun(w2, run2), /exists with type/);
});

test('republish of a run that was never published is refused', async () => {
  const w = await world();
  const ghost = await prepareRun(w, { buildId: '900' });
  const run = await prepareRun(w, {
    buildId: '901',
    operation: 'republish',
    source: {
      descriptorPath: ghost.descriptorPath,
      payloadDir: /** @type {string} */ (ghost.payloadDir),
      buildId: '900',
      publishJobId: randomUUID(),
    },
  });
  await assert.rejects(signRun(w, run), /ADO build\/builds\/900\/artifacts: HTTP 404/);
});

test('republish selects either successful Publish attempt after Prepare is rerun', async () => {
  const w = await world();
  const source = await prepareRun(w, { buildId: '910' });
  const signed = await signRun(w, source);
  const first = await publishRun(w, source);
  source.ado.retryRelease();

  const job2 = randomUUID();
  source.ado.recordPublication(job2, {
    ...first,
    publishJobId: job2,
    releaseStageAttempt: 2,
  });
  source.ado.retryPrepare();

  const historicalSource = {
    descriptorPath: source.descriptorPath,
    payloadDir: /** @type {string} */ (source.payloadDir),
    buildId: '910',
  };
  for (const [buildId, publishJobId] of [
    ['911', first.publishJobId],
    ['912', job2],
  ]) {
    const run = await prepareRun(w, {
      buildId,
      operation: 'republish',
      source: { ...historicalSource, publishJobId },
    });
    const journal = `ota-journal-${publishJobId}`;
    if (publishJobId === job2) {
      // The same outcome bytes, but ADO attributes the artifact to the other job.
      source.ado.artifactSources.set(journal, first.publishJobId);
      await assert.rejects(signRun(w, run), /journal artifact producer/);
      source.ado.artifactSources.set(journal, job2);
    }
    await signRun(w, run, { now: () => new Date(Date.parse(signed.time) + 60_000) });
  }

  const wrongJob = randomUUID();
  source.ado.recordPublication(wrongJob, { ...first, publishJobId: wrongJob });
  const mismatched = await prepareRun(w, {
    buildId: '913',
    operation: 'republish',
    source: { ...historicalSource, publishJobId: wrongJob },
  });
  await assert.rejects(
    signRun(w, mismatched),
    /successful ADO Publish job of the selected attempt/,
  );

  // Exact selected job, successful result, correct Release attempt and journal producer — wrong phase.
  const sentryJob = randomUUID();
  source.ado.recordPublication(
    sentryJob,
    {
      ...first,
      publishJobId: sentryJob,
      releaseStageAttempt: 2,
    },
    'release.sentry',
  );
  const sibling = await prepareRun(w, {
    buildId: '914',
    operation: 'republish',
    source: { ...historicalSource, publishJobId: sentryJob },
  });
  await assert.rejects(signRun(w, sibling), /successful ADO Publish job of the selected attempt/);
});

test('republish can use a successful legacy ADO publication without the removed approvals container', async () => {
  const w = await world();
  const old = await prepareRun(w, { buildId: '920' });
  await signRun(w, old);
  const { requestSerial, ...outcome } = await publishRun(w, old);
  assert.equal(requestSerial, 920);
  const legacy = adoRun({
    buildId: old.buildId,
    pipelineId: 42,
    prepareJobId: old.prepareJobId,
    legacy: true,
    descriptor: readFileSync(old.descriptorPath),
  });
  legacy.recordPublication(outcome.publishJobId, outcome);
  w.runs.set(old.buildId, legacy);
  const run = await prepareRun(w, {
    buildId: '921',
    operation: 'republish',
    source: {
      descriptorPath: old.descriptorPath,
      payloadDir: /** @type {string} */ (old.payloadDir),
      buildId: old.buildId,
      publishJobId: outcome.publishJobId,
    },
  });
  await signRun(w, run, { now: () => new Date(Date.parse(outcome.time) + 60_000) });
  assert.equal((await publishRun(w, run)).status, 'published');
});

test('a directive for one triple does not verify under another triple key (replay)', async () => {
  const w = await world();
  const android = await prepareRun(w, {
    buildId: '950',
    operation: 'rollback-embedded',
    platform: 'android',
  });
  await signRun(w, android);
  await publishRun(w, android);
  const res = await w.server.manifest(
    new Headers({
      'expo-protocol-version': '1',
      'expo-platform': 'android',
      'expo-runtime-version': RUNTIME_ANDROID,
      'expo-channel-name': 'preview',
      'expo-expect-signature': 'sig, keyid="preview-android-l1", alg="rsa-v1_5-sha256"',
    }),
  );
  assert.equal(res.status, 200);
  const iosKey = keyFor(w.registry, 'staging', {
    channel: 'preview',
    runtimeVersion: RUNTIME_IOS,
    platform: 'ios',
  }).key;
  assert.throws(
    () =>
      verifySignedResponse({
        body: /** @type {Buffer} */ (res.body),
        contentType: res.headers['content-type'],
        kind: 'directive',
        keyid: 'preview-android-l1',
        certificate: iosKey.x509,
      }),
    /does not verify/,
  );
  // iOS тройка этой директивы не видит.
  assert.equal((await clientFetch(w)).status, 204);
});

test('registry rejects a key reused across triples, missing EKU and expiring certificates', async () => {
  const dir = tempDir();
  const reg = makeRegistry(dir);
  const raw = JSON.parse(readFileSync(reg.path, 'utf8'));
  writeFileSync(join(dir, 'preview-ios-l1.crt'), readFileSync(reg.ios.certPath));
  const reused = structuredClone(raw);
  reused.keys[1] = {
    ...reused.keys[0],
    platform: 'android',
    runtimeVersion: RUNTIME_ANDROID,
    keyid: 'x',
  };
  writeFileSync(join(dir, 'reused.json'), JSON.stringify(reused));
  await assert.rejects(loadRegistry(join(dir, 'reused.json')), /SPKI/);

  const noEku = makeKeyPair(dir, 'noeku', { eku: 'serverAuth' });
  const bad = structuredClone(raw);
  bad.keys[0] = {
    ...bad.keys[0],
    certificate: 'noeku.crt',
    certificateSha256: certificateSha256(noEku.x509),
    spkiSha256: spkiSha256(noEku.x509),
    notAfter: new Date(noEku.x509.validTo).toISOString(),
  };
  writeFileSync(join(dir, 'noeku.json'), JSON.stringify(bad));
  await assert.rejects(loadRegistry(join(dir, 'noeku.json')), /EKU Code Signing/);
  const noUsage = makeKeyPair(dir, 'no-usage', { usage: 'keyEncipherment' });
  const wrongUsage = structuredClone(raw);
  Object.assign(wrongUsage.keys[0], {
    certificate: 'no-usage.crt',
    certificateSha256: certificateSha256(noUsage.x509),
    spkiSha256: spkiSha256(noUsage.x509),
    notAfter: new Date(noUsage.x509.validTo).toISOString(),
  });
  writeFileSync(join(dir, 'wrong-usage.json'), JSON.stringify(wrongUsage));
  await assert.rejects(loadRegistry(join(dir, 'wrong-usage.json')), /KeyUsage DigitalSignature/);

  const tampered = structuredClone(raw);
  tampered.keys[0].spkiSha256 = '0'.repeat(64);
  writeFileSync(join(dir, 'tampered.json'), JSON.stringify(tampered));
  await assert.rejects(loadRegistry(join(dir, 'tampered.json')), /spkiSha256/);

  const registry = await loadRegistry(reg.path);
  const triple = {
    channel: 'preview',
    runtimeVersion: RUNTIME_IOS,
    platform: /** @type {const} */ ('ios'),
  };
  const notAfter = Date.parse(registry.keys[0].notAfter);
  assert.throws(
    () => keyFor(registry, 'staging', triple, Date.parse(registry.keys[0].x509.validFrom) - 1),
    /not yet valid/,
  );
  assert.equal(keyFor(registry, 'staging', triple, notAfter - 400 * 86400000).warnings.length, 0);
  assert.equal(keyFor(registry, 'staging', triple, notAfter - 30 * 86400000).warnings.length, 1);
  assert.throws(() => keyFor(registry, 'staging', triple, notAfter - 3600_000), /expires/);
  assert.throws(() => keyFor(registry, 'production', triple), /no registered key/);
  assert.throws(
    () => keyFor(registry, 'staging', { ...triple, runtimeVersion: 'c'.repeat(40) }),
    /no registered key/,
  );
});
