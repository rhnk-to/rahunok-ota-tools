// @ts-check
// Тестовые ключи, in-memory Blob с семантикой ETag/условий и фейковый ADO.

import { execFileSync } from 'node:child_process';
import { X509Certificate, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { BlobConditionError, BlobError } from '../lib/blob.mjs';
import { certificateSha256, md5Hex, sha256Hex, spkiSha256 } from '../lib/signing.mjs';
import { zipSync } from '../lib/zip.mjs';

export const RUNTIME_IOS = 'a'.repeat(40);
export const RUNTIME_ANDROID = 'b'.repeat(40);
export const APP_SHA = '1'.repeat(40);
export const TOOLS_SHA = '2'.repeat(40);
export const ORIGIN = 'https://ota.letsrealtalk.com';
export const STORAGE = 'https://rhnkotastg.blob.core.windows.net';
export const APPROVER_ID = randomUUID();
export const PLAN_ID = randomUUID();
export const CHECK_SUITE_ID = randomUUID();
export const CALLER_YAML = 'extends:\n  template: ado/ota-release.yml@tools\n';
export const ADO_POLICY = {
  githubConnectionId: randomUUID(),
  callerSha256: sha256Hex(Buffer.from(CALLER_YAML)),
  approverIds: [APPROVER_ID],
  approvalChecks: [
    { resourceId: randomUUID(), checkId: 17 },
    { resourceId: randomUUID(), checkId: 18 },
  ],
};

export function tempDir() {
  return mkdtempSync(join(tmpdir(), 'rahunok-ota-test-'));
}

/**
 * Самоподписанный X.509 с EKU Code Signing, как в Key Vault (только для тестов).
 * @param {string} dir @param {string} name @param {{ days?: number, eku?: string, usage?: string }} [options]
 */
export function makeKeyPair(
  dir,
  name,
  { days = 400, eku = 'codeSigning', usage = 'digitalSignature' } = {},
) {
  const key = join(dir, `${name}.key`);
  const cert = join(dir, `${name}.crt`);
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-sha256',
      '-keyout',
      key,
      '-out',
      cert,
      '-days',
      String(days),
      '-subj',
      `/CN=${name}`,
      '-addext',
      `keyUsage=critical,${usage}`,
      '-addext',
      `extendedKeyUsage=critical,${eku}`,
    ],
    { stdio: 'ignore' },
  );
  const x509 = new X509Certificate(readFileSync(cert));
  return { keyPem: readFileSync(key, 'utf8'), certPath: cert, x509 };
}

/**
 * Реестр с ключом на каждую тройку (iOS и Android staging).
 * @param {string} dir
 * @param {{ pipelineId?: number }} [options]
 */
export function makeRegistry(dir, { pipelineId = 42 } = {}) {
  const ios = makeKeyPair(dir, 'preview-ios-l1');
  const android = makeKeyPair(dir, 'preview-android-l1');
  /** @param {ReturnType<typeof makeKeyPair>} pair @param {string} platform @param {string} runtime @param {string} keyid @param {string} version */
  const entry = (pair, platform, runtime, keyid, version) => ({
    environment: 'staging',
    channel: 'preview',
    runtimeVersion: runtime,
    platform,
    keyid,
    vaultKeyId: `https://rhnk-kv-ota-stg.vault.azure.net/keys/${keyid}/${version}`,
    certificate: `${keyid}.crt`,
    certificateSha256: certificateSha256(pair.x509),
    spkiSha256: spkiSha256(pair.x509),
    notAfter: new Date(pair.x509.validTo).toISOString(),
    nativeArtifact: `ios-release run 1 (${platform})`,
  });
  const ado = {
    organizationUrl: 'https://dev.azure.com/rakhunok/',
    project: 'rahunok-rn',
    pipelineId,
    appRepository: 'rhnk-to/rahunok-rn',
    toolsRepository: 'rhnk-to/rahunok-ota-tools',
    ...ADO_POLICY,
  };
  const registry = {
    schema: 'rahunok-ota-registry/1',
    environments: {
      staging: { origin: ORIGIN, storageAccountUrl: STORAGE, ado },
      production: {
        origin: 'https://ota.rahunok.com',
        storageAccountUrl: 'https://rhnkotaprod.blob.core.windows.net',
        ado: { ...ado, pipelineId: pipelineId + 1 },
      },
    },
    keys: [
      entry(ios, 'ios', RUNTIME_IOS, 'preview-ios-l1', 'a'.repeat(32)),
      entry(android, 'android', RUNTIME_ANDROID, 'preview-android-l1', 'b'.repeat(32)),
    ],
  };
  const path = join(dir, 'registry.json');
  writeFileSync(path, JSON.stringify(registry, null, 2));
  return { path, registry, ios, android, ado };
}

/** In-memory Blob: ETag на каждую запись, If-Match / If-None-Match как у Azure. */
export class FakeBlob {
  constructor() {
    /** @type {Map<string, { body: Buffer, contentType: string, etag: string }>} */
    this.objects = new Map();
    /** @type {((op: string, key: string) => void) | null} */
    this.hook = null;
  }

  /** @param {string} c @param {string} n */
  static key(c, n) {
    return `${c}/${n}`;
  }

  /** @param {string} container @param {string} name */
  async getBuffer(container, name) {
    this.hook?.('get', FakeBlob.key(container, name));
    const found = this.objects.get(FakeBlob.key(container, name));
    if (!found) return null;
    return {
      etag: found.etag,
      contentType: found.contentType,
      contentLength: found.body.length,
      body: Buffer.from(found.body),
    };
  }

  /** @param {string} container @param {string} name */
  async getStream(container, name) {
    const found = await this.getBuffer(container, name);
    if (!found) return null;
    const { body, ...props } = found;
    return {
      ...props,
      stream: new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(body));
          controller.close();
        },
      }),
    };
  }

  /**
   * @param {string} container @param {string} name @param {Buffer} body
   * @param {{ contentType: string, ifMatch?: string, ifNoneMatch?: '*' }} options
   */
  async put(container, name, body, { contentType, ifMatch, ifNoneMatch }) {
    const key = FakeBlob.key(container, name);
    this.hook?.('put', key);
    const existing = this.objects.get(key);
    if (ifNoneMatch === '*' && existing) throw new BlobConditionError(409, 'BlobAlreadyExists');
    if (ifMatch && existing?.etag !== ifMatch) throw new BlobConditionError(412, 'ConditionNotMet');
    if (!ifMatch && !ifNoneMatch) throw new Error('blind overwrite');
    const etag = `"${randomUUID()}"`;
    this.objects.set(key, { body: Buffer.from(body), contentType, etag });
    return { etag };
  }

  /** @param {string} container @param {string} prefix */
  async list(container, prefix) {
    const start = `${container}/${prefix}`;
    return [...this.objects.keys()]
      .filter((k) => k.startsWith(start))
      .map((k) => k.slice(container.length + 1))
      .sort();
  }

  /** @param {string} container @param {string} name @param {Buffer | string} body @param {string} [contentType] */
  seed(container, name, body, contentType = 'application/json') {
    this.objects.set(FakeBlob.key(container, name), {
      body: Buffer.from(body),
      contentType,
      etag: `"${randomUUID()}"`,
    });
  }
}

/** Ошибка хранилища для веток 5xx. */
export class BrokenBlob {
  async getBuffer() {
    throw new BlobError('boom', 500, 'InternalError');
  }
  async getStream() {
    throw new BlobError('boom', 500, 'InternalError');
  }
}

/**
 * Прогон ADO: Run (self/tools) и timeline с успешным Prepare и стадией Release.
 * @param {{
 *   buildId: string, pipelineId: number, prepareJobId: string, releaseAttempt?: number,
 *   platform?: string, operation?: string, runtime?: string, environment?: string,
 *   selfRef?: string, toolsRef?: string, toolsSha?: string, appSha?: string,
 *   prepareResult?: string, republishBuildId?: string, republishPrepareJobId?: string,
 *   republishPublishJobId?: string, callerPath?: string, descriptorProducer?: string,
 *   descriptor?: Buffer, caller?: string, approvalStatus?: string, approver?: string,
 *   approvalResource?: string, approvalDigest?: string, planId?: string,
 * }} options
 */
export function adoRun({
  buildId,
  pipelineId,
  prepareJobId,
  releaseAttempt = 1,
  platform = 'ios',
  operation = 'publish',
  runtime = RUNTIME_IOS,
  environment = 'staging',
  selfRef = 'refs/heads/staging',
  toolsRef = 'refs/heads/staging',
  toolsSha = TOOLS_SHA,
  appSha = APP_SHA,
  prepareResult = 'succeeded',
  republishBuildId,
  republishPrepareJobId,
  republishPublishJobId,
  callerPath = 'azure-pipelines/ota-signed.yml',
  descriptorProducer = prepareJobId,
  descriptor,
  caller = CALLER_YAML,
  approvalStatus = 'approved',
  approver = APPROVER_ID,
  approvalResource,
  approvalDigest = descriptor ? sha256Hex(descriptor) : '',
  planId = PLAN_ID,
}) {
  const run = {
    id: Number(buildId),
    pipeline: { id: pipelineId, revision: 7 },
    resources: {
      repositories: {
        self: { repository: { fullName: 'rhnk-to/rahunok-rn' }, refName: selfRef, version: appSha },
        tools: {
          repository: { fullName: 'rhnk-to/rahunok-ota-tools' },
          refName: toolsRef,
          version: toolsSha,
        },
      },
    },
    templateParameters: {
      environment,
      platform,
      operation,
      expectRuntime: runtime,
      ...(republishBuildId ? { republishBuildId } : {}),
      ...(republishPrepareJobId ? { republishPrepareJobId } : {}),
      ...(republishPublishJobId ? { republishPublishJobId } : {}),
    },
  };
  const timeline = {
    /** @type {import('../lib/provenance.mjs').TimelineRecord[]} */
    records: [
      {
        id: 'stage-prepare',
        parentId: null,
        type: 'Stage',
        identifier: 'prepare',
        attempt: 1,
        state: 'completed',
        result: 'succeeded',
      },
      {
        id: 'phase-prepare',
        parentId: 'stage-prepare',
        type: 'Phase',
        identifier: 'prepare.prepare',
      },
      {
        id: prepareJobId,
        parentId: 'phase-prepare',
        type: 'Job',
        identifier: 'prepare.prepare.__default',
        attempt: 1,
        name: 'Prepare',
        state: 'completed',
        result: prepareResult,
      },
      {
        id: 'stage-release',
        parentId: null,
        type: 'Stage',
        identifier: 'release',
        attempt: releaseAttempt,
        state: 'inProgress',
      },
    ],
  };
  const checkpoint = {
    id: randomUUID(),
    type: 'Checkpoint',
    parentId: 'stage-release',
    attempt: releaseAttempt,
  };
  timeline.records.push(checkpoint);
  const checkRuns = ADO_POLICY.approvalChecks.map(({ resourceId, checkId }) => {
    const id = randomUUID();
    timeline.records.push({
      id,
      parentId: checkpoint.id,
      type: 'Checkpoint.Approval',
      state: 'completed',
      result: 'succeeded',
    });
    return {
      id,
      status: approvalStatus,
      checkConfigurationRef: {
        id: checkId,
        resource: { type: 'endpoint', id: approvalResource ?? resourceId },
      },
    };
  });
  const [prepare, preparePhase, prepareJob] = timeline.records;
  prepare.id = randomUUID();
  preparePhase.id = randomUUID();
  preparePhase.parentId = prepare.id;
  prepareJob.parentId = preparePhase.id;
  const release = timeline.records[3];
  release.id = randomUUID();
  checkpoint.parentId = release.id;
  const artifactSources = new Map();
  /** @type {Map<string, Record<string, Uint8Array>>} */
  const artifacts = new Map();
  if (descriptor) {
    const name = `ota-descriptor-${prepareJobId}`;
    artifacts.set(name, { 'descriptor.json': descriptor });
    artifactSources.set(name, descriptorProducer);
  }
  /** @type {Map<string, import('../lib/provenance.mjs').TimelineRecord[]>} */
  const history = new Map();
  /** @param {import('../lib/provenance.mjs').TimelineRecord} stage */
  const archiveStage = (stage) => {
    const timelineId = randomUUID();
    const attempt = stage.attempt ?? 1;
    history.set(
      timelineId,
      timeline.records.map((record) => ({ ...record })),
    );
    stage.previousAttempts = [
      ...(stage.previousAttempts ?? []),
      { attempt, timelineId, recordId: stage.id },
    ];
    stage.id = randomUUID();
    stage.attempt = attempt + 1;
  };
  const retryRelease = () => {
    const children = new Set(
      timeline.records.filter((r) => r.parentId === release.id).map((r) => r.id),
    );
    archiveStage(release);
    timeline.records = timeline.records.filter(
      (r) => !children.has(r.id) && !children.has(r.parentId ?? ''),
    );
  };
  const retryPrepare = () => {
    archiveStage(prepare);
    preparePhase.id = randomUUID();
    preparePhase.parentId = prepare.id;
    prepareJob.id = randomUUID();
    prepareJob.parentId = preparePhase.id;
    prepareJob.attempt = prepare.attempt;
  };
  /** @param {string} jobId @param {unknown} outcome @param {string} [phase] */
  const recordPublication = (jobId, outcome, phase = 'release.publish') => {
    // ADO timeline REST example: Build → Build.Job1 → Build.Job1.__default.
    // https://github.com/abdelrahman-eladwy/scanproof/blob/ac13603f6949bf15964f186299caae97de1b909f/tests/fixtures/azure-real/azure-sdk/7003618/timeline.json
    const phaseId = randomUUID();
    timeline.records.push({ id: phaseId, type: 'Phase', identifier: phase, parentId: release.id });
    timeline.records.push({
      id: jobId,
      type: 'Job',
      identifier: `${phase}.__default`,
      parentId: phaseId,
      attempt: release.attempt,
      state: 'completed',
      result: 'succeeded',
    });
    const name = `ota-journal-${jobId}`;
    artifacts.set(name, { 'outcome.json': Buffer.from(JSON.stringify(outcome)) });
    artifactSources.set(name, jobId);
  };
  /** @type {string[]} */
  const calls = [];
  /** @type {typeof fetch} */
  const fetchImpl = async (input, init) => {
    const url = new URL(String(input));
    const pathname = url.pathname;
    calls.push(url.href);
    const runPath = `/pipelines/${pipelineId}/runs/${buildId}`;
    if (pathname.endsWith(`/build/definitions/${pipelineId}`)) {
      if (url.searchParams.get('revision') !== '7') return new Response(null, { status: 400 });
      return Response.json({ id: pipelineId, revision: 7, process: { yamlFilename: callerPath } });
    }
    if (pathname.endsWith(`/build/builds/${buildId}/artifacts`)) {
      const name = url.searchParams.get('artifactName') ?? '';
      if (!artifacts.has(name)) return new Response(null, { status: 404 });
      return Response.json({ name, source: artifactSources.get(name) });
    }
    if (pathname.endsWith(`${runPath}/artifacts`)) {
      const name = url.searchParams.get('artifactName') ?? '';
      if (!artifacts.has(name)) return new Response(null, { status: 404 });
      return Response.json({
        name,
        signedContent: { url: `https://artifact.vsassets.io/${buildId}/${name}` },
      });
    }
    if (url.hostname === 'artifact.vsassets.io' && pathname.startsWith(`/${buildId}/`)) {
      if (new Headers(init?.headers).has('authorization'))
        throw new Error('ADO token leaked to artifact download');
      const files = artifacts.get(pathname.split('/').at(-1) ?? '');
      return files
        ? new Response(Buffer.from(zipSync(files)))
        : new Response(null, { status: 404 });
    }
    if (pathname.endsWith(runPath)) return Response.json(run);
    if (pathname.endsWith(`/build/builds/${buildId}/timeline`)) return Response.json(timeline);
    if (pathname.includes(`/build/builds/${buildId}/timeline/`)) {
      const records = history.get(pathname.split('/').at(-1) ?? '');
      return records ? Response.json({ records }) : new Response(null, { status: 404 });
    }
    if (pathname.endsWith(`/build/builds/${buildId}`)) {
      return Response.json({
        id: Number(buildId),
        definition: { id: pipelineId },
        orchestrationPlan: { planId },
        requestedFor: { id: 'trigger-account' },
      });
    }
    if (
      pathname.endsWith('/sourceProviders/GitHub/filecontents') &&
      url.searchParams.get('commitOrBranch') === appSha
    )
      return new Response(caller);
    if (pathname.endsWith(`/checks/runs/${CHECK_SUITE_ID}`))
      return Response.json({
        id: CHECK_SUITE_ID,
        context: { PlanId: planId, 'Pipeline.Id': Number(buildId) },
        checkRuns,
      });
    const check = checkRuns.find(({ id }) => pathname.endsWith(`/approvals/${id}`));
    if (check) {
      return Response.json({
        id: check.id,
        status: approvalStatus,
        steps: [
          {
            status: approvalStatus,
            actualApprover: { id: approver },
            comment: `descriptor-sha256=${approvalDigest}`,
          },
        ],
      });
    }
    return new Response('not found', { status: 404 });
  };
  return {
    run,
    timeline,
    fetchImpl,
    calls,
    recordPublication,
    retryRelease,
    retryPrepare,
    artifactSources,
  };
}

/**
 * Минимальный «expo export»: metadata.json, assetmap.json, бандл и два ассета.
 * @param {string} dir
 * @param {'ios' | 'android'} platform
 */
export function makeExport(dir, platform) {
  const bundle = Buffer.from(`// hermes bytecode stand-in for ${platform}\n`);
  const png = Buffer.from('89504e470d0a1a0a-fake-png', 'utf8');
  const ttf = Buffer.from('fake-font-bytes', 'utf8');
  mkdirSync(join(dir, '_expo/static/js', platform), { recursive: true });
  mkdirSync(join(dir, 'assets'), { recursive: true });
  const bundlePath = `_expo/static/js/${platform}/entry-0123.hbc`;
  writeFileSync(join(dir, bundlePath), bundle);
  const pngHash = md5Hex(png);
  const ttfHash = md5Hex(ttf);
  writeFileSync(join(dir, 'assets', pngHash), png);
  writeFileSync(join(dir, 'assets', ttfHash), ttf);
  writeFileSync(
    join(dir, 'metadata.json'),
    JSON.stringify({
      version: 0,
      bundler: 'metro',
      fileMetadata: {
        [platform]: {
          bundle: bundlePath,
          assets: [
            { path: `assets/${pngHash}`, ext: 'png' },
            { path: `assets/${ttfHash}`, ext: 'ttf' },
          ],
        },
      },
    }),
  );
  writeFileSync(
    join(dir, 'assetmap.json'),
    JSON.stringify({
      x1: { fileHashes: [pngHash], name: 'icon', type: 'png' },
      x2: { fileHashes: [ttfHash], name: 'Onest', type: 'ttf' },
    }),
  );
  return { bundle, png, ttf, bundlePath };
}

/**
 * Публичная конфигурация staging-сборки, как `expo config --type public`.
 * @param {string} keyid
 */
export function expoClient(keyid) {
  return {
    name: 'Rahunok Stg',
    slug: 'rahunok-rn',
    updates: {
      url: `${ORIGIN}/manifest`,
      requestHeaders: { 'expo-channel-name': 'preview' },
      codeSigningMetadata: { keyid, alg: 'rsa-v1_5-sha256' },
    },
    extra: { appEnv: 'staging', qrpayDevEmail: '', qrpayDevSecret: '' },
  };
}
