// @ts-check
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import { APPROVAL_SCHEMA } from '../lib/approval.mjs';
import { CONTAINERS, approvalBlobName } from '../lib/contract.mjs';
import { DESCRIPTOR_SCHEMA } from '../lib/descriptor.mjs';
import { sha256Hex } from '../lib/signing.mjs';
import {
  evaluateCheck,
  parseCheckHeaders,
  postDecision,
  validateCheck,
} from '../gate/src/gate.mjs';
import { prepareDescriptor } from '../publisher/prepare-descriptor.mjs';
import {
  APP_SHA,
  ADO_POLICY,
  APPROVER_ID,
  CALLER_YAML,
  CHECK_SUITE_ID,
  PLAN_ID,
  FakeBlob,
  RUNTIME_IOS,
  TOOLS_SHA,
  adoRun,
  expoClient,
  makeExport,
  makeKeyPair,
  tempDir,
} from './helpers.mjs';

/** @type {import('../gate/src/gate.mjs').GatePolicy} */
const policy = {
  environment: 'staging',
  projectId: '11111111-2222-3333-4444-555555555555',
  ado: {
    organizationUrl: 'https://dev.azure.com/rakhunok/',
    project: 'rahunok-rn',
    pipelineId: 42,
    appRepository: 'rhnk-to/rahunok-rn',
    toolsRepository: 'rhnk-to/rahunok-ota-tools',
    ...ADO_POLICY,
  },
  allowedToolsShas: [TOOLS_SHA],
};

/** @param {Record<string, string>} [overrides] */
function checkHeaders(overrides = {}) {
  const all = {
    PlanUrl: 'https://dev.azure.com/rakhunok/',
    ProjectId: policy.projectId,
    HubName: 'build',
    PlanId: randomUUID(),
    JobId: randomUUID(),
    TaskInstanceId: randomUUID(),
    BuildId: '77',
    AuthToken: 'check-token',
    ...overrides,
  };
  return new Headers(all);
}

/** @param {string} prepareJobId */
function approval(prepareJobId, overrides = {}) {
  return {
    schema: APPROVAL_SCHEMA,
    environment: 'staging',
    buildId: '77',
    checkSuiteId: CHECK_SUITE_ID,
    releaseStageAttempt: 1,
    appRef: 'refs/heads/staging',
    appSha: APP_SHA,
    toolsSha: TOOLS_SHA,
    prepareJobId,
    channel: 'preview',
    runtimeVersion: RUNTIME_IOS,
    platform: 'ios',
    operation: 'rollback-embedded',
    descriptorSha256: 'e'.repeat(64),
    approvedBy: APPROVER_ID,
    approvedAt: '2026-12-08T09:00:00.000Z',
    ...overrides,
  };
}

test('check call is accepted only for our organization, project and build hub', () => {
  const ok = parseCheckHeaders(checkHeaders(), policy);
  assert.equal(ok.buildId, '77');
  assert.deepEqual(validateCheck(JSON.parse(JSON.stringify(ok)), policy), ok);
  assert.throws(
    () => parseCheckHeaders(checkHeaders({ PlanUrl: 'https://evil.example/' }), policy),
    /organization/,
  );
  assert.throws(
    () => parseCheckHeaders(checkHeaders({ ProjectId: randomUUID() }), policy),
    /project/,
  );
  assert.throws(() => parseCheckHeaders(checkHeaders({ HubName: 'release' }), policy), /hub/);
  assert.throws(() => parseCheckHeaders(checkHeaders({ BuildId: '1 OR 1' }), policy), /BuildId/);
  const missing = checkHeaders();
  missing.delete('AuthToken');
  assert.throws(() => parseCheckHeaders(missing, policy), /AuthToken/);
});

test('gate passes only the approved, current attempt with an allowlisted tools SHA', async () => {
  const prepareJobId = randomUUID();
  const request = parseCheckHeaders(checkHeaders({ PlanId: PLAN_ID }), policy);
  const blob = new FakeBlob();
  const descriptor = Buffer.from(
    JSON.stringify({
      schema: DESCRIPTOR_SCHEMA,
      operation: 'rollback-embedded',
      environment: 'staging',
      channel: 'preview',
      runtimeVersion: RUNTIME_IOS,
      platform: 'ios',
      certificateSha256: 'a'.repeat(64),
      source: {
        repository: policy.ado.appRepository,
        ref: 'refs/heads/staging',
        sha: APP_SHA,
        buildId: '77',
        prepareJobId,
      },
      republishOf: null,
      expoClient: null,
      launchAsset: null,
      assets: [],
    }),
  );
  const inputs = {
    buildId: '77',
    pipelineId: 42,
    prepareJobId,
    operation: 'rollback-embedded',
    descriptor,
  };
  const ado = adoRun(inputs);

  assert.match(
    (await evaluateCheck({ request, policy, blob, fetchImpl: ado.fetchImpl })).join(),
    /no owner approval/,
  );

  blob.seed(
    CONTAINERS.approvals,
    approvalBlobName('staging', '77', 1),
    JSON.stringify(approval(prepareJobId, { descriptorSha256: sha256Hex(descriptor) })),
  );
  assert.deepEqual(await evaluateCheck({ request, policy, blob, fetchImpl: ado.fetchImpl }), []);
  assert.ok(ado.calls.some((url) => url.startsWith('https://artifact.vsassets.io/')));
  const rejectionCases = /** @type {[Partial<Parameters<typeof adoRun>[0]>, RegExp][]} */ ([
    [{ approvalStatus: 'skipped' }, /bypassed or not approved/],
    [{ approvalResource: randomUUID() }, /resource approval/],
    [{ approver: randomUUID() }, /independent approver/],
    [{ approvalDigest: 'b'.repeat(64) }, /matching digest/],
    [{ caller: `${CALLER_YAML}variables:\n  NODE_OPTIONS: changed\n` }, /approved YAML/],
    [{ callerPath: '/azure-pipelines/another-caller.yml' }, /approved caller path/],
    [{ descriptorProducer: randomUUID() }, /descriptor artifact producer/],
    [{ planId: randomUUID() }, /Release plan/],
  ]);
  for (const [overrides, expected] of rejectionCases) {
    await assert.rejects(
      evaluateCheck({
        request,
        policy,
        blob,
        fetchImpl: adoRun({ ...inputs, ...overrides }).fetchImpl,
      }),
      expected,
    );
  }
  const altered = adoRun({
    ...inputs,
    descriptor: Buffer.concat([descriptor, Buffer.from(' ')]),
    approvalDigest: sha256Hex(descriptor),
  });
  assert.match(
    (await evaluateCheck({ request, policy, blob, fetchImpl: altered.fetchImpl })).join(),
    /artifact digest/,
  );

  const notAllowed = { ...policy, allowedToolsShas: ['9'.repeat(40)] };
  assert.match(
    (await evaluateCheck({ request, policy: notAllowed, blob, fetchImpl: ado.fetchImpl })).join(),
    /allowlist/,
  );

  const retried = adoRun({ buildId: '77', pipelineId: 42, prepareJobId, releaseAttempt: 2 });
  assert.match(
    (await evaluateCheck({ request, policy, blob, fetchImpl: retried.fetchImpl })).join(),
    /release-2\.json/,
  );

  const prod = adoRun({
    ...inputs,
    selfRef: 'refs/heads/main',
    toolsRef: 'refs/heads/main',
  });
  const reasons = await evaluateCheck({ request, policy, blob, fetchImpl: prod.fetchImpl });
  assert.ok(reasons.some((r) => /self ref/.test(r)) && reasons.some((r) => /tools ref/.test(r)));
});

test('decision is posted as TaskCompleted with the check token', async () => {
  const request = parseCheckHeaders(checkHeaders(), policy);
  /** @type {{ url: string, init: RequestInit | undefined }[]} */
  const calls = [];
  await postDecision(request, 'failed', async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(null, { status: 200 });
  });
  assert.equal(
    calls[0].url,
    `https://dev.azure.com/rakhunok/${policy.projectId}/_apis/distributedtask/hubs/build/plans/${request.planId}/events?api-version=2.0-preview.1`,
  );
  assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
    name: 'TaskCompleted',
    taskId: request.taskInstanceId,
    jobId: request.jobId,
    result: 'failed',
  });
  assert.equal(new Headers(calls[0].init?.headers).get('authorization'), 'Bearer check-token');
});

test('Prepare refuses assets that are not in the Metro asset map or have unknown types', async () => {
  const dir = tempDir();
  const pair = makeKeyPair(dir, 'prep');
  const env = {
    BUILD_REPOSITORY_NAME: 'rhnk-to/rahunok-rn',
    BUILD_SOURCEBRANCH: 'refs/heads/staging',
    BUILD_SOURCEVERSION: APP_SHA,
    BUILD_BUILDID: '5',
    SYSTEM_JOBID: randomUUID(),
  };
  const exportDir = join(dir, 'export');
  makeExport(exportDir, 'ios');
  const expoConfigPath = join(dir, 'expo.json');
  writeFileSync(expoConfigPath, JSON.stringify(expoClient('k')));
  const base = {
    environment: /** @type {const} */ ('staging'),
    platform: /** @type {const} */ ('ios'),
    operation: /** @type {const} */ ('publish'),
    runtimeVersion: RUNTIME_IOS,
    certificatePath: pair.certPath,
    exportDir,
    expoConfigPath,
    env,
  };
  writeFileSync(join(exportDir, 'assetmap.json'), '{}');
  await assert.rejects(prepareDescriptor({ ...base, outDir: join(dir, 'o1') }), /assetmap/);

  makeExport(exportDir, 'ios');
  const metadata = JSON.parse(readFileSync(join(exportDir, 'metadata.json'), 'utf8'));
  metadata.fileMetadata.ios.assets[0].ext = 'exe';
  writeFileSync(join(exportDir, 'metadata.json'), JSON.stringify(metadata));
  await assert.rejects(
    prepareDescriptor({ ...base, outDir: join(dir, 'o2') }),
    /unsupported asset extension/,
  );

  makeExport(exportDir, 'ios');
  await assert.rejects(
    prepareDescriptor({
      ...base,
      env: { ...env, BUILD_SOURCEBRANCH: 'refs/heads/dev' },
      outDir: join(dir, 'o3'),
    }),
    /source\.ref/,
  );
});
