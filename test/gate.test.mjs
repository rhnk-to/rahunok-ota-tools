// @ts-check
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { evaluateCheck, parseCheckHeaders, postDecision } from '../gate/src/gate.mjs';
import { ADO_POLICY, APP_SHA, CALLER_YAML, RUNTIME_IOS, TOOLS_SHA } from './helpers.mjs';

/** @param {'staging'|'production'} environment */
function fixture(environment = 'staging') {
  const branch = environment === 'staging' ? 'staging' : 'main';
  const ref = `refs/heads/${branch}`;
  const channel = environment === 'staging' ? 'preview' : 'production';
  const callerPath =
    environment === 'staging'
      ? 'azure-pipelines/ota-signed.yml'
      : 'azure-pipelines/ota-signed-production.yml';
  const ado = {
    ...ADO_POLICY,
    organizationUrl: 'https://dev.azure.com/rakhunok/',
    project: 'rahunok-rn',
    pipelineId: environment === 'staging' ? 5 : 42,
    appRepository: 'rhnk-to/rahunok-rn',
    toolsRepository: 'rhnk-to/rahunok-ota-tools',
  };
  const policy = { environment, ado, projectId: randomUUID(), allowedToolsShas: [TOOLS_SHA] };
  const request = parseCheckHeaders(
    new Headers({
      PlanUrl: ado.organizationUrl,
      ProjectId: policy.projectId,
      HubName: 'build',
      PlanId: randomUUID(),
      JobId: randomUUID(),
      TaskInstanceId: randomUUID(),
      BuildId: '107',
      AuthToken: 'server-callback-fixture',
    }),
    policy,
  );
  const build = {
    id: 107,
    definition: { id: ado.pipelineId },
    sourceVersion: APP_SHA,
    sourceBranch: ref,
    reason: 'individualCI',
    orchestrationPlan: { planId: request.planId },
  };
  const run = {
    id: 107,
    pipeline: { id: ado.pipelineId, revision: 8 },
    resources: {
      repositories: {
        self: { repository: { fullName: ado.appRepository }, refName: ref, version: APP_SHA },
        tools: { repository: { fullName: ado.toolsRepository }, refName: ref, version: TOOLS_SHA },
      },
    },
  };
  const ios = {
    serial: 8,
    operation: 'republish',
    expectRuntime: RUNTIME_IOS,
    keyid: `${channel}-ios-l1`,
    source: { buildId: '77', prepareJobId: randomUUID(), publishJobId: randomUUID() },
  };
  const android = {
    serial: 1,
    operation: 'rollback-embedded',
    expectRuntime: RUNTIME_IOS,
    keyid: `${channel}-android-l1`,
  };
  const state = {
    caller: CALLER_YAML,
    committed: /** @type {Record<string, unknown>} */ ({ ios }),
    head: /** @type {Record<string, unknown> | null} */ ({ ios: structuredClone(ios), android }),
  };
  /** @type {typeof fetch} */
  const fetchImpl = async (input, init) => {
    const url = new URL(String(input));
    assert.equal(new Headers(init?.headers).get('authorization'), 'Bearer server-callback-fixture');
    assert.equal(url.hostname, 'dev.azure.com');
    if (url.pathname.endsWith('/build/builds/107')) return Response.json(build);
    if (url.pathname.endsWith(`/pipelines/${ado.pipelineId}/runs/107`)) return Response.json(run);
    if (url.pathname.endsWith(`/build/definitions/${ado.pipelineId}`)) {
      assert.equal(url.searchParams.get('revision'), '8');
      return Response.json({
        id: ado.pipelineId,
        revision: 8,
        process: { yamlFilename: callerPath },
      });
    }
    if (url.pathname.endsWith('/sourceProviders/GitHub/filecontents')) {
      assert.equal(url.searchParams.get('repository'), ado.appRepository);
      const version = url.searchParams.get('commitOrBranch');
      const path = url.searchParams.get('path');
      if (path === `/${callerPath}` && version === APP_SHA) return new Response(state.caller);
      if (path === `/ota-release/${environment}.json`) {
        if (version === APP_SHA) return Response.json(state.committed);
        if (version === ref && state.head) {
          assert.equal(new Headers(init?.headers).get('cache-control'), 'no-cache');
          return Response.json(state.head);
        }
      }
    }
    return new Response(null, { status: 404 });
  };
  return {
    policy,
    request,
    build,
    run,
    state,
    ios,
    android,
    gate: () => evaluateCheck({ policy, request, fetchImpl }),
  };
}

for (const environment of /** @type {const} */ (['staging', 'production'])) {
  test(`${environment} admits protected CI only, independently of YAML and version picker`, async () => {
    const f = fixture(environment);
    await f.gate();
    f.build.reason = 'batchedCI';
    await f.gate();
    for (const reason of [
      'manual',
      'pullRequest',
      'schedule',
      'resourceTrigger',
      'buildCompletion',
    ]) {
      f.build.reason = reason;
      await assert.rejects(f.gate(), /CI-triggered/, reason);
    }
    f.build.reason = 'individualCI';
    f.run.resources.repositories.tools.version = '9'.repeat(40);
    await assert.rejects(f.gate(), /tools SHA is not in the owner allowlist/);
    f.run.resources.repositories.tools.version = TOOLS_SHA;
    f.state.caller = 'unexpected caller';
    await assert.rejects(f.gate(), /reviewed YAML/);
    f.state.caller = CALLER_YAML;
    f.build.sourceBranch = 'refs/heads/dev';
    await assert.rejects(f.gate(), /environment branch and app commit/);
    f.build.sourceBranch = f.run.resources.repositories.self.refName;
    f.build.sourceVersion = '3'.repeat(40);
    await assert.rejects(f.gate(), /environment branch and app commit/);
    f.build.sourceVersion = APP_SHA;
    f.build.orchestrationPlan.planId = randomUUID();
    await assert.rejects(f.gate(), /callback plan/);
    f.build.orchestrationPlan.planId = f.request.planId;
    f.build.definition.id = 999;
    await assert.rejects(f.gate(), /allowed pipeline/);
    f.build.definition.id = f.policy.ado.pipelineId;
    f.run.pipeline.id = 999;
    await assert.rejects(f.gate(), /registered pipeline id/);
  });
}

test('gate rejects absent, changed, repointed, and unreadable branch-head requests', async () => {
  const f = fixture();
  for (const head of [
    {},
    { ios: { ...f.ios, serial: 9 } },
    { ios: { ...f.ios, expectRuntime: 'b'.repeat(40) } },
    { ios: { ...f.ios, keyid: 'preview-ios-l2' } },
    {
      ios: {
        serial: 8,
        expectRuntime: RUNTIME_IOS,
        keyid: f.ios.keyid,
        operation: 'rollback-embedded',
      },
    },
    { ios: { ...f.ios, source: { ...f.ios.source, publishJobId: randomUUID() } } },
  ]) {
    f.state.head = head;
    await assert.rejects(f.gate(), /ios request was removed or changed/);
  }
  f.state.head = null;
  await assert.rejects(f.gate(), /HTTP 404/);
  f.state.head = { ios: f.ios };
  f.state.committed = { ios: f.ios, android: f.android };
  await assert.rejects(f.gate(), /android request was removed or changed/);
  f.state.committed = {};
  await assert.rejects(f.gate(), /no OTA platform/);
});

test('callback posts the result only to the Azure plan for the admitted check', async () => {
  const f = fixture();
  await postDecision(f.request, 'failed', async (input, init) => {
    assert.equal(
      String(input),
      `${f.request.planUrl}${f.request.projectId}/_apis/distributedtask/hubs/build/plans/${f.request.planId}/events?api-version=2.0-preview.1`,
    );
    assert.equal(init?.redirect, 'error');
    assert.deepEqual(JSON.parse(String(init?.body)), {
      name: 'TaskCompleted',
      taskId: f.request.taskInstanceId,
      jobId: f.request.jobId,
      result: 'failed',
    });
    return new Response(null, { status: 200 });
  });
});
