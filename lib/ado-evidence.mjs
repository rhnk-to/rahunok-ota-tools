// @ts-check
import { UUID_RE } from './contract.mjs';
import { sha256Hex } from './signing.mjs';
import { unzipSync } from './zip.mjs';

const MAX_DESCRIPTOR = 4 * 1024 * 1024;
/** @typedef {ReturnType<typeof adoReader>} AdoReader */

/** @param {import('./provenance.mjs').AdoPolicy} policy @param {string} token @param {typeof fetch} fetchImpl */
export function adoReader(policy, token, fetchImpl) {
  if (!/^https:\/\/dev\.azure\.com\/[A-Za-z0-9-]+\/$/.test(policy.organizationUrl)) {
    throw new Error('organizationUrl must be https://dev.azure.com/<org>/');
  }
  const base = `${policy.organizationUrl}${encodeURIComponent(policy.project)}/_apis/`;
  /** @param {string} path @param {string} [accept] */
  const get = async (path, accept = 'application/json') => {
    const response = await fetchImpl(base + path, {
      headers: { authorization: `Bearer ${token}`, accept },
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) throw new Error(`ADO ${path.split('?')[0]}: HTTP ${response.status}`);
    return response;
  };
  return { get, fetchImpl, policy };
}

/** @param {Response} response @param {number} maximum */
async function readBytes(response, maximum) {
  const stream = response.body;
  if (!stream) throw new Error('ADO response has no body');
  let length = 0;
  const chunks = [];
  for await (const chunk of stream) {
    length += chunk.byteLength;
    if (length > maximum) throw new Error('ADO response exceeds the size limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

/** @param {AdoReader} ado @param {import('./provenance.mjs').AdoRun} run @param {string} appSha */
export async function verifyCaller(ado, run, appSha) {
  const { githubConnectionId, callerSha256, appRepository } = ado.policy;
  if (!UUID_RE.test(githubConnectionId) || !/^[0-9a-f]{64}$/.test(callerSha256)) {
    throw new Error('the owner has not configured the app pipeline caller pin');
  }
  const revision = run.pipeline?.revision;
  if (
    run.pipeline?.id !== ado.policy.pipelineId ||
    !revision ||
    !Number.isSafeInteger(revision) ||
    revision < 1
  ) {
    throw new Error('ADO run has no matching pipeline definition revision');
  }
  const definition =
    /** @type {{ id?: number, revision?: number, process?: { yamlFilename?: string } }} */ (
      await (
        await ado.get(
          `build/definitions/${ado.policy.pipelineId}?revision=${revision}&api-version=7.1`,
        )
      ).json()
    );
  const path = '/azure-pipelines/ota-signed.yml';
  if (
    definition.id !== ado.policy.pipelineId ||
    definition.revision !== revision ||
    definition.process?.yamlFilename?.replace(/^\/?/, '/') !== path
  ) {
    throw new Error('ADO pipeline definition revision does not use the approved caller path');
  }
  const query = new URLSearchParams({
    serviceEndpointId: githubConnectionId,
    repository: appRepository,
    commitOrBranch: appSha,
    path,
    'api-version': '7.1',
  });
  const yaml = await readBytes(
    await ado.get(`sourceProviders/GitHub/filecontents?${query}`, 'text/plain'),
    32768,
  );
  if (sha256Hex(yaml) !== callerSha256)
    throw new Error('app pipeline caller does not match the approved YAML');
}

/** @param {AdoReader} ado @param {string} buildId @param {string} jobId @param {'descriptor'|'journal'} kind */
export async function fetchJobArtifact(ado, buildId, jobId, kind) {
  if (!/^\d{1,12}$/.test(buildId) || !UUID_RE.test(jobId))
    throw new Error('invalid ADO artifact identity');
  const fileName = kind === 'descriptor' ? 'descriptor.json' : 'outcome.json';
  const artifactName = `ota-${kind}-${jobId}`;
  const metadata = /** @type {{ name?: string, source?: string }} */ (
    await (
      await ado.get(
        `build/builds/${buildId}/artifacts?artifactName=${artifactName}&api-version=7.1`,
      )
    ).json()
  );
  if (metadata.name !== artifactName || metadata.source !== jobId) {
    throw new Error(`ADO ${kind} artifact producer does not match the expected job`);
  }
  const query = new URLSearchParams({
    artifactName,
    $expand: 'signedContent',
    'api-version': '7.1',
  });
  const artifact = /** @type {{ name?: string, signedContent?: { url?: string } }} */ (
    await (
      await ado.get(`pipelines/${ado.policy.pipelineId}/runs/${buildId}/artifacts?${query}`)
    ).json()
  );
  if (artifact.name !== artifactName) throw new Error(`ADO ${kind} artifact name mismatch`);
  const url = new URL(artifact.signedContent?.url ?? '');
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.port ||
    !/^(dev\.azure\.com|[\w.-]+\.(visualstudio\.com|vsassets\.io|blob\.core\.windows\.net))$/.test(
      url.hostname,
    )
  )
    throw new Error('unexpected ADO artifact download host');
  // The signed URL has its own credentials; never send the check token or log the URL.
  let response;
  try {
    response = await ado.fetchImpl(url, { signal: AbortSignal.timeout(20_000) });
  } catch {
    throw new Error('ADO descriptor artifact download failed');
  }
  if (!response.ok) throw new Error(`ADO descriptor artifact HTTP ${response.status}`);
  const zip = await readBytes(response, MAX_DESCRIPTOR);
  const files = unzipSync(zip, {
    filter: ({ name, originalSize }) => {
      if (name !== fileName && name !== `${artifactName}/${fileName}`) return false;
      if (!originalSize || originalSize > MAX_DESCRIPTOR)
        throw new Error('ADO descriptor exceeds the size limit');
      return true;
    },
  });
  const entries = Object.values(files);
  if (entries.length !== 1) throw new Error(`ADO artifact must contain one ${fileName}`);
  return Buffer.from(entries[0].buffer, entries[0].byteOffset, entries[0].byteLength);
}

/**
 * @typedef {{ id?: number, definition?: { id?: number }, orchestrationPlan?: { planId?: string }, requestedFor?: { id?: string } }} BuildEvidence
 * @typedef {{ id: string, status?: string, checkConfigurationRef?: { id?: number, resource?: { id?: string, type?: string } } }} CheckRun
 * @typedef {{ id?: string, checkRuns?: CheckRun[] }} CheckSuite
 * @typedef {{ id?: string, status?: string, steps?: { status?: string, actualApprover?: { id?: string }, comment?: string }[] }} Decision
 */

/**
 * The build timeline identifies the current Release checkpoint and its approvals.
 * The check suite binds those same approval IDs to the protected resource IDs.
 * The Build binds the callback plan to the run; checkpoint ancestry binds the
 * suite to that run and attempt without relying on undocumented context keys.
 * @param {AdoReader} ado
 * @param {import('./approval.mjs').Approval} approval
 * @param {import('./provenance.mjs').TimelineRecord[]} timeline
 * @param {string} planId
 */
export async function verifyManualApprovals(ado, approval, timeline, planId) {
  if (!UUID_RE.test(planId)) throw new Error('invalid Release plan ID');
  const [buildBody, suiteBody] = await Promise.all([
    ado.get(`build/builds/${approval.buildId}?api-version=7.1`).then((r) => r.json()),
    ado
      .get(
        `pipelines/checks/runs/${approval.checkSuiteId}?$expand=resources&api-version=7.1-preview.1`,
      )
      .then((r) => r.json()),
  ]);
  const build = /** @type {BuildEvidence} */ (buildBody);
  const suite = /** @type {CheckSuite} */ (suiteBody);
  const initiator = build.requestedFor?.id;
  const release = timeline.find(
    (r) => r.type === 'Stage' && r.identifier?.toLowerCase() === 'release',
  );
  const checkpoint = timeline.filter(
    (r) =>
      r.parentId === release?.id &&
      r.type === 'Checkpoint' &&
      r.attempt === approval.releaseStageAttempt,
  );
  if (
    build.definition?.id !== ado.policy.pipelineId ||
    String(build.id) !== approval.buildId ||
    build.orchestrationPlan?.planId !== planId ||
    !initiator ||
    suite.id !== approval.checkSuiteId ||
    checkpoint.length !== 1
  )
    throw new Error('ADO check suite does not belong to this Release plan and attempt');

  const protectedResources = ado.policy.approvalChecks;
  if (
    protectedResources.length !== 2 ||
    new Set(protectedResources.map((check) => check.resourceId)).size !== 2
  )
    throw new Error('protected ADO service connection checks are not configured');
  for (const { resourceId, checkId } of protectedResources) {
    const checks = suite.checkRuns?.filter(
      (check) =>
        check.checkConfigurationRef?.id === checkId &&
        check.checkConfigurationRef?.resource?.type?.toLowerCase() === 'endpoint' &&
        check.checkConfigurationRef.resource.id === resourceId,
    );
    const check = checks?.[0];
    if (checks?.length !== 1 || check?.status !== 'approved' || !UUID_RE.test(check.id)) {
      throw new Error('ADO resource approval is missing, bypassed or not approved');
    }
    const record = timeline.find(
      (r) =>
        r.id === check.id && r.parentId === checkpoint[0].id && r.type === 'Checkpoint.Approval',
    );
    if (record?.state !== 'completed' || record.result !== 'succeeded') {
      throw new Error('ADO approval is not a successful checkpoint of the current Release attempt');
    }
    const decision = /** @type {Decision} */ (
      await (await ado.get(`pipelines/approvals/${check.id}?$expand=steps&api-version=7.1`)).json()
    );
    if (
      decision.id !== check.id ||
      decision.status !== 'approved' ||
      !decision.steps?.some(
        (step) =>
          step.status === 'approved' &&
          step.actualApprover?.id === approval.approvedBy &&
          ado.policy.approverIds.includes(approval.approvedBy) &&
          step.actualApprover.id !== initiator &&
          step.comment?.trim() === `descriptor-sha256=${approval.descriptorSha256}`,
      )
    )
      throw new Error('ADO approval has no matching digest and authorized independent approver');
  }
}
