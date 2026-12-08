// @ts-check
import { isDeepStrictEqual } from 'node:util';

import { fetchJobArtifact } from './ado-evidence.mjs';
import { compareApprovalWithDescriptor, parseApproval } from './approval.mjs';
import { CONTAINERS, UUID_RE, approvalBlobName } from './contract.mjs';
import { parseDescriptor } from './descriptor.mjs';
import {
  PREPARE_STAGE,
  RELEASE_STAGE,
  readRunContext,
  verifyRunProvenance,
} from './provenance.mjs';
import { sha256Hex } from './signing.mjs';

/**
 * @param {import('./ado-evidence.mjs').AdoReader} ado
 * @param {string} buildId
 * @param {import('./provenance.mjs').TimelineRecord} stage
 * @param {{attempt: number, recordId: string, timelineId: string}} earlier
 */
async function historicalStage(ado, buildId, stage, earlier) {
  if (!UUID_RE.test(earlier.timelineId) || !UUID_RE.test(earlier.recordId)) return undefined;
  const { records = [] } =
    /** @type {{ records?: import('./provenance.mjs').TimelineRecord[] }} */ (
      await (
        await ado.get(`build/builds/${buildId}/timeline/${earlier.timelineId}?api-version=7.1`)
      ).json()
    );
  if (
    records.some(
      (record) =>
        record.id === earlier.recordId &&
        record.type === 'Stage' &&
        record.identifier === stage.identifier &&
        record.attempt === earlier.attempt,
    )
  ) {
    return records;
  }
}

/**
 * @param {import('./ado-evidence.mjs').AdoReader} ado
 * @param {string} buildId @param {string} prepareJobId
 * @param {import('./provenance.mjs').TimelineRecord[]} timeline
 */
async function sourcePrepareTimeline(ado, buildId, prepareJobId, timeline) {
  if (timeline.some((record) => record.id === prepareJobId)) return timeline;
  const stage = timeline.find(
    (record) => record.type === 'Stage' && record.identifier?.toLowerCase() === PREPARE_STAGE,
  );
  if (!stage) throw new Error('republish source has no ADO Prepare stage');
  for (const earlier of stage.previousAttempts ?? []) {
    const records = await historicalStage(ado, buildId, stage, earlier);
    if (records?.some((record) => record.id === prepareJobId)) return records;
  }
  throw new Error('republish source ADO Prepare job was not found');
}

/**
 * Resolve the stage snapshot, not the job attempt number: retrying only Sentry
 * advances the Release stage without creating another Publish attempt.
 * @param {import('./ado-evidence.mjs').AdoReader} ado
 * @param {string} buildId @param {number} attempt @param {string} publishJobId
 * @param {import('./provenance.mjs').TimelineRecord[]} timeline
 */
async function publishedRelease(ado, buildId, attempt, publishJobId, timeline) {
  const isRelease = (/** @type {import('./provenance.mjs').TimelineRecord} */ record) =>
    record.type === 'Stage' && record.identifier?.toLowerCase() === RELEASE_STAGE;
  const current = timeline.find(isRelease);
  if (!current) throw new Error('republish source has no ADO Release stage');
  let records = timeline;
  let stageId = current.id;
  if (current.attempt !== attempt) {
    const earlier = current.previousAttempts?.find((entry) => entry.attempt === attempt);
    const previous = earlier && (await historicalStage(ado, buildId, current, earlier));
    if (!earlier || !previous) {
      throw new Error('republish source ADO Release attempt was not found');
    }
    stageId = earlier.recordId;
    records = previous;
  }
  const job = records.find((record) => record.id === publishJobId);
  const parent = records.find((record) => record.id === job?.parentId);
  if (
    job?.type !== 'Job' ||
    job.state !== 'completed' ||
    job.result !== 'succeeded' ||
    parent?.type !== 'Phase' ||
    parent.identifier?.toLowerCase() !== 'release.publish' ||
    parent.parentId !== stageId
  ) {
    throw new Error('republish source is not a successful ADO Publish job of that Release attempt');
  }
  return records;
}

/**
 * An old Blob outcome is not proof: the storage publisher can overwrite it.
 * Bind the old approved bytes to the successful Publish job's ADO artifact instead.
 * @param {import('./ado-evidence.mjs').AdoReader} ado
 * @param {import('./provenance.mjs').AdoRun} run
 * @param {import('./descriptor.mjs').Descriptor} descriptor
 * @param {Pick<import('./blob.mjs').BlobClient, 'getBuffer'>} blob
 */
export async function verifyRepublish(ado, run, descriptor, blob) {
  const source = descriptor.republishOf;
  if (!source) return;
  if (
    String(run.templateParameters?.republishBuildId ?? '').trim() !== source.buildId ||
    String(run.templateParameters?.republishPrepareJobId ?? '').trim() !== source.prepareJobId ||
    String(run.templateParameters?.republishPublishJobId ?? '').trim() !== source.publishJobId
  )
    throw new Error('republish source does not match the run parameters');

  const { run: previousRun, timeline } = await readRunContext(ado, source.buildId);
  const journal = await fetchJobArtifact(ado, source.buildId, source.publishJobId, 'journal');
  const outcome = JSON.parse(journal.toString('utf8'));
  const attempt = outcome.releaseStageAttempt;
  if (
    outcome.status !== 'published' ||
    outcome.kind !== 'manifest' ||
    outcome.buildId !== source.buildId ||
    outcome.prepareJobId !== source.prepareJobId ||
    outcome.publishJobId !== source.publishJobId ||
    !Number.isSafeInteger(attempt) ||
    attempt < 1 ||
    outcome.descriptorSha256 !== source.descriptorSha256
  ) {
    throw new Error('republish source ADO outcome is not the selected published manifest');
  }
  const releaseTimeline = await publishedRelease(
    ado,
    source.buildId,
    attempt,
    source.publishJobId,
    timeline,
  );
  const approved = await blob.getBuffer(
    CONTAINERS.approvals,
    approvalBlobName(descriptor.environment, source.buildId, attempt),
  );
  if (!approved) throw new Error('republish source has no protected approval');
  const approval = parseApproval(JSON.parse(approved.body.toString('utf8')));
  if (
    approval.releaseStageAttempt !== attempt ||
    outcome.approvalSha256 !== sha256Hex(approved.body) ||
    approval.prepareJobId !== source.prepareJobId ||
    approval.descriptorSha256 !== source.descriptorSha256
  ) {
    throw new Error('republish source does not match the published approval');
  }
  const provenance = verifyRunProvenance({
    policy: ado.policy,
    approval,
    run: previousRun,
    timeline: await sourcePrepareTimeline(ado, source.buildId, source.prepareJobId, timeline),
    releaseTimeline,
    allowedToolsShas: null,
  });
  if (provenance.length) throw new Error(`republish source provenance: ${provenance.join('; ')}`);
  const bytes = await fetchJobArtifact(ado, source.buildId, source.prepareJobId, 'descriptor');
  const old = parseDescriptor(JSON.parse(bytes.toString('utf8')));
  const errors = compareApprovalWithDescriptor(approval, old, sha256Hex(bytes));
  if (errors.length) throw new Error(`republish source descriptor: ${errors.join('; ')}`);
  for (const field of /** @type {const} */ ([
    'environment',
    'platform',
    'channel',
    'runtimeVersion',
    'certificateSha256',
    'launchAsset',
    'assets',
    'expoClient',
  ])) {
    if (!isDeepStrictEqual(old[field], descriptor[field]))
      throw new Error(`republish differs from the published source: ${field}`);
  }
}
