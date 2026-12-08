// @ts-check
import { isDeepStrictEqual } from 'node:util';

import { fetchJobArtifact } from './ado-evidence.mjs';
import { UUID_RE } from './contract.mjs';
import { parseDescriptor } from './descriptor.mjs';
import {
  PREPARE_STAGE,
  RELEASE_STAGE,
  readRunContext,
  verifyRun,
  verifySuccessfulJob,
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
 * @param {string} buildId @param {number} attempt
 * @param {import('./provenance.mjs').TimelineRecord[]} timeline
 */
async function releaseTimeline(ado, buildId, attempt, timeline) {
  const current = timeline.find(
    (r) => r.type === 'Stage' && r.identifier?.toLowerCase() === RELEASE_STAGE,
  );
  if (!current) throw new Error('republish source has no ADO Release stage');
  if (current.attempt === attempt) return timeline;
  const earlier = current.previousAttempts?.find((entry) => entry.attempt === attempt);
  const previous = earlier && (await historicalStage(ado, buildId, current, earlier));
  if (!previous) throw new Error('republish source ADO Release attempt was not found');
  return previous;
}

/**
 * An old Blob outcome is not proof: the storage publisher can overwrite it.
 * Bind the bytes to the successful Publish job's ADO artifact instead.
 * @param {import('./ado-evidence.mjs').AdoReader} ado
 * @param {import('./descriptor.mjs').Descriptor} descriptor
 */
export async function verifyRepublish(ado, descriptor) {
  const source = descriptor.republishOf;
  if (!source) return;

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
  const { appSha, appRef, toolsSha } = verifyRun(
    ado.policy,
    previousRun,
    descriptor.environment,
    source.buildId,
  );
  // Pre-cutover runs used unsuffixed job names and had no request serial.
  const legacy = outcome.requestSerial === undefined;
  const suffix = legacy ? '' : `_${descriptor.platform}`;
  verifySuccessfulJob(
    await releaseTimeline(ado, source.buildId, attempt, timeline),
    source.publishJobId,
    RELEASE_STAGE,
    [`release.publish${suffix}`],
    attempt,
  );
  verifySuccessfulJob(
    await sourcePrepareTimeline(ado, source.buildId, source.prepareJobId, timeline),
    source.prepareJobId,
    PREPARE_STAGE,
    [`prepare.prepare${suffix}`],
  );
  const bytes = await fetchJobArtifact(ado, source.buildId, source.prepareJobId, 'descriptor');
  const old = parseDescriptor(JSON.parse(bytes.toString('utf8')));
  if (
    sha256Hex(bytes) !== source.descriptorSha256 ||
    old.source.buildId !== source.buildId ||
    old.source.prepareJobId !== source.prepareJobId ||
    old.source.sha !== appSha ||
    old.source.ref !== appRef ||
    old.source.repository.toLowerCase() !== ado.policy.appRepository.toLowerCase() ||
    outcome.appSha !== appSha ||
    outcome.appRef !== appRef ||
    outcome.toolsSha !== toolsSha ||
    outcome.environment !== old.environment ||
    outcome.channel !== old.channel ||
    outcome.platform !== old.platform ||
    outcome.runtimeVersion !== old.runtimeVersion ||
    outcome.operation !== old.operation
  ) {
    throw new Error('republish source descriptor does not match the published ADO evidence');
  }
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
