// @ts-check
// Подтверждение владельца (BuildContext; второй — DMYTRYSHEN) для одной попытки Release.
// Запускается владельцем на своей машине под своим `az login`: читает прогон ADO, сверяет
// дескриптор (скачанный из артефакта этого прогона) и пишет неизменяемую запись approvals.
//
//   node publisher/approve.mjs --environment staging --registry registry/registry.json \
//     --build-id 1234 --release-attempt 1 --descriptor ./ota-descriptor.json \
//     --tools-sha <40 hex> --approved-by <ADO identity ID> --check-suite-id <GUID> [--upload]
// Без --upload только печатает запись и проверки.

import { parseArgs } from 'node:util';

import { adoReader, fetchJobArtifact, verifyCaller } from '../lib/ado-evidence.mjs';
import { APPROVAL_SCHEMA, compareApprovalWithDescriptor, parseApproval } from '../lib/approval.mjs';
import { BlobClient } from '../lib/blob.mjs';
import { CONTAINERS, approvalBlobName } from '../lib/contract.mjs';
import { fetchRunContext, verifyRunProvenance } from '../lib/provenance.mjs';
import { loadRegistry } from '../lib/registry.mjs';
import { STORAGE_RESOURCE, azCliToken } from '../lib/tokens.mjs';
import { Refusal, environmentArg, runCli } from './cli.mjs';
import { readDescriptor } from './common.mjs';

/** Ресурс Azure DevOps для Entra-токена. */
const ADO_RESOURCE = '499b84ac-1321-427f-aa17-267ca6975798';

async function main() {
  const { values } = parseArgs({
    options: {
      environment: { type: 'string' },
      registry: { type: 'string' },
      'build-id': { type: 'string' },
      'release-attempt': { type: 'string' },
      'check-suite-id': { type: 'string' },
      descriptor: { type: 'string' },
      'tools-sha': { type: 'string' },
      'approved-by': { type: 'string' },
      upload: { type: 'boolean', default: false },
    },
    strict: true,
  });
  const environment = environmentArg(values.environment);
  const buildId = values['build-id'] ?? '';
  const releaseStageAttempt = Number(values['release-attempt']);
  if (
    !values.registry ||
    !values.descriptor ||
    !values['tools-sha'] ||
    !values['approved-by'] ||
    !values['check-suite-id']
  ) {
    throw new Refusal(
      '--registry, --descriptor, --tools-sha, --approved-by and --check-suite-id are required',
    );
  }
  const registry = await loadRegistry(values.registry);
  const config = registry.environments[environment];
  const { bytes, descriptor, sha256 } = await readDescriptor(values.descriptor);

  const approval = parseApproval({
    schema: APPROVAL_SCHEMA,
    environment,
    buildId,
    checkSuiteId: values['check-suite-id'],
    releaseStageAttempt,
    appRef: descriptor.source.ref,
    appSha: descriptor.source.sha,
    toolsSha: values['tools-sha'],
    prepareJobId: descriptor.source.prepareJobId,
    channel: descriptor.channel,
    runtimeVersion: descriptor.runtimeVersion,
    platform: descriptor.platform,
    operation: descriptor.operation,
    descriptorSha256: sha256,
    approvedBy: values['approved-by'],
    approvedAt: new Date().toISOString(),
  });
  const errors = compareApprovalWithDescriptor(approval, descriptor, sha256);
  const token = await azCliToken(ADO_RESOURCE)();
  const { run, timeline } = await fetchRunContext({
    policy: config.ado,
    buildId,
    token,
  });
  errors.push(
    ...verifyRunProvenance({ policy: config.ado, approval, run, timeline, allowedToolsShas: null }),
  );
  // В момент подтверждения Prepare завершён, Release ждёт checks.
  console.log(JSON.stringify(approval, null, 2));
  console.log(`descriptor sha256: ${sha256}`);
  if (errors.length) throw new Refusal('run does not match; nothing approved', errors);
  const reader = adoReader(config.ado, token, fetch);
  await verifyCaller(reader, run, approval.appSha);
  const artifact = await fetchJobArtifact(reader, buildId, approval.prepareJobId, 'descriptor');
  if (!artifact.equals(bytes))
    throw new Refusal('ADO descriptor differs from the local copy; nothing approved');
  if (!values.upload) {
    console.log('checks passed; re-run with --upload to record the approval');
    return;
  }
  const blob = new BlobClient({
    accountUrl: config.storageAccountUrl,
    getToken: azCliToken(STORAGE_RESOURCE),
  });
  const name = approvalBlobName(environment, buildId, releaseStageAttempt);
  await blob.put(
    CONTAINERS.approvals,
    name,
    Buffer.from(`${JSON.stringify(approval, null, 2)}\n`),
    { contentType: 'application/json', ifNoneMatch: '*' },
  );
  console.log(`approval recorded: ${CONTAINERS.approvals}/${name}`);
}

runCli(import.meta.url, main);
