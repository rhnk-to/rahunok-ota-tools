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
      headers: { authorization: `Bearer ${token}`, accept, 'cache-control': 'no-cache' },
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

/** @param {AdoReader} ado @param {import('./provenance.mjs').AdoRun} run @param {string} appSha @param {import('./contract.mjs').EnvironmentName} environment */
export async function verifyCaller(ado, run, appSha, environment) {
  const { githubConnectionId, callerSha256 } = ado.policy;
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
  const path =
    environment === 'staging'
      ? '/azure-pipelines/ota-signed.yml'
      : '/azure-pipelines/ota-signed-production.yml';
  if (
    definition.id !== ado.policy.pipelineId ||
    definition.revision !== revision ||
    definition.process?.yamlFilename?.replace(/^\/?/, '/') !== path
  ) {
    throw new Error('ADO pipeline definition revision does not use the approved caller path');
  }
  if (sha256Hex(await fetchAppFile(ado, appSha, path)) !== callerSha256)
    throw new Error('app pipeline caller does not match the reviewed YAML');
}

/** @param {AdoReader} ado @param {string} appSha @param {string} path */
export async function fetchAppFile(ado, appSha, path) {
  const query = new URLSearchParams({
    serviceEndpointId: ado.policy.githubConnectionId,
    repository: ado.policy.appRepository,
    commitOrBranch: appSha,
    path,
    'api-version': '7.1',
  });
  return readBytes(
    await ado.get(`sourceProviders/GitHub/filecontents?${query}`, 'text/plain'),
    32768,
  );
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
