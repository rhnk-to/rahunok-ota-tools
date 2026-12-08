// @ts-check
// Prepare: из локального `expo export` (или проверенного артефакта прошлого прогона для
// republish) собрать два артефакта текущей попытки — payload и дескриптор. Без секретов,
// без доступа к Blob и Key Vault. Digest дескриптора печатается в summary для апрува.
//
//   publish:  --operation publish --export-dir <dir> --expo-config <public.json> --certificate <crt>
//   rollback: --operation rollback-embedded --certificate <crt>
//   republish: --source-descriptor <json> --source-payload <dir> --source-build-id <id> --source-publish-job-id <id>
// Общие: --environment, --platform, --runtime, --out <dir>. Источник — из переменных ADO.

import { X509Certificate } from 'node:crypto';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';

import {
  ASSET_CONTENT_TYPES,
  ENVIRONMENTS,
  LAUNCH_ASSET_CONTENT_TYPE,
  OPERATIONS,
  isPlatform,
} from '../lib/contract.mjs';
import { DESCRIPTOR_SCHEMA, parseDescriptor } from '../lib/descriptor.mjs';
import { certificateSha256, md5Hex, sha256Base64Url, sha256Hex } from '../lib/signing.mjs';
import { Refusal, environmentArg, requiredEnv, runCli } from './cli.mjs';

/**
 * @param {string} root
 * @param {string} relative
 */
async function describeFile(root, relative) {
  const path = resolve(root, relative);
  if (!path.startsWith(resolve(root) + sep)) throw new Refusal(`path escapes export: ${relative}`);
  const bytes = await readFile(path);
  return { path: relative, sha256: sha256Base64Url(bytes), md5: md5Hex(bytes), size: bytes.length };
}

/**
 * @param {{
 *   environment: import('../lib/contract.mjs').EnvironmentName,
 *   platform: import('../lib/contract.mjs').Platform,
 *   operation: import('../lib/contract.mjs').Operation,
 *   runtimeVersion: string,
 *   certificatePath: string,
 *   outDir: string,
 *   exportDir?: string,
 *   expoConfigPath?: string,
 *   source?: { descriptorPath: string, payloadDir: string, buildId: string, publishJobId: string },
 *   env?: NodeJS.ProcessEnv,
 * }} input
 */
export async function prepareDescriptor({
  environment,
  platform,
  operation,
  runtimeVersion,
  certificatePath,
  outDir,
  exportDir,
  expoConfigPath,
  source,
  env = process.env,
}) {
  const certificate = new X509Certificate(await readFile(certificatePath));
  const base = {
    schema: DESCRIPTOR_SCHEMA,
    operation,
    environment,
    channel: ENVIRONMENTS[environment].channel,
    runtimeVersion,
    platform,
    certificateSha256: certificateSha256(certificate),
    source: {
      repository: requiredEnv('BUILD_REPOSITORY_NAME', env),
      ref: requiredEnv('BUILD_SOURCEBRANCH', env),
      sha: requiredEnv('BUILD_SOURCEVERSION', env),
      buildId: requiredEnv('BUILD_BUILDID', env),
      prepareJobId: requiredEnv('SYSTEM_JOBID', env),
    },
  };
  const payloadDir = join(outDir, 'payload');
  /** @type {Record<string, unknown>} */
  let descriptor;

  if (operation === 'rollback-embedded') {
    descriptor = { ...base, republishOf: null, expoClient: null, launchAsset: null, assets: [] };
  } else if (operation === 'publish') {
    if (!exportDir || !expoConfigPath)
      throw new Refusal('publish needs --export-dir and --expo-config');
    const metadata = JSON.parse(await readFile(join(exportDir, 'metadata.json'), 'utf8'));
    const assetmap = JSON.parse(await readFile(join(exportDir, 'assetmap.json'), 'utf8'));
    const platformMeta = metadata?.fileMetadata?.[platform];
    if (!platformMeta?.bundle) throw new Refusal(`metadata.json has no ${platform} bundle`);
    // Ключ ассета в экспорте — md5 файла; он же должен быть в assetmap (Metro asset keys).
    /** @type {Set<string>} */
    const known = new Set();
    for (const entry of Object.values(assetmap)) {
      for (const hash of /** @type {{ fileHashes?: string[] }} */ (entry).fileHashes ?? [])
        known.add(hash);
    }
    const launch = await describeFile(exportDir, platformMeta.bundle);
    const assets = [];
    for (const asset of /** @type {{ path: string, ext: string }[]} */ (
      platformMeta.assets ?? []
    )) {
      const contentType = ASSET_CONTENT_TYPES[asset.ext];
      if (!contentType) throw new Refusal(`unsupported asset extension: ${asset.ext}`);
      const file = await describeFile(exportDir, asset.path);
      if (asset.path !== `assets/${file.md5}`)
        throw new Refusal(`asset name is not its md5: ${asset.path}`);
      if (!known.has(file.md5))
        throw new Refusal(`asset ${asset.path} is missing in assetmap.json`);
      assets.push({ ...file, ext: asset.ext, contentType });
    }
    const expoClient = JSON.parse(await readFile(expoConfigPath, 'utf8'));
    descriptor = {
      ...base,
      republishOf: null,
      expoClient,
      launchAsset: { ...launch, contentType: LAUNCH_ASSET_CONTENT_TYPE },
      assets,
    };
    for (const file of [launch, ...assets]) {
      await mkdir(dirname(join(payloadDir, file.path)), { recursive: true });
      await copyFile(join(exportDir, file.path), join(payloadDir, file.path));
    }
  } else {
    if (!source?.descriptorPath || !source.payloadDir || !source.buildId || !source.publishJobId)
      throw new Refusal(
        'republish needs --source-descriptor, --source-payload, --source-build-id and --source-publish-job-id',
      );
    const sourceBytes = await readFile(source.descriptorPath);
    const previous = parseDescriptor(JSON.parse(sourceBytes.toString('utf8')));
    if (previous.source.buildId !== source.buildId)
      throw new Refusal('source descriptor is from another run');
    if (previous.operation === 'rollback-embedded')
      throw new Refusal('cannot republish a rollback');
    if (
      previous.environment !== environment ||
      previous.platform !== platform ||
      previous.runtimeVersion !== runtimeVersion
    ) {
      throw new Refusal('source release is for another triple');
    }
    if (previous.certificateSha256 !== base.certificateSha256) {
      throw new Refusal('source release was exported with another certificate');
    }
    const files = [
      /** @type {import('../lib/descriptor.mjs').FileEntry} */ (previous.launchAsset),
      ...previous.assets,
    ];
    for (const file of files) {
      const actual = await describeFile(source.payloadDir, file.path);
      if (actual.sha256 !== file.sha256 || actual.md5 !== file.md5 || actual.size !== file.size) {
        throw new Refusal(`source payload differs from its descriptor: ${file.path}`);
      }
      await mkdir(dirname(join(payloadDir, file.path)), { recursive: true });
      await copyFile(join(source.payloadDir, file.path), join(payloadDir, file.path));
    }
    descriptor = {
      ...base,
      republishOf: {
        buildId: source.buildId,
        prepareJobId: previous.source.prepareJobId,
        publishJobId: source.publishJobId,
        descriptorSha256: sha256Hex(sourceBytes),
      },
      expoClient: previous.expoClient,
      launchAsset: previous.launchAsset,
      assets: previous.assets,
    };
  }

  parseDescriptor(descriptor);
  const bytes = Buffer.from(`${JSON.stringify(descriptor, null, 2)}\n`);
  await mkdir(outDir, { recursive: true });
  await writeFile(join(outDir, 'descriptor.json'), bytes, { flag: 'wx' });
  return { sha256: sha256Hex(bytes), descriptor };
}

async function main() {
  const { values } = parseArgs({
    options: {
      environment: { type: 'string' },
      platform: { type: 'string' },
      operation: { type: 'string' },
      runtime: { type: 'string' },
      certificate: { type: 'string' },
      out: { type: 'string' },
      'export-dir': { type: 'string' },
      'expo-config': { type: 'string' },
      'source-descriptor': { type: 'string' },
      'source-payload': { type: 'string' },
      'source-build-id': { type: 'string' },
      'source-publish-job-id': { type: 'string' },
      summary: { type: 'string' },
    },
    strict: true,
  });
  const environment = environmentArg(values.environment);
  if (!isPlatform(values.platform)) throw new Refusal('--platform must be ios or android');
  const operation = /** @type {import('../lib/contract.mjs').Operation} */ (values.operation);
  if (!OPERATIONS.includes(operation))
    throw new Refusal(`--operation must be one of ${OPERATIONS.join(', ')}`);
  if (!values.runtime || !values.certificate || !values.out) {
    throw new Refusal('--runtime, --certificate and --out are required');
  }
  const { sha256, descriptor } = await prepareDescriptor({
    environment,
    platform: values.platform,
    operation,
    runtimeVersion: values.runtime,
    certificatePath: values.certificate,
    outDir: values.out,
    exportDir: values['export-dir'],
    expoConfigPath: values['expo-config'],
    source:
      operation === 'republish'
        ? {
            descriptorPath: values['source-descriptor'] ?? '',
            payloadDir: values['source-payload'] ?? '',
            buildId: values['source-build-id'] ?? '',
            publishJobId: values['source-publish-job-id'] ?? '',
          }
        : undefined,
  });
  const d = /** @type {import('../lib/descriptor.mjs').Descriptor} */ (descriptor);
  const lines = [
    '### OTA: подтвердите эту попытку Prepare',
    '',
    `| Поле | Значение |`,
    `| --- | --- |`,
    `| Операция | \`${d.operation}\` |`,
    `| Тройка | \`${d.channel}\` / \`${d.runtimeVersion}\` / \`${d.platform}\` |`,
    `| Run ID | \`${d.source.buildId}\` |`,
    `| Prepare (System.JobId) | \`${d.source.prepareJobId}\` |`,
    `| Ref / SHA | \`${d.source.ref}\` / \`${d.source.sha}\` |`,
    `| SHA-256 дескриптора | \`${sha256}\` |`,
    `| Файлов | ${d.launchAsset ? 1 + d.assets.length : 0} |`,
  ];
  if (d.republishOf)
    lines.push(
      `| Republish из | run \`${d.republishOf.buildId}\`, Publish \`${d.republishOf.publishJobId}\`, дескриптор \`${d.republishOf.descriptorSha256}\` |`,
    );
  console.log(lines.join('\n'));
  if (values.summary) {
    await writeFile(values.summary, `${lines.join('\n')}\n`);
    console.log(`##vso[task.uploadsummary]${values.summary}`);
  }
}

runCli(import.meta.url, main);
