// @ts-check
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { test } from 'node:test';

import { APP_SHA, RUNTIME_IOS, expoClient, makeExport, makeKeyPair, tempDir } from './helpers.mjs';

test('publisher CLIs run through a symlink with sibling checkouts and no tools install', (t) => {
  const dir = tempDir();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const physicalTools = join(dir, 'tools');
  const tools = join(dir, 'tools-link');
  const app = join(dir, 'app');
  mkdirSync(app);
  for (const path of ['publisher', 'lib']) {
    cpSync(new URL(`../${path}/`, import.meta.url), join(physicalTools, path), { recursive: true });
  }
  symlinkSync(physicalTools, tools, 'dir');

  const keyid = 'preview-ios-l1';
  const { certPath } = makeKeyPair(app, keyid);
  const exportDir = join(app, 'dist');
  const expoConfig = join(app, 'expo-config.json');
  const { bundle, bundlePath } = makeExport(exportDir, 'ios');
  writeFileSync(expoConfig, JSON.stringify(expoClient(keyid)));
  const cli = join(tools, 'publisher/prepare-descriptor.mjs');
  const env = {
    BUILD_REPOSITORY_NAME: 'rhnk-to/rahunok-rn',
    BUILD_SOURCEBRANCH: 'refs/heads/staging',
    BUILD_SOURCEVERSION: APP_SHA,
  };
  /** @param {string} operation @param {string} buildId @param {string[]} args */
  function prepare(operation, buildId, args) {
    const out = join(app, operation);
    execFileSync(
      process.execPath,
      [
        cli,
        '--environment',
        'staging',
        '--platform',
        'ios',
        '--runtime',
        RUNTIME_IOS,
        '--certificate',
        certPath,
        '--operation',
        operation,
        '--out',
        out,
        ...args,
      ],
      { cwd: app, env: { ...env, BUILD_BUILDID: buildId, SYSTEM_JOBID: randomUUID() } },
    );
    const descriptorPath = join(out, 'descriptor.json');
    return {
      descriptorPath,
      payload: join(out, 'payload'),
      descriptor: JSON.parse(readFileSync(descriptorPath, 'utf8')),
    };
  }
  const publish = prepare('publish', '100', [
    '--export-dir',
    exportDir,
    '--expo-config',
    expoConfig,
  ]);
  assert.deepEqual(readFileSync(join(publish.payload, bundlePath)), bundle);
  const rollback = prepare('rollback-embedded', '101', []);
  assert.equal(rollback.descriptor.launchAsset, null);
  const publishJobId = randomUUID();
  const republish = prepare('republish', '102', [
    '--source-descriptor',
    publish.descriptorPath,
    '--source-payload',
    publish.payload,
    '--source-build-id',
    '100',
    '--source-publish-job-id',
    publishJobId,
  ]);
  assert.equal(republish.descriptor.republishOf.publishJobId, publishJobId);
  assert.deepEqual(readFileSync(join(republish.payload, bundlePath)), bundle);

  const entry = execFileSync(
    process.execPath,
    [
      join(tools, 'publisher/registry-entry.mjs'),
      '--environment',
      'staging',
      '--platform',
      'ios',
      '--runtime',
      RUNTIME_IOS,
      '--keyid',
      keyid,
      '--certificate',
      certPath,
      '--vault-key-id',
      `https://rhnk-kv-ota-stg.vault.azure.net/keys/${keyid}/${'a'.repeat(32)}`,
      '--native-artifact',
      'test iOS build',
    ],
    { cwd: app, env },
  );
  assert.equal(JSON.parse(entry.toString()).keyid, keyid);

  for (const command of ['approve', 'sign', 'publish']) {
    const result = spawnSync(process.execPath, [join(tools, `publisher/${command}.mjs`)], {
      cwd: app,
      env,
      encoding: 'utf8',
    });
    assert.equal(result.status, 1, command);
    assert.match(result.stderr, /--environment must be staging or production/, command);
  }
});

test('publisher CLI can be imported from node -e with a positional argument', (t) => {
  const cwd = tempDir();
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const cli = new URL('../publisher/prepare-descriptor.mjs', import.meta.url);
  const output = execFileSync(
    process.execPath,
    ['--input-type=module', '-e', `await import(${JSON.stringify(cli.href)});`, '12345'],
    { cwd },
  );
  assert.equal(output.toString(), '');
});

test('modified vendored ZIP code is refused before it executes', (t) => {
  const dir = tempDir();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  cpSync(new URL('../lib/', import.meta.url), dir, { recursive: true });
  writeFileSync(join(dir, 'vendor/fflate-0.8.2.min.cjs'), 'throw new Error("executed");');
  assert.throws(
    () => execFileSync(process.execPath, [join(dir, 'zip.mjs')], { stdio: 'pipe' }),
    /Vendored fflate SHA-256 mismatch/,
  );
});
