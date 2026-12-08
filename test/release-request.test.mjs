// @ts-check
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { parseReleaseRequests } from '../lib/release-request.mjs';
import { selectRequests } from '../publisher/select-request.mjs';
import { RUNTIME_ANDROID, RUNTIME_IOS, tempDir } from './helpers.mjs';

const ios = {
  serial: 1,
  operation: 'publish',
  keyid: 'preview-ios-l1',
  expectRuntime: RUNTIME_IOS,
};
const android = {
  serial: 2,
  operation: 'rollback-embedded',
  keyid: 'preview-android-l1',
  expectRuntime: RUNTIME_ANDROID,
};
const source = {
  buildId: '42',
  prepareJobId: 'a'.repeat(8) + '-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  publishJobId: 'b'.repeat(8) + '-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
};

test('validate platform, operation, increasing serial inputs, runtime, key and republish evidence', () => {
  assert.deepEqual(parseReleaseRequests({}, 'staging'), {});
  assert.deepEqual(parseReleaseRequests({ ios, android }, 'staging'), { ios, android });
  const republish = { ...ios, operation: 'republish', source };
  assert.deepEqual(parseReleaseRequests({ ios: republish }, 'staging'), { ios: republish });
  for (const serial of [0, -1, 1.5, '2', Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => parseReleaseRequests({ ios: { ...ios, serial } }, 'staging'), /serial/);
  }
  assert.throws(() => parseReleaseRequests({ web: ios }, 'staging'), /invalid platform/);
  assert.throws(
    () => parseReleaseRequests({ ios: { ...ios, operation: 'invalid' } }, 'staging'),
    /operation must be/,
  );
  assert.throws(
    () => parseReleaseRequests({ ios: { ...ios, expectRuntime: 'latest' } }, 'staging'),
    /expectRuntime/,
  );
  assert.throws(() => parseReleaseRequests({ ios }, 'production'), /invalid keyid/);
  assert.throws(() => parseReleaseRequests({ android: ios }, 'staging'), /invalid keyid/);
  assert.throws(
    () => parseReleaseRequests({ ios: { ...ios, source } }, 'staging'),
    /expected fields/,
  );
  assert.throws(
    () =>
      parseReleaseRequests(
        { ios: { ...republish, source: { ...source, buildId: '42\n' } } },
        'staging',
      ),
    /invalid republish/,
  );
});

test('select only explicit platforms from the exact CI commit, including a multi-commit fast-forward', (t) => {
  const dir = tempDir();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (/** @type {string[]} */ ...args) =>
    execFileSync(
      'git',
      [
        '-C',
        dir,
        '-c',
        'user.name=OTA test',
        '-c',
        'user.email=test@example.com',
        '-c',
        'commit.gpgsign=false',
        ...args,
      ],
      { encoding: 'utf8' },
    ).trim();
  const put = (/** @type {string} */ name, /** @type {unknown} */ value) =>
    writeFileSync(join(dir, name), JSON.stringify(value));
  git('init', '-q', '-b', 'staging');
  mkdirSync(join(dir, 'ota-release'));
  put('ota-release/staging.json', {});
  put('ota-release/production.json', {});
  git('add', '.');
  git('commit', '-qm', 'Initialize requests');
  git('switch', '-qc', 'dev');
  put('ota-release/staging.json', { ios });
  const prod = { ...android, keyid: 'production-android-l1' };
  put('ota-release/production.json', { android: prod });
  git('commit', '-qam', 'Request release');
  git('commit', '--allow-empty', '-qm', 'Later commit in same promotion');
  git('switch', '-q', 'staging');
  git('merge', '-q', '--ff-only', 'dev');
  const sourceVersion = git('rev-parse', 'HEAD');
  // Neither an unstaged request nor the other environment's file can affect selection.
  put('ota-release/staging.json', { android });
  const env = {
    BUILD_SOURCEBRANCH: 'refs/heads/staging',
    BUILD_SOURCEVERSION: sourceVersion,
    BUILD_REASON: 'IndividualCI',
  };
  assert.deepEqual(selectRequests(dir, env), { environment: 'staging', requests: { ios } });
  assert.deepEqual(selectRequests(dir, { ...env, BUILD_SOURCEBRANCH: 'refs/heads/main' }), {
    environment: 'production',
    requests: { android: prod },
  });
  assert.throws(
    () => selectRequests(dir, { ...env, BUILD_SOURCEVERSION: '0'.repeat(40) }),
    /Build.SourceVersion/,
  );
  assert.throws(
    () => selectRequests(dir, { ...env, BUILD_SOURCEBRANCH: 'refs/heads/dev' }),
    /not allowed/,
  );
  assert.throws(
    () => selectRequests(dir, { ...env, BUILD_SOURCEBRANCH: 'refs/tags/staging' }),
    /not allowed/,
  );
  assert.throws(() => selectRequests(dir, { ...env, BUILD_REASON: 'Manual' }), /CI push/);
});
