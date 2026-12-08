import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { APP_SHA, tempDir } from './helpers.mjs';

const template = readFileSync(new URL('../ado/ota-release.yml', import.meta.url), 'utf8');
const allowlisted = {
  HOME: '/nonexistent',
  AZURE_CONFIG_DIR: '/tmp/test-azure-config',
  BUILD_BUILDID: '5',
  BUILD_REASON: 'IndividualCI',
  BUILD_SOURCEBRANCH: 'refs/heads/staging',
  BUILD_SOURCEVERSION: APP_SHA,
  OTA_PLATFORM: 'ios',
  OTA_PREPARE_JOB_ID: '1'.repeat(36),
  OTA_PREPARE_DIGEST: 'a'.repeat(64),
  SYSTEM_JOBID: '2'.repeat(36),
  SYSTEM_STAGEATTEMPT: '1',
  SYSTEM_ACCESSTOKEN: 'fixture-not-a-token',
};

for (const [connection, command] of [
  ['sign', 'sign'],
  ['write', 'publish'],
]) {
  test(`${command} AzureCLI inline shell exports only trusted inputs to its Node child`, (t) => {
    const dir = tempDir();
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    for (const folder of ['scripts', 'publisher']) mkdirSync(join(dir, folder));
    symlinkSync(
      fileURLToPath(new URL('../scripts/release-environment.sh', import.meta.url)),
      join(dir, 'scripts/release-environment.sh'),
    );
    writeFileSync(
      join(dir, `publisher/${command}.mjs`),
      `
      import { checkCiSource } from ${JSON.stringify(new URL('../publisher/select-request.mjs', import.meta.url).href)};
      console.log(JSON.stringify({ environment: checkCiSource(process.env), env: process.env, argv: process.argv.slice(2) }));
    `,
    );
    const yaml = template.slice(template.indexOf(`}}-${connection}\n`));
    const script = /^([ ]+)inlineScript: \|\n((?:^\1 +[^\n]*\n)+)/m.exec(yaml);
    assert.ok(script, 'expected inline AzureCLI script');
    const result = JSON.parse(
      execFileSync('/bin/bash', ['-c', script[2]], {
        encoding: 'utf8',
        env: {
          PATH: `${dirname(process.execPath)}:/usr/bin:/bin`,
          ...allowlisted,
          OTA_TOOLS: dir,
          AGENT_TEMPDIRECTORY: dir,
          OTA_ENVIRONMENT: 'staging',
          OPERATION: 'rollback-embedded',
          NODE_OPTIONS: '--require=/nonexistent/untrusted.js',
          AZURE_CORE_OUTPUT: 'table',
          UNEXPECTED: 'value',
        },
      }),
    );
    assert.equal(result.environment, 'staging');
    for (const [name, value] of Object.entries(allowlisted))
      assert.equal(result.env[name], value, name);
    for (const name of [
      'OTA_TOOLS',
      'OTA_ENVIRONMENT',
      'OPERATION',
      'NODE_OPTIONS',
      'AZURE_CORE_OUTPUT',
      'UNEXPECTED',
    ])
      assert.equal(result.env[name], undefined, name);
    assert.deepEqual(result.argv.slice(0, 2), ['--environment', 'staging']);
    assert.ok(!result.argv.includes(allowlisted.SYSTEM_ACCESSTOKEN));
  });
}
