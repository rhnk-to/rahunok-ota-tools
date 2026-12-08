// @ts-check
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { isEnvironment } from '../lib/contract.mjs';

export class Refusal extends Error {
  /** @param {string} message @param {string[]} [details] */
  constructor(message, details = []) {
    super(details.length ? `${message}:\n  - ${details.join('\n  - ')}` : message);
    this.name = 'Refusal';
  }
}

/** @param {string} name */
export function requiredEnv(name, env = process.env) {
  const value = env[name];
  // ADO оставляет литерал $(имя), если переменной нет.
  if (!value || /^\$\(.+\)$/.test(value))
    throw new Refusal(`environment variable ${name} is required`);
  return value;
}

/** @param {unknown} value */
export function environmentArg(value) {
  if (!isEnvironment(value)) throw new Refusal('--environment must be staging or production');
  return value;
}

/** @param {string} moduleUrl @param {() => Promise<void>} main */
export function runCli(moduleUrl, main) {
  const entry = process.argv[1];
  if (!entry || entry === '-') return;
  let entryPath;
  try {
    entryPath = realpathSync(entry);
  } catch (error) {
    if (/** @type {NodeJS.ErrnoException} */ (error).code === 'ENOENT') return;
    throw error;
  }
  if (entryPath !== realpathSync(fileURLToPath(moduleUrl))) return;
  main().catch((error) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`##vso[task.logissue type=error]${message.split('\n')[0]}`);
    console.error(error instanceof Refusal ? message : error);
    process.exitCode = 1;
  });
}
