// @ts-check
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import { sha256Hex } from './signing.mjs';

// npm fflate@0.8.2, byte-for-byte package/umd/index.js (MIT; see vendor/fflate.LICENSE).
// Part of the pinned tools checkout: no registry access in Sign or Publish.
const vendor = new URL('./vendor/fflate-0.8.2.min.cjs', import.meta.url);
if (
  sha256Hex(readFileSync(vendor)) !==
  'c3b34f2e9f5e74d4d7d64e01cac7a0c01954c6c406414d42185c7b53d6875ddf'
) {
  throw new Error('Vendored fflate SHA-256 mismatch');
}

/** @type {{
 * unzipSync: (zip: Uint8Array, options: { filter: (file: { name: string, originalSize: number }) => boolean }) => Record<string, Uint8Array>,
 * zipSync: (files: Record<string, Uint8Array>) => Uint8Array,
 * }} */
export const { unzipSync, zipSync } = createRequire(import.meta.url)(fileURLToPath(vendor));
