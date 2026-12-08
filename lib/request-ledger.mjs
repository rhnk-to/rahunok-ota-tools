// @ts-check
import { CONTAINERS } from './contract.mjs';

/** @param {Pick<import('./contract.mjs').Triple, 'channel' | 'platform'>} target */
function prefix({ channel, platform }) {
  return `requests/${channel}/${platform}/`;
}

/**
 * A serial is consumed immediately before CAS, including when CAS is indeterminate.
 * Scope is environment/channel and platform, not runtime, so old native lines cannot replay.
 * @param {Pick<import('./blob.mjs').BlobClient, 'list'>} blob
 * @param {Pick<import('./contract.mjs').Triple, 'channel' | 'platform'>} target
 */
export async function latestRequestSerial(blob, target) {
  const root = prefix(target);
  let latest = 0;
  for (const name of await blob.list(CONTAINERS.journal, root)) {
    const suffix = name.slice(root.length);
    const serial = Number(suffix.slice(0, -5));
    if (!/^[1-9]\d*\.json$/.test(suffix) || !Number.isSafeInteger(serial)) {
      throw new Error(`unexpected request ledger object: ${name}`);
    }
    if (serial > latest) latest = serial;
  }
  return latest;
}

/**
 * Sign and Publish are in the same stage, under the write connection's exclusive lock.
 * The conditional insert additionally rejects a duplicate serial on a racing writer.
 * @param {Pick<import('./blob.mjs').BlobClient, 'list' | 'put'>} blob
 * @param {import('./contract.mjs').Triple} target
 * @param {number} serial
 * @param {Record<string, unknown>} record
 */
export async function consumeRequest(blob, target, serial, record) {
  const latest = await latestRequestSerial(blob, target);
  if (serial <= latest) throw new Error(`request serial ${serial} is not newer than ${latest}`);
  await blob.put(
    CONTAINERS.journal,
    `${prefix(target)}${serial}.json`,
    Buffer.from(`${JSON.stringify(record)}\n`),
    {
      contentType: 'application/json',
      ifNoneMatch: '*',
    },
  );
}
