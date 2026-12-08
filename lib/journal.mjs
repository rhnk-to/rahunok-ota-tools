// @ts-check
// Журнал публикаций тройки в контейнере journal: запись намерения до CAS и итог после.
// Новое время (createdAt манифеста или commitTime директивы) строго позже всех ранее
// доступных релизов и rollback этой тройки — иначе клиент может не выбрать исправление.

import { CONTAINERS, journalName, journalNameTime, journalPrefix } from './contract.mjs';

export const JOURNAL_SCHEMA = 'rahunok-ota-journal/1';

/**
 * Самое позднее время в журнале тройки; null — публикаций не было.
 * @param {Pick<import('./blob.mjs').BlobClient, 'list'>} blob
 * @param {import('./contract.mjs').Triple} triple
 */
export async function latestJournalTime(blob, triple) {
  let latest = null;
  for (const name of await blob.list(CONTAINERS.journal, journalPrefix(triple))) {
    const time = journalNameTime(name);
    if (time === null) throw new Error(`unexpected journal object: ${name}`);
    if (latest === null || time > latest) latest = time;
  }
  return latest;
}

/**
 * @param {Pick<import('./blob.mjs').BlobClient, 'list'>} blob
 * @param {import('./contract.mjs').Triple} triple
 * @param {string} time
 */
export async function assertLaterThanJournal(blob, triple, time) {
  const latest = await latestJournalTime(blob, triple);
  if (latest !== null && !(time > latest)) {
    throw new Error(
      `time ${time} is not later than the latest published ${latest} for this triple; sign again`,
    );
  }
  return latest;
}

/**
 * Запись журнала только созданием (If-None-Match: *): историю не переписать.
 * @param {Pick<import('./blob.mjs').BlobClient, 'put'>} blob
 * @param {import('./contract.mjs').Triple} triple
 * @param {string} time
 * @param {string} responseId
 * @param {'intent' | 'outcome'} stage
 * @param {Record<string, unknown>} record
 */
export async function writeJournal(blob, triple, time, responseId, stage, record) {
  const name = journalName(triple, time, responseId, stage);
  const body = Buffer.from(
    `${JSON.stringify({ schema: JOURNAL_SCHEMA, stage, ...record }, null, 2)}\n`,
  );
  await blob.put(CONTAINERS.journal, name, body, {
    contentType: 'application/json',
    ifNoneMatch: '*',
  });
  return name;
}
