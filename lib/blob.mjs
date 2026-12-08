// @ts-check
// Минимальный клиент Azure Blob REST с Entra-токеном: чтение, условная запись, список.
// Без account key и SAS (docs/deploy/ota-self-hosted-design.md, «Доступ»). Все обращения —
// к primary endpoint, без чтения с геореплики.

const API_VERSION = '2023-11-03';

export class BlobError extends Error {
  /** @param {string} message @param {number} status @param {string | null} code */
  constructor(message, status, code) {
    super(message);
    this.name = 'BlobError';
    this.status = status;
    this.code = code;
  }
}

/** Условие записи не выполнено: объект уже есть или ETag сменился. */
export class BlobConditionError extends BlobError {
  /** @param {number} status @param {string | null} code */
  constructor(status, code) {
    super(`blob precondition failed (${status} ${code ?? ''})`.trim(), status, code);
    this.name = 'BlobConditionError';
  }
}

/**
 * @typedef {{ etag: string, contentType: string | null, contentLength: number | null }} BlobProps
 * @typedef {BlobProps & { body: Buffer }} BlobBuffer
 * @typedef {BlobProps & { stream: ReadableStream<Uint8Array> }} BlobStream
 */

export class BlobClient {
  /**
   * @param {{ accountUrl: string, getToken: () => Promise<string>, fetchImpl?: typeof fetch, timeoutMs?: number }} options
   */
  constructor({ accountUrl, getToken, fetchImpl = fetch, timeoutMs = 15_000 }) {
    if (!/^https:\/\/[a-z0-9]{3,24}\.blob\.core\.windows\.net$/.test(accountUrl)) {
      throw new Error(
        'accountUrl must be https://<account>.blob.core.windows.net (primary endpoint)',
      );
    }
    this.accountUrl = accountUrl;
    this.getToken = getToken;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  /** @param {string} container @param {string} name */
  url(container, name) {
    const path = name.split('/').map(encodeURIComponent).join('/');
    return `${this.accountUrl}/${container}/${path}`;
  }

  /**
   * @param {string} method
   * @param {string} url
   * @param {Record<string, string>} headers
   * @param {Buffer} [body]
   * @param {{ streamBody?: boolean }} [options] streamBody — таймаут только до заголовков:
   *   медленный клиент не должен обрывать поток ассета.
   */
  async request(method, url, headers, body, { streamBody = false } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error('blob request timeout')),
      this.timeoutMs,
    );
    timer.unref();
    const response = await this.fetchImpl(url, {
      method,
      headers: {
        authorization: `Bearer ${await this.getToken()}`,
        'x-ms-version': API_VERSION,
        'x-ms-date': new Date().toUTCString(),
        ...headers,
      },
      body,
      signal: controller.signal,
    });
    if (streamBody) clearTimeout(timer);
    return response;
  }

  /** @param {Response} response */
  static props(response) {
    const etag = response.headers.get('etag');
    if (!etag) throw new BlobError('blob response without ETag', response.status, null);
    const length = response.headers.get('content-length');
    return {
      etag,
      contentType: response.headers.get('content-type'),
      contentLength: length === null ? null : Number(length),
    };
  }

  /** @param {Response} response @param {string} what @returns {Promise<never>} */
  static async fail(response, what) {
    const code = response.headers.get('x-ms-error-code');
    await response.body?.cancel();
    if (response.status === 412 || (response.status === 409 && code === 'BlobAlreadyExists')) {
      throw new BlobConditionError(response.status, code);
    }
    throw new BlobError(`${what} failed: HTTP ${response.status}`, response.status, code);
  }

  /**
   * Прочитать целиком; null — объекта нет (404 BlobNotFound).
   * @param {string} container @param {string} name
   * @returns {Promise<BlobBuffer | null>}
   */
  async getBuffer(container, name) {
    const response = await this.request('GET', this.url(container, name), {});
    if (response.status === 404 && response.headers.get('x-ms-error-code') === 'BlobNotFound') {
      await response.body?.cancel();
      return null;
    }
    if (response.status !== 200) return BlobClient.fail(response, 'get');
    const props = BlobClient.props(response);
    return { ...props, body: Buffer.from(await response.arrayBuffer()) };
  }

  /**
   * Поток без чтения всего файла в память (ассеты).
   * @param {string} container @param {string} name
   * @returns {Promise<BlobStream | null>}
   */
  async getStream(container, name) {
    const response = await this.request('GET', this.url(container, name), {}, undefined, {
      streamBody: true,
    });
    if (response.status === 404 && response.headers.get('x-ms-error-code') === 'BlobNotFound') {
      await response.body?.cancel();
      return null;
    }
    if (response.status !== 200 || !response.body) return BlobClient.fail(response, 'get');
    return { ...BlobClient.props(response), stream: response.body };
  }

  /**
   * Запись block blob. ifNoneMatch '*' — только создать; ifMatch — CAS по ETag.
   * @param {string} container @param {string} name @param {Buffer} body
   * @param {{ contentType: string, ifMatch?: string, ifNoneMatch?: '*' }} options
   * @returns {Promise<{ etag: string }>}
   */
  async put(container, name, body, { contentType, ifMatch, ifNoneMatch }) {
    if (Boolean(ifMatch) === Boolean(ifNoneMatch)) {
      throw new Error('put requires exactly one of ifMatch / ifNoneMatch: no blind overwrites');
    }
    /** @type {Record<string, string>} */
    const headers = {
      'x-ms-blob-type': 'BlockBlob',
      'x-ms-blob-content-type': contentType,
      'content-length': String(body.length),
    };
    if (ifMatch) headers['if-match'] = ifMatch;
    if (ifNoneMatch) headers['if-none-match'] = ifNoneMatch;
    const response = await this.request('PUT', this.url(container, name), headers, body);
    if (response.status !== 201) return BlobClient.fail(response, 'put');
    await response.body?.cancel();
    const etag = response.headers.get('etag');
    if (!etag) throw new BlobError('put without ETag', response.status, null);
    return { etag };
  }

  /**
   * Имена по префиксу (все страницы).
   * @param {string} container @param {string} prefix
   * @returns {Promise<string[]>}
   */
  async list(container, prefix) {
    /** @type {string[]} */
    const names = [];
    let marker = '';
    do {
      const query = new URLSearchParams({ restype: 'container', comp: 'list', prefix });
      if (marker) query.set('marker', marker);
      const response = await this.request('GET', `${this.accountUrl}/${container}?${query}`, {});
      if (response.status !== 200) return BlobClient.fail(response, 'list');
      const xml = await response.text();
      for (const match of xml.matchAll(/<Name>([^<]*)<\/Name>/g)) names.push(decodeXml(match[1]));
      marker = decodeXml(/<NextMarker>([^<]*)<\/NextMarker>/.exec(xml)?.[1] ?? '');
    } while (marker);
    return names;
  }
}

/** @param {string} text */
function decodeXml(text) {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}
