import { isAllowedWebexUrl, nextPage, safeWebexMessage, WEBEX_ORIGIN } from './domain.js';

export async function webexRequest(fetchImpl, { method = 'GET', url, token, json, form }) {
  if (!isAllowedWebexUrl(url)) {
    throw Object.assign(new Error('Blocked outbound request.'), { status: 0 });
  }
  const headers = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  let body;
  if (form) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    body = new URLSearchParams(form).toString();
  } else if (json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(json);
  }
  let response;
  try {
    response = await fetchImpl(url, {
      method,
      headers,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(20000),
    });
  } catch (error) {
    if (error?.name === 'AbortError' || error?.name === 'TimeoutError') {
      throw Object.assign(new Error('Webex did not respond in time.'), { status: 504 });
    }
    throw Object.assign(new Error('The connection to Webex failed.'), { status: 502 });
  }
  const text = await response.text();
  let parsed = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }
  if (!response.ok) {
    const error = new Error(safeWebexMessage(parsed, response.status));
    error.status = response.status;
    error.retryAfter = response.headers.get('retry-after');
    throw error;
  }
  return { json: parsed && typeof parsed === 'object' ? parsed : {}, headers: response.headers, status: response.status };
}

export async function refreshAccessToken(fetchImpl, creds) {
  const { json } = await webexRequest(fetchImpl, {
    method: 'POST',
    url: `${WEBEX_ORIGIN}/v1/access_token`,
    form: {
      grant_type: 'refresh_token',
      client_id: creds.clientId,
      client_secret: creds.clientSecret,
      refresh_token: creds.refreshToken,
    },
  });
  if (!json || typeof json.access_token !== 'string' || !json.access_token) {
    throw Object.assign(new Error('Webex did not return an access token.'), { status: 502 });
  }
  return json;
}

export function createWebex(fetchImpl, getToken, sleep) {
  async function request(method, url, options = {}) {
    const retry401 = options.retry401 !== false;
    const token = options.form ? null : await getToken();
    try {
      return await webexRequest(fetchImpl, { method, url, token, json: options.json, form: options.form });
    } catch (error) {
      if (error.status === 429) {
        const seconds = Number(error.retryAfter);
        if (Number.isFinite(seconds) && seconds >= 0 && seconds <= 10 && !options.retried429) {
          await sleep(seconds * 1000);
          return request(method, url, { ...options, retried429: true });
        }
      }
      if (error.status === 401 && retry401 && !options.form) {
        await getToken({ force: true });
        return request(method, url, { ...options, retry401: false });
      }
      throw error;
    }
  }

  async function collect(url, keys) {
    const rows = [];
    const seen = new Set();
    let pageUrl = url;
    for (let page = 0; page < 200 && pageUrl; page += 1) {
      if (seen.has(pageUrl)) break;
      seen.add(pageUrl);
      const { json, headers } = await request('GET', pageUrl);
      rows.push(...firstArray(json, keys));
      const next = nextPage(headers?.get?.('link') || '', json);
      if (!next || next === pageUrl) break;
      pageUrl = next;
    }
    return rows;
  }

  return { request, collect };
}

export function apiUrl(pathname, query) {
  const url = new URL(WEBEX_ORIGIN + pathname);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, String(value));
    }
  }
  return url.href;
}

function firstArray(json, keys) {
  if (!json || typeof json !== 'object') return [];
  for (const key of keys) {
    if (Array.isArray(json[key])) return json[key];
  }
  return [];
}

export async function mapPool(items, limit, worker) {
  if (items.length === 0) return;
  let cursor = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      await worker(items[index], index);
    }
  });
  await Promise.all(runners);
}
