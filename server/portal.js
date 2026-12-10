import { openSecretStore, SecretStoreError } from './secrets.js';
import { apiUrl, createWebex, mapPool, refreshAccessToken } from './webex.js';
import {
  callFromApi,
  mergeCredentials,
  mergeInterests,
  parseWebhook,
  pruneCalls,
  sampleData,
  summarize,
  validateCredentials,
  verifyWebexSignature,
  WEBHOOK_NAME,
  WEBHOOK_PATH,
} from './domain.js';

export class PortalError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const PSTN_TYPE = /^[A-Z_]{1,40}$/;

export function createPortal(options) {
  const portal = new Portal(options);
  if (options.timers) {
    const timer = setInterval(() => {
      void portal.tick();
    }, 30000);
    timer.unref?.();
  }
  return portal;
}

class Portal {
  constructor({ dataDir, fetchImpl = fetch, now = () => Date.now(), log = () => {}, autoSeed = false, sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)) }) {
    this.store = openSecretStore(dataDir);
    this.fetchImpl = fetchImpl;
    this.now = now;
    this.log = log;
    this.autoSeed = autoSeed;
    this.sleep = sleep;
    this.creds = null;
    this.webhook = null;
    this.locations = [];
    this.members = new Map();
    this.calls = new Map();
    this.demo = false;
    this.demoLocations = [];
    this.demoCalls = [];
    this.orgName = '';
    this.orgId = '';
    this.lastError = '';
    this.warnings = [];
    this.starting = false;
    this.seeding = null;
    this.seedCancel = false;
    this.lastSeedAt = 0;
    this.lastWebhookAt = null;
    this.syncedAt = null;
    this.interestRefreshedAt = 0;
    this.allowUnsignedUntil = 0;
    this.lookupMiss = new Set();
    this.lookupFlight = new Set();
    this.refreshing = null;
    this.webex = null;
    this.listener = null;
    try {
      this.hydrate(this.store.read());
    } catch (error) {
      this.lastError = error instanceof SecretStoreError
        ? error.message
        : 'Saved credentials could not be read.';
      this.log('warn', 'secrets_unreadable', {});
    }
    this.applyEnvironment(process.env);
    if (!this.creds?.accessToken && !this.creds?.refreshToken) {
      const sample = sampleData(this.now());
      this.demo = true;
      this.demoLocations = sample.locations;
      this.demoCalls = sample.calls;
    }
  }

  applyEnvironment(env) {
    const input = {};
    if (typeof env.WEBEX_CLIENT_ID === 'string' && env.WEBEX_CLIENT_ID.trim()) input.clientId = env.WEBEX_CLIENT_ID;
    if (typeof env.WEBEX_CLIENT_SECRET === 'string' && env.WEBEX_CLIENT_SECRET.trim()) input.clientSecret = env.WEBEX_CLIENT_SECRET;
    if (typeof env.WEBEX_REFRESH_TOKEN === 'string' && env.WEBEX_REFRESH_TOKEN.trim()) input.refreshToken = env.WEBEX_REFRESH_TOKEN;
    if (typeof env.WEBEX_PUBLIC_BASE_URL === 'string' && env.WEBEX_PUBLIC_BASE_URL.trim()) input.publicBaseUrl = env.WEBEX_PUBLIC_BASE_URL;
    if (Object.keys(input).length === 0) return;
    const merged = mergeCredentials(this.creds, input);
    const problem = validateCredentials(merged);
    if (problem) {
      this.lastError = 'The Webex credentials in the environment could not be used.';
      this.log('warn', 'env_credentials_rejected', {});
      return;
    }
    this.creds = merged;
  }

  setListener(listener) {
    this.listener = listener;
  }

  emit() {
    if (this.listener) this.listener();
  }

  async init() {
    if (!this.creds?.accessToken && !this.creds?.refreshToken) return;
    this.starting = true;
    this.emit();
    try {
      await this.syncDirectory();
      if (!this.lastError.startsWith('Saved credentials')) this.lastError = '';
    } catch (error) {
      this.lastError = error instanceof Error ? error.message : 'Webex sync failed.';
      this.log('warn', 'startup_sync_failed', { status: error.status || 0 });
    }
    this.starting = false;
    this.emit();
    if (this.autoSeed && !this.lastError) this.maybeAutoSeed();
  }

  async saveSettings(input) {
    const merged = mergeCredentials(this.creds, input);
    const problem = validateCredentials(merged);
    if (problem) throw new PortalError(400, problem);
    const previous = this.creds;
    const next = { ...merged };
    if (next.clientId && next.clientSecret && next.refreshToken) {
      next.accessToken = '';
      next.accessExpiresAt = null;
    }
    this.creds = next;
    try {
      await this.getToken({ force: Boolean(next.refreshToken && next.clientId && next.clientSecret) });
      await this.client().request('GET', apiUrl('/v1/telephony/config/locations', { max: 1 }));
    } catch (error) {
      this.creds = previous;
      if (previous) this.persist();
      else this.store.clear();
      throw this.asPortalError(error);
    }
    this.demo = false;
    this.lastError = '';
    this.warnings = [];
    this.persist();
    try {
      await this.syncDirectory();
    } catch (error) {
      this.lastError = error instanceof Error ? error.message : 'Webex sync failed.';
    }
    if (this.creds.publicBaseUrl) {
      try {
        await this.registerWebhook();
      } catch (error) {
        this.lastError = error instanceof Error ? error.message : 'Webhook registration failed.';
      }
    } else if (this.webhook) {
      try {
        await this.deleteOurWebhooks();
      } catch {
        this.log('warn', 'webhook_delete_failed', {});
      }
      this.webhook = null;
      this.persist();
    }
    this.maybeAutoSeed();
    this.emit();
    return this.snapshot();
  }

  async syncDirectory() {
    if (!this.creds) throw new PortalError(400, 'Connect to Webex before syncing.');
    const client = this.client();
    const warnings = [];
    let orgName = '';
    let orgId = '';
    try {
      const { json } = await client.request('GET', apiUrl('/v1/organizations'));
      const items = Array.isArray(json.items) ? json.items : [];
      if (items.length > 1) warnings.push('This token can see more than one organization. Showing the first.');
      if (typeof items[0]?.displayName === 'string') orgName = clipName(items[0].displayName);
      if (typeof items[0]?.id === 'string' && /^[\x21-\x7E]{1,256}$/.test(items[0].id)) orgId = items[0].id;
    } catch (error) {
      if (error.status === 401) throw new PortalError(401, 'Webex rejected the token.');
      warnings.push('Organization name is hidden. Add spark-admin:organizations_read to show it.');
    }

    let rawLocations;
    try {
      rawLocations = await client.collect(apiUrl('/v1/telephony/config/locations', { max: 100 }), ['locations', 'items']);
    } catch (error) {
      if (error.status === 403) throw new PortalError(403, 'The token cannot list Calling locations. Add spark-admin:telephony_config_read.');
      if (error.status === 401) throw new PortalError(401, 'Webex rejected the token.');
      throw new PortalError(502, error.message || 'Location sync failed.');
    }

    const locations = [];
    let pstnForbidden = false;
    let pstnFailures = 0;
    await mapPool(rawLocations.filter((location) => location && typeof location.id === 'string'), 5, async (raw) => {
      let pstn = null;
      if (!pstnForbidden) {
        try {
          const { json } = await client.request('GET', apiUrl(`/v1/telephony/pstn/locations/${encodeURIComponent(raw.id)}/connection`));
          pstn = json;
        } catch (error) {
          if (error.status === 401) throw new PortalError(401, 'Webex rejected the token.');
          if (error.status === 403) pstnForbidden = true;
          else if (error.status !== 404 && error.status !== 400) pstnFailures += 1;
        }
      }
      locations.push(normalizeLocation(raw, pstn));
    });
    if (pstnForbidden) warnings.push('PSTN methods are hidden. Add spark-admin:telephony_pstn_read.');
    if (pstnFailures) warnings.push(`PSTN lookup failed for ${pstnFailures} locations.`);
    locations.sort((a, b) => a.name.localeCompare(b.name));

    const members = new Map();
    await this.collectMembers(client, members, warnings, locations);
    this.locations = locations;
    this.members = members;
    this.lookupMiss.clear();
    this.orgName = orgName;
    this.orgId = orgId;
    this.warnings = warnings.slice(0, 12);
    this.syncedAt = new Date(this.now()).toISOString();
    this.decorateAll();
    this.emit();
  }

  async registerWebhook() {
    if (!this.creds?.publicBaseUrl) throw new PortalError(400, 'Add the public https URL first.');
    const targetUrl = `${this.creds.publicBaseUrl}${WEBHOOK_PATH}`;
    await this.deleteOurWebhooks();
    this.allowUnsignedUntil = this.now() + 20000;
    try {
      const { json } = await this.client().request('POST', apiUrl('/v1/webhooks'), {
        json: {
          name: WEBHOOK_NAME,
          targetUrl,
          resource: 'telephony_calls',
          event: 'all',
          ownedBy: 'org',
        },
      });
      if (typeof json.secret !== 'string' || json.secret.length < 8 || json.secret.length > 512) {
        throw new PortalError(502, 'Webex did not return a webhook secret.');
      }
      this.webhook = {
        id: typeof json.id === 'string' ? json.id.slice(0, 256) : '',
        targetUrl: typeof json.targetUrl === 'string' ? json.targetUrl.slice(0, 400) : targetUrl,
        secret: json.secret,
      };
      this.persist();
    } catch (error) {
      if (error instanceof PortalError) throw error;
      if (error.status === 401 || error.status === 403) {
        throw new PortalError(403, 'This token cannot register organization call webhooks. Authorize a Service App with spark-admin:calls_read.');
      }
      throw new PortalError(502, error.message || 'Webhook registration failed. Start the tunnel before registering.');
    } finally {
      this.allowUnsignedUntil = 0;
    }
    try {
      await this.refreshInterest();
    } catch {
      this.warnings = [...this.warnings, 'Workspace and virtual-line call events need an interest registration, and that request failed.'].slice(0, 12);
      this.log('warn', 'interest_registration_failed', {});
    }
    this.emit();
    return this.snapshot();
  }

  async seedCalls() {
    if (!this.creds) throw new PortalError(400, 'Connect to Webex before loading calls.');
    if (this.seeding?.running) return this.snapshot();
    this.demo = false;
    const members = this.seedMembers();
    if (members.length === 0) throw new PortalError(400, 'Sync locations and lines before loading calls.');
    const started = this.now();
    this.seedCancel = false;
    this.lastSeedAt = started;
    this.seeding = { running: true, completed: 0, total: members.length, error: '' };
    this.emit();
    const found = new Map();
    let hardErrors = 0;
    let forbidden = 0;
    let responses = 0;
    try {
      await mapPool(members, 4, async (member) => {
        if (this.seedCancel || hardErrors >= 8) return;
        try {
          const items = await this.listMemberCalls(member);
          responses += 1;
          for (const item of items) {
            const call = callFromApi(item, member, this.now());
            if (call) found.set(call.callId, call);
          }
          hardErrors = 0;
        } catch (error) {
          if (error.status === 403) forbidden += 1;
          else if (error.status === 404 || error.status === 400 || error.status === 409) responses += 1;
          else {
            hardErrors += 1;
            this.log('warn', 'member_calls_failed', { status: error.status || 0 });
          }
        } finally {
          this.seeding.completed += 1;
          if (this.seeding.completed % 5 === 0) this.emit();
        }
      });
      if (this.seedCancel) this.seeding.error = 'Call loading was cancelled.';
      else if (hardErrors >= 8) this.seeding.error = 'Call loading stopped after repeated Webex errors.';
      else if (responses === 0 && forbidden > 0) this.seeding.error = 'Active calls are hidden. Add spark-admin:calls_read to the Service App.';
      else this.mergeSeed(found, started);
    } finally {
      this.seeding.running = false;
      this.seedCancel = false;
      this.emit();
    }
    return this.snapshot();
  }

  cancelSeed() {
    this.seedCancel = true;
    return this.snapshot();
  }

  handleWebhook(raw, signature) {
    if (!Buffer.isBuffer(raw) || raw.length === 0 || raw.length > 512 * 1024) {
      return { status: 400, body: { error: 'Invalid webhook body.' } };
    }
    const secret = this.webhook?.secret || '';
    if (!verifyWebexSignature(raw, signature, secret)) {
      if (this.allowUnsignedUntil && this.now() < this.allowUnsignedUntil) {
        return { status: 200, body: { ok: true } };
      }
      this.log('warn', 'webhook_rejected', {});
      return { status: 401, body: { error: 'Invalid webhook signature.' } };
    }
    let body;
    try {
      body = JSON.parse(raw.toString('utf8'));
    } catch {
      return { status: 400, body: { error: 'Invalid webhook body.' } };
    }
    const action = parseWebhook(body, this.now());
    if (action.action === 'remove') this.calls.delete(action.callId);
    else if (action.action === 'upsert') {
      this.decorate(action.call);
      this.calls.set(action.call.callId, action.call);
      if (action.call.actorId && !this.members.has(action.call.actorId)) {
        void this.lookupActor(action.call.actorId, action.call.actorType);
      }
    }
    this.lastWebhookAt = new Date(this.now()).toISOString();
    this.emit();
    return { status: 200, body: { ok: true } };
  }

  loadDemo() {
    const sample = sampleData(this.now());
    this.demo = true;
    this.demoLocations = sample.locations;
    this.demoCalls = sample.calls;
    this.emit();
    return this.snapshot();
  }

  exitDemo() {
    this.demo = false;
    this.emit();
    return this.snapshot();
  }

  async disconnect() {
    this.seedCancel = true;
    try {
      await this.deleteOurWebhooks();
    } catch {
      this.log('warn', 'webhook_delete_failed', {});
    }
    this.creds = null;
    this.webhook = null;
    this.calls.clear();
    this.members.clear();
    this.locations = [];
    this.orgName = '';
    this.orgId = '';
    this.demo = false;
    this.lastError = '';
    this.warnings = [];
    this.seeding = null;
    this.store.clear();
    this.emit();
    return this.snapshot();
  }

  async tick() {
    if (!this.creds || this.demo) return;
    if (pruneCalls(this.calls, this.now())) this.emit();
    if (this.webhook?.secret && this.now() - (this.interestRefreshedAt || 0) > 24 * 60 * 60 * 1000) {
      try {
        await this.refreshInterest();
      } catch {
        this.log('warn', 'interest_refresh_failed', {});
      }
    }
    if (this.creds.pollSeconds === 60 && !this.seeding?.running && this.now() - this.lastSeedAt > 60000) {
      const members = this.seedMembers();
      if (members.length > 0 && members.length <= 100) {
        try {
          await this.seedCalls();
        } catch (error) {
          this.log('warn', 'poll_failed', { status: error.status || 0 });
        }
      }
    }
  }

  snapshot() {
    const view = summarize(this.demo ? this.demoLocations : this.locations, this.demo ? this.demoCalls : this.calls);
    return { status: this.status(), ...view };
  }

  status() {
    const creds = this.creds;
    const hint = creds?.clientId && /^[\x21-\x7E]{8,512}$/.test(creds.clientId) ? `…${creds.clientId.slice(-4)}` : '';
    return {
      connected: Boolean(creds?.accessToken || creds?.refreshToken),
      demo: this.demo,
      starting: this.starting,
      orgName: this.demo ? 'Sample organization' : this.orgName,
      orgId: this.demo ? '' : this.orgId,
      accessExpiresAt: creds?.accessExpiresAt || null,
      hasRefreshToken: Boolean(creds?.refreshToken),
      hasClientSecret: Boolean(creds?.clientSecret),
      clientIdHint: this.demo ? '' : hint,
      publicBaseUrl: creds?.publicBaseUrl || '',
      webhookRegistered: Boolean(this.webhook?.secret),
      webhookTarget: this.webhook?.targetUrl || '',
      lastWebhookAt: this.lastWebhookAt,
      lastError: this.lastError,
      warnings: [...this.warnings],
      directory: {
        locations: (this.demo ? this.demoLocations : this.locations).length,
        people: this.countKind('person'),
        workspaces: this.countKind('workspace'),
        virtualLines: this.countKind('virtualLine'),
        queues: this.countKind('queue'),
      },
      seeding: this.seeding ? { ...this.seeding } : null,
      pollSeconds: creds?.pollSeconds === 60 ? 60 : 0,
      memberCount: this.seedMembers().length,
      syncedAt: this.syncedAt,
    };
  }

  async getToken({ force = false } = {}) {
    if (!this.creds) throw new PortalError(401, 'Connect to Webex before loading calls.');
    const trio = Boolean(this.creds.clientId && this.creds.clientSecret && this.creds.refreshToken);
    const expires = this.creds.accessExpiresAt;
    const expiring = Number.isFinite(expires) && expires - this.now() < 120000;
    if (!trio) {
      if (!this.creds.accessToken || force || expiring) {
        throw new PortalError(401, 'The access token expired. Paste a new token, or add the Service App refresh token.');
      }
      return this.creds.accessToken;
    }
    if (!force && this.creds.accessToken && !expiring) return this.creds.accessToken;
    if (!this.refreshing) {
      this.refreshing = this.performRefresh().finally(() => {
        this.refreshing = null;
      });
    }
    await this.refreshing;
    return this.creds.accessToken;
  }

  async performRefresh() {
    let json;
    try {
      json = await refreshAccessToken(this.fetchImpl, this.creds);
    } catch (error) {
      const rejected = error.status === 400 || error.status === 401;
      throw new PortalError(rejected ? 401 : 502, rejected
        ? 'Webex rejected the refresh token. Generate a new token pair for the Service App.'
        : (error.message || 'Webex token refresh failed.'));
    }
    this.creds.accessToken = json.access_token;
    if (typeof json.refresh_token === 'string' && /^[\x21-\x7E]{8,8000}$/.test(json.refresh_token)) {
      this.creds.refreshToken = json.refresh_token;
    }
    const expiresIn = Number(json.expires_in);
    this.creds.accessExpiresAt = Number.isFinite(expiresIn) && expiresIn > 60
      ? this.now() + Math.min(expiresIn, 30 * 24 * 60 * 60) * 1000
      : this.now() + 12 * 60 * 60 * 1000;
    this.persist();
  }

  client() {
    if (!this.webex) {
      this.webex = createWebex(this.fetchImpl, (opts) => this.getToken(opts || {}), this.sleep);
    }
    return this.webex;
  }

  async collectMembers(client, members, warnings, locations) {
    const jobs = [
      [() => client.collect(apiUrl('/v1/people', { callingData: true, max: 100 }), ['items']), personMember, 'People are hidden. Add spark-admin:people_read. Calls may show as unassigned.'],
      [() => client.collect(apiUrl('/v1/workspaces', { max: 100 }), ['items']), workspaceMember, 'Workspaces are hidden. Add spark-admin:workspaces_read.'],
      [() => client.collect(apiUrl('/v1/telephony/config/virtualLines', { max: 100 }), ['virtualLines', 'items']), virtualLineMember, 'Virtual lines could not be listed.'],
    ];
    for (const [load, map, warning] of jobs) {
      try {
        const rows = await load();
        for (const row of rows) {
          const member = map(row);
          if (member?.id) members.set(member.id, member);
        }
      } catch (error) {
        if (error.status === 401) throw new PortalError(401, 'Webex rejected the token.');
        warnings.push(warning);
      }
    }
    let queueBlocked = false;
    await mapPool(locations, 4, async (location) => {
      if (queueBlocked) return;
      try {
        const rows = await client.collect(apiUrl(`/v1/telephony/config/locations/${encodeURIComponent(location.id)}/queues`), ['queues', 'items']);
        for (const row of rows) {
          const member = queueMember(row, location.id);
          if (member) members.set(member.id, member);
        }
      } catch (error) {
        if (error.status === 401) throw new PortalError(401, 'Webex rejected the token.');
        if (error.status === 403 || error.status === 404) queueBlocked = true;
      }
    });
  }

  async listMemberCalls(member) {
    const { json } = await this.client().request('GET', apiUrl(`/v1/telephony/calls/members/${encodeURIComponent(member.id)}/calls`));
    return Array.isArray(json.items) ? json.items : [];
  }

  mergeSeed(found, started) {
    for (const [id, call] of this.calls) {
      if (call.source === 'webhook' && call.updatedAt >= started) continue;
      if (!found.has(id)) this.calls.delete(id);
    }
    for (const [id, call] of found) {
      const existing = this.calls.get(id);
      if (existing?.source === 'webhook' && existing.updatedAt >= started) continue;
      this.calls.set(id, call);
    }
  }

  seedMembers() {
    return [...this.members.values()].filter((member) => member.kind !== 'queue');
  }

  maybeAutoSeed() {
    if (!this.autoSeed || this.demo || !this.creds) return;
    const members = this.seedMembers();
    if (members.length > 0 && members.length <= 100) void this.seedCalls();
  }

  decorate(call) {
    const member = this.members.get(call.actorId);
    if (!member) return call;
    call.locationId = member.locationId || '';
    call.actorName = member.name || call.actorName;
    call.actorExtension = member.extension || call.actorExtension;
    return call;
  }

  decorateAll() {
    for (const call of this.calls.values()) this.decorate(call);
  }

  async lookupActor(actorId, actorType) {
    if (!actorId || this.members.has(actorId) || this.lookupMiss.has(actorId) || this.lookupFlight.has(actorId)) return;
    this.lookupFlight.add(actorId);
    try {
      const member = await this.fetchMember(actorId, actorType);
      if (!member) {
        this.lookupMiss.add(actorId);
        return;
      }
      this.members.set(member.id, member);
      this.decorateAll();
      this.emit();
    } catch (error) {
      if (error.status === 404 || error.status === 403 || error.status === 400) this.lookupMiss.add(actorId);
      else this.log('warn', 'actor_lookup_failed', { status: error.status || 0 });
    } finally {
      this.lookupFlight.delete(actorId);
    }
  }

  async fetchMember(actorId, actorType) {
    const order = actorType === 'PLACE'
      ? ['workspace', 'person', 'virtualLine']
      : actorType === 'VIRTUAL_LINE'
        ? ['virtualLine', 'person', 'workspace']
        : ['person', 'workspace', 'virtualLine'];
    for (const kind of order) {
      const member = await this.fetchOne(kind, actorId);
      if (member) return member;
    }
    return null;
  }

  async fetchOne(kind, actorId) {
    const encoded = encodeURIComponent(actorId);
    const url = kind === 'person'
      ? apiUrl(`/v1/people/${encoded}`, { callingData: true })
      : kind === 'workspace'
        ? apiUrl(`/v1/workspaces/${encoded}`)
        : apiUrl(`/v1/telephony/config/virtualLines/${encoded}`);
    try {
      const { json } = await this.client().request('GET', url);
      if (kind === 'person') return personMember(json);
      if (kind === 'workspace') return workspaceMember(json);
      return virtualLineMember(json);
    } catch (error) {
      if (error.status === 404 || error.status === 400) return null;
      throw error;
    }
  }

  async deleteOurWebhooks() {
    if (!this.creds) return;
    const hooks = await this.client().collect(apiUrl('/v1/webhooks'), ['items']);
    for (const hook of hooks) {
      if (hook?.name !== WEBHOOK_NAME || hook?.resource !== 'telephony_calls' || typeof hook.id !== 'string') continue;
      if (!/^[\x21-\x7E]{1,256}$/.test(hook.id)) continue;
      await this.client().request('DELETE', apiUrl(`/v1/webhooks/${encodeURIComponent(hook.id)}`));
    }
  }

  async refreshInterest() {
    let existing = [];
    try {
      const { json } = await this.client().request('GET', apiUrl('/v1/telephony/webhookInterestRegistrations'));
      existing = json.interests;
    } catch (error) {
      if (error.status !== 404) throw error;
    }
    await this.client().request('POST', apiUrl('/v1/telephony/webhookInterestRegistrations'), {
      json: { interests: mergeInterests(existing), duration: 60 },
    });
    this.interestRefreshedAt = this.now();
    this.persist();
  }

  countKind(kind) {
    let count = 0;
    for (const member of this.members.values()) if (member.kind === kind) count += 1;
    return count;
  }

  hydrate(saved) {
    if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return;
    const creds = saved.credentials;
    if (creds && typeof creds === 'object' && !Array.isArray(creds)) {
      const merged = mergeCredentials({}, {
        clientId: typeof creds.clientId === 'string' ? creds.clientId : '',
        clientSecret: typeof creds.clientSecret === 'string' ? creds.clientSecret : '',
        refreshToken: typeof creds.refreshToken === 'string' ? creds.refreshToken : '',
        accessToken: typeof creds.accessToken === 'string' ? creds.accessToken : '',
        publicBaseUrl: typeof creds.publicBaseUrl === 'string' ? creds.publicBaseUrl : '',
        poll: creds.pollSeconds === 60,
      });
      merged.accessExpiresAt = Number.isFinite(creds.accessExpiresAt) ? creds.accessExpiresAt : null;
      if (merged.clientId || merged.accessToken || merged.refreshToken) this.creds = merged;
    }
    const webhook = saved.webhook;
    if (webhook && typeof webhook === 'object' && typeof webhook.secret === 'string' && webhook.secret.length >= 8) {
      this.webhook = {
        id: typeof webhook.id === 'string' ? webhook.id.slice(0, 256) : '',
        targetUrl: typeof webhook.targetUrl === 'string' ? webhook.targetUrl.slice(0, 400) : '',
        secret: webhook.secret,
      };
    }
    if (Number.isFinite(saved.interestRefreshedAt)) this.interestRefreshedAt = saved.interestRefreshedAt;
  }

  persist() {
    if (!this.creds) {
      this.store.clear();
      return;
    }
    this.store.write({
      credentials: {
        clientId: this.creds.clientId,
        clientSecret: this.creds.clientSecret,
        refreshToken: this.creds.refreshToken,
        accessToken: this.creds.accessToken,
        accessExpiresAt: this.creds.accessExpiresAt,
        publicBaseUrl: this.creds.publicBaseUrl,
        pollSeconds: this.creds.pollSeconds === 60 ? 60 : 0,
      },
      webhook: this.webhook
        ? { id: this.webhook.id, targetUrl: this.webhook.targetUrl, secret: this.webhook.secret }
        : null,
      interestRefreshedAt: this.interestRefreshedAt || null,
    });
  }

  asPortalError(error) {
    if (error instanceof PortalError) return error;
    if (error.status === 401) return new PortalError(401, 'Webex rejected the token.');
    if (error.status === 403) return new PortalError(403, 'The token cannot read Webex Calling locations. Add spark-admin:telephony_config_read to the Service App.');
    return new PortalError(502, error.message || 'Webex could not be reached.');
  }
}

function normalizeLocation(raw, pstn) {
  const type = typeof pstn?.pstnConnectionType === 'string' && PSTN_TYPE.test(pstn.pstnConnectionType)
    ? pstn.pstnConnectionType
    : '';
  return {
    id: String(raw.id).slice(0, 256),
    name: clipName(raw.name) || 'Unnamed location',
    pstnConnectionType: type,
    pstnDisplayName: clipName(pstn?.displayName),
    routeType: pstn?.routeType === 'TRUNK' || pstn?.routeType === 'ROUTE_GROUP' ? pstn.routeType : '',
  };
}

function personMember(person) {
  if (!person || typeof person !== 'object' || typeof person.id !== 'string' || typeof person.locationId !== 'string') return null;
  return {
    id: person.id,
    actorType: 'PEOPLE',
    kind: 'person',
    name: clipName(person.displayName) || 'Unknown person',
    locationId: person.locationId,
    extension: extensionOf(person),
  };
}

function workspaceMember(workspace) {
  if (!workspace || typeof workspace !== 'object' || typeof workspace.id !== 'string' || typeof workspace.locationId !== 'string' || !workspace.calling) {
    return null;
  }
  return {
    id: workspace.id,
    actorType: 'PLACE',
    kind: 'workspace',
    name: clipName(workspace.displayName) || 'Workspace',
    locationId: workspace.locationId,
    extension: extensionOf(workspace.calling),
  };
}

function virtualLineMember(line) {
  if (!line || typeof line !== 'object' || typeof line.id !== 'string') return null;
  const locationId = typeof line.locationId === 'string' ? line.locationId : line.location?.id;
  if (typeof locationId !== 'string' || !locationId) return null;
  const combined = [line.firstName, line.lastName].filter((part) => typeof part === 'string').join(' ');
  return {
    id: line.id,
    actorType: 'VIRTUAL_LINE',
    kind: 'virtualLine',
    name: clipName(line.displayName) || clipName(combined) || 'Virtual line',
    locationId,
    extension: extensionOf(line),
  };
}

function queueMember(queue, locationId) {
  if (!queue || typeof queue !== 'object' || typeof queue.id !== 'string') return null;
  const resolved = typeof queue.locationId === 'string' ? queue.locationId : locationId;
  if (!resolved) return null;
  return {
    id: queue.id,
    actorType: '',
    kind: 'queue',
    name: clipName(queue.name) || 'Call queue',
    locationId: resolved,
    extension: extensionOf(queue),
  };
}

function extensionOf(record) {
  if (!record || typeof record !== 'object') return '';
  return typeof record.extension === 'string' && /^[0-9*#]{1,16}$/.test(record.extension) ? record.extension : '';
}

function clipName(value) {
  if (typeof value !== 'string') return '';
  return [...value.replace(/[\u0000-\u001F\u007F]/g, '').trim()].slice(0, 120).join('');
}
