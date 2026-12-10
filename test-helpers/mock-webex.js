export function mockWebex({ secret = 'whsec_test_value_123456' } = {}) {
  return async (url, options = {}) => {
    const parsed = new URL(url);
    const method = options.method || 'GET';
    const json = (body, status = 200, extraHeaders = {}) => new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json', ...extraHeaders },
    });
    if (parsed.hostname !== 'webexapis.com') return json({ message: 'unexpected host' }, 500);
    if (parsed.pathname === '/v1/access_token' && method === 'POST') {
      return json({
        access_token: 'access_token_test_value_123456',
        expires_in: 3600,
        refresh_token: 'refresh_token_rotated_value_123456',
        refresh_token_expires_in: 86400,
      });
    }
    if (parsed.pathname === '/v1/organizations' && method === 'GET') {
      return json({ items: [{ id: 'org-northwind', displayName: 'Northwind Health' }] });
    }
    if (parsed.pathname === '/v1/telephony/config/locations' && method === 'GET') {
      return json({
        locations: [
          { id: 'loc-anc', name: 'Anchorage' },
          { id: 'loc-jnu', name: 'Juneau' },
        ],
      });
    }
    if (parsed.pathname === '/v1/telephony/pstn/locations/loc-anc/connection') {
      return json({ id: 'pstn-anc', displayName: 'Cisco Calling Plan', pstnConnectionType: 'CISCO_PSTN' });
    }
    if (parsed.pathname === '/v1/telephony/pstn/locations/loc-jnu/connection') {
      return json({
        id: 'pstn-jnu',
        displayName: 'Premises-based PSTN',
        pstnConnectionType: 'LOCAL_GATEWAY',
        routeType: 'TRUNK',
        routeId: 'trunk-jnu',
      });
    }
    if (parsed.pathname === '/v1/people' && method === 'GET') {
      return json({
        items: [
          { id: 'person-alice', displayName: 'Alice Chen', locationId: 'loc-anc', extension: '4101' },
        ],
      });
    }
    if (parsed.pathname === '/v1/workspaces' && method === 'GET') return json({ items: [] });
    if (parsed.pathname === '/v1/telephony/config/virtualLines' && method === 'GET') return json({ virtualLines: [] });
    if (parsed.pathname.endsWith('/queues') && method === 'GET') return json({ queues: [] });
    if (parsed.pathname === '/v1/webhooks' && method === 'GET') return json({ items: [] });
    if (parsed.pathname === '/v1/webhooks' && method === 'POST') {
      return json({ id: 'webhook-1', secret, targetUrl: 'https://status.example.com/api/webhooks/webex', status: 'active' });
    }
    if (parsed.pathname === '/v1/telephony/webhookInterestRegistrations' && method === 'GET') {
      return json({ message: 'No registration' }, 404);
    }
    if (parsed.pathname === '/v1/telephony/webhookInterestRegistrations' && method === 'POST') {
      return json({ interests: [{ actor: 'Workspaces' }, { actor: 'Virtual Lines' }], expiresAt: '2026-12-01T00:00:00.000Z' });
    }
    if (parsed.pathname === '/v1/telephony/calls/members/person-alice/calls' && method === 'GET') {
      return json({
        items: [{
          id: 'call-1',
          callSessionId: 'session-1',
          personality: 'originator',
          state: 'connected',
          created: '2026-12-10T16:00:00.000Z',
          remoteParty: { callType: 'external', name: 'Pharmacy', number: '+19075550101', privacyEnabled: false },
        }],
      });
    }
    return json({ message: `unexpected ${method} ${parsed.pathname}` }, 500);
  };
}
