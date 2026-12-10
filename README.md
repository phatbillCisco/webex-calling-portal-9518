# Webex Calling status portal

A local portal that shows **active Webex Calling calls by location** and the **PSTN method configured for that location**.

It reads:

- Calling locations from `GET /v1/telephony/config/locations`
- Each location’s PSTN connection from `GET /v1/telephony/pstn/locations/{locationId}/connection` (`CISCO_PSTN`, `INTEGRATED_CCP`, `NON_INTEGRATED_CCP`, or `LOCAL_GATEWAY`)
- People, workspaces, and virtual lines, so a call can be tied to a location
- Current calls from `GET /v1/telephony/calls/members/{memberId}/calls`
- Live updates from org-level `telephony_calls` webhooks (`created`, `updated`, `deleted`)

Webex does not put a trunk or carrier on each call event. External and emergency calls are shown with the PSTN connection configured for the caller’s location. A call between two locations counts in both rows; the session total counts it once.

This uses Webex Calling multi-tenant call control. It does not cover Calling users hosted on UCM or Dedicated Instance.

## Run

```bash
cd webex-calling-portal
npm install
npm start
```

Open [http://127.0.0.1:8787](http://127.0.0.1:8787). Set `HOST=127.0.0.1` to listen on loopback only. The default listens on all interfaces so a hosted copy can receive traffic. Without Webex credentials the portal opens on sample calls for Anchorage, Juneau, and Sitka.

`npm test` runs the local tests. They do not call Webex.

## Connect it to Control Hub

Organization-wide call state uses a **Service App**. A personal token only sees the signed-in user’s calls, and org `telephony_calls` webhooks are registered by a Service App.

1. Create a Service App at [developer.webex.com/my-apps](https://developer.webex.com/my-apps).
2. Select these scopes:
   - `spark-admin:calls_read`
   - `spark-admin:telephony_config_read`
   - `spark-admin:telephony_pstn_read`
   - `spark-admin:people_read`
   - `spark-admin:workspaces_read`
   - `spark-admin:organizations_read` (optional, shows the organization name)
3. In Control Hub, open **Management → Apps → Service Apps**, select the app, and authorize it for your organization.
4. On the Service App page, copy the **client ID**, **client secret**, and the **refresh token** for that organization.
5. Paste them into the portal and choose **Connect**.

Leave the secret fields blank later if you only want to change the webhook URL or polling. The saved values stay in `data/secrets.enc`.

An access token alone works until it expires. The refresh token is what keeps the portal connected. Webex refresh tokens last about 90 days; generate a new pair from the Service App page when a refresh is rejected.

## Live webhooks

Webex must reach this process over public HTTPS. Start a tunnel **before** you register the webhook, because Webex checks the URL while creating it.

```bash
cloudflared tunnel --url http://127.0.0.1:8787
# or: ngrok http 8787
```

Paste only the origin, for example `https://your-name.trycloudflare.com`. The portal registers `https://<origin>/api/webhooks/webex` for `telephony_calls` with `ownedBy: org`, checks `X-Spark-Signature`, and registers webhook interest for workspaces and virtual lines. People events do not need that interest. The portal does not delete an existing org interest registration, because that registration is shared by every webhook in the organization. It only adds the Workspaces and Virtual Lines actors if they are missing.

**Load active calls** asks the member call API for calls already in progress. New calls then arrive on the webhook. Polling every minute is available for organizations with 100 or fewer calling lines.

Call state is kept in memory. Restarting the process clears the board until the next webhook or **Load active calls**. Tokens are written to disk.

## Hosted credentials

On the published app, Webex credentials are read from `WEBEX_CLIENT_ID`, `WEBEX_CLIENT_SECRET`, and `WEBEX_REFRESH_TOKEN`. Leave them unset to keep the sample board. `WEBEX_PUBLIC_BASE_URL` is the public https origin Webex should call for webhooks. A private or team publish only admits signed-in Cursor viewers, so Webex’s own webhook requests may stop at that gate. **Load active calls** still works while you are signed in.

## Credentials on disk

Tokens and the webhook secret are encrypted with AES-256-GCM. The key is `data/master.key` (mode `0600`) unless you set `PORTAL_DATA_KEY` to a 32-byte base64 key. `data/` is gitignored. The browser never receives the tokens.

```bash
# optional
export PORTAL_DATA_KEY="$(openssl rand -base64 32)"
export PORT=8787
```

## Preview

**Preview with sample data** shows Anchorage, Juneau, and Sitka with fake `555` numbers so you can see the layout before a Service App is authorized. It does not call Webex.
