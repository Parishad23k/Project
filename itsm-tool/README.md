# Zerodha Fund House ITSM

## Run it

```
node server.js
```

Then open http://localhost:3000 in a browser. Anyone on the same machine (or same LAN, if others point their browser at your machine's IP instead of `localhost`) can now file a ticket without logging in. IT staff log in via the "Admin Login" button top-right, using their `@zerodhafundhouse.com` email.

To stop the server, close the terminal window or Ctrl+C it.

## First run

The first time it starts with no existing `data/itsm.db`, it creates two accounts and prints their **one-time temporary passwords to the console** — copy them immediately, they are never shown again. Each account is forced to set its own password on first login.

## Roles

Three tiers, stored internally as `agent` / `admin` / `superadmin` (see `db.js`, `server.js`):

- **Super Admin** (`superadmin`) — exactly one allowed. Fixed recovery login `zfh` / see `db.js` for the password. Only the Super Admin can change or remove a Manager. Can reset anyone's password, including its own.
- **Manager** (`admin`) — can add/remove/change-role for Admins and add new staff, reset passwords for everyone except the Super Admin. Can't change or remove another Manager or the Super Admin. Can't change its own role.
- **Admin** (`agent`) — full ticket handling: status changes, resolve (with required resolution note), priority/category/type changes, reassignment, CSV export. Can't remove or change the role of anyone, including itself, and can't reset anyone's password (it can still change its own via its current password).

Universal rules: nobody can delete their own account, and nobody can promote themselves to a higher tier.

## Email-to-ticket (helpdesk@zerodhafundhouse.com)

`email-ingest.js` polls a Gmail mailbox and turns each new message into a ticket (sender → Requester, subject → Title, body → Description). It's built and wired in, but **inert until set up** — on startup you'll see:

```
[email-ingest] Disabled — set GMAIL_SERVICE_ACCOUNT_KEY_PATH and GMAIL_HELPDESK_EMAIL to enable "email a ticket" support.
```

To turn it on:

1. **Create the mailbox** in Google Workspace (a real user, e.g. `helpdesk@zerodhafundhouse.com`, or a Group set as a Collaborative Inbox).
2. **Create a Google Cloud service account** and enable the Gmail API for its project.
3. In Workspace Admin Console → Security → API Controls → Domain-wide Delegation, authorize that service account's Client ID for the scope `https://www.googleapis.com/auth/gmail.modify`.
4. Download the service account's JSON key file and copy `.env.example` to `.env`, filling in:
   - `GMAIL_SERVICE_ACCOUNT_KEY_PATH` — path to that key file
   - `GMAIL_HELPDESK_EMAIL` — the mailbox address
5. Restart the server. It polls every 60 seconds by default (`GMAIL_POLL_INTERVAL_MS` to change), labels each processed email `ITSM-Processed` in that mailbox (`GMAIL_LABEL_NAME` to change) and marks it read, and records the Gmail message ID in `email_tickets` so re-processing the same email never creates a duplicate ticket.

`.env` and any `*.service-account.json` key files are gitignored — never commit them.

## Slack

Two independent, optional integrations, both off until configured (see `slack.js` for detail):

**Outgoing notifications** — posts to a channel when a ticket is created or its status changes.
1. In Slack: create/open your app → Features → Incoming Webhooks → Add New Webhook to Workspace, pick the channel.
2. Copy the webhook URL into `SLACK_WEBHOOK_URL` in `.env`.

**Inbound `/newticket <description>` slash command** — creates a ticket from Slack, requester recorded as `Slack: <username>`.
1. Same Slack app → Features → Slash Commands → Create New Command. Command: `/newticket`, Request URL: `https://<this-server>/api/slack/command`.
2. Basic Information → App Credentials → copy the Signing Secret into `SLACK_SIGNING_SECRET` in `.env`.
3. Reinstall the app to the workspace if Slack prompts you to.

Restart the server after editing `.env`. The Request URL must be reachable from Slack's servers — `localhost` alone won't work; use a tunnel (e.g. ngrok) for testing or your real HTTPS endpoint in production.

## Where the data lives now

`data/itsm.db` — a real shared SQLite database on this machine, not per-browser localStorage. Delete that file to wipe all tickets/accounts back to a first-run state (you'll get new temp passwords).

## Security notes (read before relying on this for real work)

- Passwords are hashed (scrypt + per-user salt) — never stored or logged in plaintext after the initial console printout.
- This serves plain **HTTP**, not HTTPS. Fine on `localhost`; if you expose it to other machines on the office LAN, credentials and session cookies travel unencrypted on that network. Put it behind HTTPS (e.g. a reverse proxy) before treating it as a real multi-machine tool.
- No rate-limiting or lockout on login attempts — sized for a small trusted team, not internet-facing use.
- Session cookies are `HttpOnly`, last 12 hours, and are stored server-side in the same SQLite file (survive a server restart).
