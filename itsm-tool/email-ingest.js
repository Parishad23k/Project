// Email-to-ticket ingestion for a Google Workspace helpdesk mailbox.
//
// HOW THIS WORKS
// Polls a Gmail mailbox (via a domain-wide-delegated service account) for
// unread messages not yet turned into a ticket, creates a ticket from each,
// then labels the message and marks it read so it isn't processed twice.
//
// REQUIRED SETUP (see README.md) — until these exist, this module is a no-op:
//   1. The mailbox itself (e.g. a Workspace user or group for helpdesk@zerodhafundhouse.com).
//   2. A Google Cloud service account with the Gmail API enabled.
//   3. Domain-wide delegation for that service account authorized (in Workspace
//      Admin Console) for the scope: https://www.googleapis.com/auth/gmail.modify
//   4. Its JSON key file saved locally, and these environment variables set:
//        GMAIL_SERVICE_ACCOUNT_KEY_PATH = path to that JSON key file
//        GMAIL_HELPDESK_EMAIL           = helpdesk@zerodhafundhouse.com
//      Optional: GMAIL_POLL_INTERVAL_MS (default 60000), GMAIL_LABEL_NAME (default "ITSM-Processed")
//
// No npm packages used — just node:crypto for the JWT signature and the
// built-in fetch for HTTPS calls to the Gmail REST API.

const fs = require("node:fs");
const crypto = require("node:crypto");

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.modify";

function base64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64Url(data) {
  const padded = data.replace(/-/g, "+").replace(/_/g, "/");
  const pad = padded.length % 4 === 0 ? "" : "=".repeat(4 - (padded.length % 4));
  return Buffer.from(padded + pad, "base64").toString("utf8");
}

function signServiceAccountJwt(serviceAccount, subjectEmail) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const claims = {
    iss: serviceAccount.client_email,
    scope: GMAIL_SCOPE,
    aud: serviceAccount.token_uri || TOKEN_URL,
    sub: subjectEmail, // the mailbox being impersonated via domain-wide delegation
    iat: now,
    exp: now + 3600
  };
  const signingInput = base64url(JSON.stringify(header)) + "." + base64url(JSON.stringify(claims));
  const signature = crypto.createSign("RSA-SHA256").update(signingInput).end().sign(serviceAccount.private_key);
  return signingInput + "." + base64url(signature);
}

// Extracts plain-text (falling back to stripped HTML) from a Gmail message payload,
// which can be a single part or a nested multipart/* tree.
function extractBody(payload) {
  if (!payload) return "";
  if (payload.mimeType === "text/plain" && payload.body && payload.body.data) {
    return decodeBase64Url(payload.body.data);
  }
  if (Array.isArray(payload.parts)) {
    let plain = null, html = null;
    for (const part of payload.parts) {
      if (part.mimeType === "text/plain" && part.body && part.body.data) {
        plain = plain || decodeBase64Url(part.body.data);
      } else if (part.mimeType === "text/html" && part.body && part.body.data) {
        html = html || decodeBase64Url(part.body.data);
      } else if (Array.isArray(part.parts)) {
        const nested = extractBody(part);
        if (nested) plain = plain || nested;
      }
    }
    if (plain) return plain;
    if (html) return html.replace(/<style[\s\S]*?<\/style>/gi, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  }
  if (payload.body && payload.body.data) return decodeBase64Url(payload.body.data);
  return "";
}

function parseFromHeader(value) {
  if (!value) return { name: "", email: "" };
  const match = value.match(/^\s*(?:"?([^"<]*)"?\s*)?<?([^<>\s]+@[^<>\s]+)>?\s*$/);
  if (!match) return { name: "", email: value.trim() };
  return { name: (match[1] || "").trim(), email: match[2].trim() };
}

function getHeader(headers, name) {
  const h = (headers || []).find(x => x.name.toLowerCase() === name.toLowerCase());
  return h ? h.value : "";
}

class GmailClient {
  constructor(serviceAccount, mailbox) {
    this.serviceAccount = serviceAccount;
    this.mailbox = mailbox;
    this.accessToken = null;
    this.tokenExpiresAt = 0;
    this.labelId = null;
  }

  async getAccessToken() {
    if (this.accessToken && Date.now() < this.tokenExpiresAt - 60_000) return this.accessToken;
    const assertion = signServiceAccountJwt(this.serviceAccount, this.mailbox);
    const res = await fetch(TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion })
    });
    if (!res.ok) throw new Error(`Gmail auth failed (${res.status}): ${await res.text()}`);
    const json = await res.json();
    this.accessToken = json.access_token;
    this.tokenExpiresAt = Date.now() + json.expires_in * 1000;
    return this.accessToken;
  }

  async api(pathAndQuery, opts) {
    const token = await this.getAccessToken();
    const res = await fetch(`https://gmail.googleapis.com/gmail/v1/users/me${pathAndQuery}`, {
      ...opts,
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(opts && opts.headers) }
    });
    if (!res.ok) throw new Error(`Gmail API ${pathAndQuery} failed (${res.status}): ${await res.text()}`);
    return res.status === 204 ? null : res.json();
  }

  async ensureLabel(labelName) {
    if (this.labelId) return this.labelId;
    const { labels } = await this.api("/labels");
    const existing = (labels || []).find(l => l.name === labelName);
    if (existing) { this.labelId = existing.id; return this.labelId; }
    const created = await this.api("/labels", {
      method: "POST",
      body: JSON.stringify({ name: labelName, labelListVisibility: "labelShow", messageListVisibility: "show" })
    });
    this.labelId = created.id;
    return this.labelId;
  }

  async listUnprocessed(labelName) {
    const q = encodeURIComponent(`is:unread -label:${labelName}`);
    const result = await this.api(`/messages?q=${q}&maxResults=20`);
    return result.messages || [];
  }

  async getFullMessage(id) {
    return this.api(`/messages/${id}?format=full`);
  }

  async markProcessed(id, labelId) {
    await this.api(`/messages/${id}/modify`, {
      method: "POST",
      body: JSON.stringify({ addLabelIds: [labelId], removeLabelIds: ["UNREAD"] })
    });
  }
}

function buildConfigFromEnv() {
  const keyPath = process.env.GMAIL_SERVICE_ACCOUNT_KEY_PATH;
  const mailbox = process.env.GMAIL_HELPDESK_EMAIL;
  if (!keyPath || !mailbox) return null;
  if (!fs.existsSync(keyPath)) {
    console.warn(`[email-ingest] GMAIL_SERVICE_ACCOUNT_KEY_PATH is set but file not found: ${keyPath}`);
    return null;
  }
  const serviceAccount = JSON.parse(fs.readFileSync(keyPath, "utf8"));
  return {
    serviceAccount,
    mailbox,
    labelName: process.env.GMAIL_LABEL_NAME || "ITSM-Processed",
    pollIntervalMs: Number(process.env.GMAIL_POLL_INTERVAL_MS) || 60_000
  };
}

// db: the shared node:sqlite handle. createTicketRecord: the shared ticket-creation function from server.js.
function startEmailPolling(db, createTicketRecord) {
  const config = buildConfigFromEnv();
  if (!config) {
    console.log('[email-ingest] Disabled — set GMAIL_SERVICE_ACCOUNT_KEY_PATH and GMAIL_HELPDESK_EMAIL to enable "email a ticket" support.');
    return;
  }

  const client = new GmailClient(config.serviceAccount, config.mailbox);
  console.log(`[email-ingest] Polling ${config.mailbox} every ${config.pollIntervalMs / 1000}s for new helpdesk emails.`);

  async function pollOnce() {
    try {
      const labelId = await client.ensureLabel(config.labelName);
      const messages = await client.listUnprocessed(config.labelName);
      for (const { id: messageId } of messages) {
        const already = db.prepare("SELECT ticket_id FROM email_tickets WHERE gmail_message_id = ?").get(messageId);
        if (already) { await client.markProcessed(messageId, labelId); continue; }

        const full = await client.getFullMessage(messageId);
        const headers = full.payload ? full.payload.headers : [];
        const from = parseFromHeader(getHeader(headers, "From"));
        const subject = getHeader(headers, "Subject") || "(no subject)";
        const body = extractBody(full.payload).slice(0, 5000);
        const requester = from.name ? `${from.name} <${from.email}>` : from.email;

        try {
          const ticketId = createTicketRecord(
            { title: subject, description: body, requester, type: "Incident", category: "Other", priority: "Medium" },
            `Created automatically from an email sent to the helpdesk inbox by ${from.email || "an unknown sender"}.`
          );
          db.prepare("INSERT INTO email_tickets (gmail_message_id, ticket_id, from_address, created_at) VALUES (?, ?, ?, ?)")
            .run(messageId, ticketId, from.email, Date.now());
          console.log(`[email-ingest] Created ${ticketId} from email by ${from.email}.`);
        } catch (e) {
          console.error(`[email-ingest] Failed to create ticket from message ${messageId}:`, e.userMessage || e.message);
        }
        await client.markProcessed(messageId, labelId);
      }
    } catch (e) {
      console.error("[email-ingest] Poll failed:", e.message);
    }
  }

  pollOnce();
  setInterval(pollOnce, config.pollIntervalMs);
}

module.exports = { startEmailPolling };
