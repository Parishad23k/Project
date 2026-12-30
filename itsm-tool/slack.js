// Slack integration for the ITSM tool:
//   1. Outgoing notifications (ticket created / status changed) via an Incoming Webhook.
//   2. Inbound ticket creation via a Slash Command (e.g. "/newticket <description>").
// No npm packages — node:crypto for signature verification, built-in fetch for the webhook POST.
//
// REQUIRED SETUP (see README.md) — until these exist, each half is a no-op:
//   Outgoing notifications:
//     1. In Slack: create/open your app -> Features -> Incoming Webhooks -> Add New
//        Webhook to Workspace, pick the channel.
//     2. Copy the webhook URL into SLACK_WEBHOOK_URL in .env.
//   Inbound "/newticket" slash command:
//     1. Same Slack app -> Features -> Slash Commands -> Create New Command.
//        Command: /newticket   Request URL: https://<this-server>/api/slack/command
//     2. Basic Information -> App Credentials -> copy the Signing Secret into
//        SLACK_SIGNING_SECRET in .env.
//     3. Reinstall the app to the workspace if Slack prompts you to.
//   Restart the server after editing .env.
//
// Env vars are read per-call (not cached at require time) so this module doesn't
// care whether it's required before or after server.js loads .env.

const crypto = require("node:crypto");

function webhookUrl() { return process.env.SLACK_WEBHOOK_URL || null; }
function signingSecret() { return process.env.SLACK_SIGNING_SECRET || null; }

function logStatus() {
  console.log(webhookUrl()
    ? "[slack] Outgoing notifications enabled."
    : "[slack] Outgoing notifications disabled — set SLACK_WEBHOOK_URL to enable.");
  console.log(signingSecret()
    ? '[slack] "/newticket" slash command enabled.'
    : '[slack] Slash command disabled — set SLACK_SIGNING_SECRET to enable "/newticket" from Slack.');
}

async function notify(text) {
  const url = webhookUrl();
  if (!url) return;
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text })
    });
    if (!res.ok) console.error(`[slack] Webhook post failed (${res.status}): ${await res.text()}`);
  } catch (e) {
    console.error("[slack] Webhook post error:", e.message);
  }
}

function isSlashCommandEnabled() {
  return !!signingSecret();
}

// Verifies the request actually came from Slack. rawBody must be the exact bytes
// received (the signature is HMAC-SHA256 of "v0:{timestamp}:{raw body}" with the
// signing secret). Rejects timestamps older than 5 minutes to block replay of a
// captured request.
function verifySlackRequest(headers, rawBody) {
  const secret = signingSecret();
  if (!secret) return false;
  const timestamp = headers["x-slack-request-timestamp"];
  const signature = headers["x-slack-signature"];
  if (!timestamp || !signature) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const expected = "v0=" + crypto.createHmac("sha256", secret).update(`v0:${timestamp}:${rawBody}`).digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function parseFormBody(rawBody) {
  const out = {};
  for (const pair of rawBody.split("&")) {
    if (!pair) continue;
    const idx = pair.indexOf("=");
    const key = idx === -1 ? pair : pair.slice(0, idx);
    const value = idx === -1 ? "" : pair.slice(idx + 1);
    out[decodeURIComponent(key)] = decodeURIComponent(value.replace(/\+/g, " "));
  }
  return out;
}

module.exports = { notify, isSlashCommandEnabled, verifySlackRequest, parseFormBody, logStatus };
