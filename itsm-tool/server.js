const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { db, hashPassword, genTempPassword, createUser, isValidCorpEmail, EMAIL_DOMAIN } = require("./db.js");
const { startEmailPolling } = require("./email-ingest.js");
const slack = require("./slack.js");

// Minimal .env loader (KEY=VALUE per line) — no dotenv dependency. Real
// environment variables always win; this only fills in what's not already set.
const envPath = path.join(__dirname, ".env");
if (fs.existsSync(envPath)) {
  for (const line of fs.readFileSync(envPath, "utf8").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim();
    if (!(key in process.env)) process.env[key] = value;
  }
}

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

const SLA_HOURS = { Critical: 0.25, High: 1, Medium: 4, Low: 72 };
const PRIORITIES = ["Critical", "High", "Medium", "Low"];
const TYPES = ["Incident", "Service Request"];
const CATEGORIES = ["Laptop/Desktop", "Mouse/Keyboard", "Monitor/Display", "Printer", "Software/Application", "Network/WiFi/VPN", "Email/Collaboration", "Access/Account", "Other"];
const STATUSES = ["Open", "In Progress", "On Hold", "Resolved", "Closed"];
// Closed's only listed transition (back to "In Progress") is reached exclusively via the
// dedicated Reopen Ticket action, never via a free status dropdown — see handleUpdateStatus.
// Resolved's only reopen target is "Open" (never "In Progress" directly) — whoever picks the
// ticket back up moves it to "In Progress" manually once they start working it.
const TRANSITIONS = {
  "Open": ["In Progress", "On Hold", "Resolved"],
  "In Progress": ["On Hold", "Resolved"],
  "On Hold": ["Open", "In Progress", "Resolved"],
  "Resolved": ["Open", "Closed"],
  "Closed": ["In Progress"]
};
const TERMINAL = ["Resolved", "Closed"];
const VALID_ROLES = ["agent", "admin", "superadmin"]; // IT-staff tiers only — never "employee"
const ROLE_TIER = { agent: 1, admin: 2, superadmin: 3 }; // Admin < Manager < Super Admin
const STAFF_ROLES = ["agent", "admin", "superadmin"];
function isStaff(user) { return !!user && STAFF_ROLES.includes(user.role); }

// ---------- Department model ----------
// Department describes a PERSON (which of the company's 13 departments they belong to) — used
// for both IT staff and, as of this session, ordinary employee accounts. It is explicitly NOT a
// property of a ticket and never filters or influences who handles a ticket — see the Requester
// Department / Assigned To split below. (An earlier version of this app conflated the two —
// a "ticket handling department" auto-routed from category, used to filter Assigned To — that
// model has been retired; do not resurrect it.)
const DEPARTMENTS = [
  "Management", "Legal and Compliance", "Operations", "Product Management", "Risk",
  "Research Analyst", "Business", "Customer Experience", "Design", "Technology",
  "People", "Investments", "Finance"
];

function defaultAssignee() {
  return db.prepare("SELECT id, name FROM users WHERE is_default_assignee = 1 LIMIT 1").get() || null;
}

// ---------- login rate-limiting ----------
// In-memory only (fine for a single-process, small-team tool). Tracks failed
// attempts per email and per IP separately so a lockout on one account can't
// be trivially routed around by trying another, or vice versa.
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_LOCKOUT_MS = 15 * 60 * 1000;
const loginAttempts = new Map(); // key -> { count, firstAttemptAt, lockedUntil }

function loginLockedUntil(key) {
  const rec = loginAttempts.get(key);
  if (!rec) return 0;
  return rec.lockedUntil && Date.now() < rec.lockedUntil ? rec.lockedUntil : 0;
}

function recordFailedLogin(key) {
  const now = Date.now();
  let rec = loginAttempts.get(key);
  if (!rec || now - rec.firstAttemptAt > LOGIN_WINDOW_MS) rec = { count: 0, firstAttemptAt: now, lockedUntil: 0 };
  rec.count += 1;
  if (rec.count >= LOGIN_MAX_ATTEMPTS) rec.lockedUntil = now + LOGIN_LOCKOUT_MS;
  loginAttempts.set(key, rec);
}

function clearLoginAttempts(key) {
  loginAttempts.delete(key);
}

setInterval(() => {
  const now = Date.now();
  for (const [key, rec] of loginAttempts) {
    if (now - rec.firstAttemptAt > LOGIN_WINDOW_MS && now > rec.lockedUntil) loginAttempts.delete(key);
  }
}, 5 * 60 * 1000);

function superadminCount(excludeId) {
  const rows = db.prepare("SELECT id FROM users WHERE role = 'superadmin'").all();
  return rows.filter(r => r.id !== excludeId).length;
}

// ---------- helpers ----------

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const out = {};
  header.split(";").forEach(pair => {
    const idx = pair.indexOf("=");
    if (idx === -1) return;
    out[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
  });
  return out;
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    let size = 0;
    req.on("data", chunk => {
      size += chunk.length;
      if (size > 1_000_000) { reject(new Error("Body too large")); req.destroy(); return; }
      data += chunk;
    });
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

async function readJsonBody(req) {
  const data = await readRawBody(req);
  if (!data) return {};
  try { return JSON.parse(data); } catch (e) { throw new Error("Invalid JSON"); }
}

function getSessionUser(req) {
  const cookies = parseCookies(req);
  const token = cookies.sid;
  if (!token) return null;
  const session = db.prepare("SELECT * FROM sessions WHERE token = ?").get(token);
  if (!session || session.expires_at < Date.now()) return null;
  // Includes email — required so createTicketRecord can identify a logged-in requester by email.
  // (A prior version of this query omitted email; that was a latent bug, fixed here since this
  // feature now depends on it directly.)
  const user = db.prepare("SELECT id, name, email, role, must_change_password, department FROM users WHERE id = ?").get(session.user_id);
  return user || null;
}

function createSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  const now = Date.now();
  db.prepare("INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)")
    .run(token, userId, now, now + SESSION_TTL_MS);
  return token;
}

function nextTicketId() {
  const row = db.prepare("SELECT value FROM counters WHERE name = 'ticket'").get();
  const next = (row ? row.value : 0) + 1;
  if (row) db.prepare("UPDATE counters SET value = ? WHERE name = 'ticket'").run(next);
  else db.prepare("INSERT INTO counters (name, value) VALUES ('ticket', ?)").run(next);
  return "INC-" + String(next).padStart(4, "0");
}

// actor is the acting user ({id, name}) or null for actions with no logged-in actor
// (public ticket intake, the email-to-ticket poller).
function addLog(ticketId, message, actor) {
  db.prepare("INSERT INTO ticket_log (ticket_id, at, message, actor_id, actor_name) VALUES (?, ?, ?, ?, ?)")
    .run(ticketId, Date.now(), message, actor ? actor.id : null, actor ? actor.name : null);
}

function userPublic(u) {
  return { id: u.id, name: u.name, email: u.email, role: u.role, department: u.department };
}

function ticketPublic(t, assigneeName) {
  return {
    id: t.id,
    title: t.title,
    description: t.description,
    // Flat fields kept for backward compatibility with existing table/search/CSV code that reads
    // t.requester / t.assignee / t.assigneeUserId directly.
    requester: t.requester,
    assignee: assigneeName || "Unassigned",
    assigneeUserId: t.assignee_user_id || null,
    // Requester is the employee who raised it (snapshotted at creation) — purely informational,
    // never filters who can handle the ticket. Null fields for an anonymous/legacy submitter.
    requesterInfo: {
      id: t.requester_user_id || null,
      name: t.requester,
      department: t.requester_department || null
    },
    assignedTo: {
      id: t.assignee_user_id || null,
      name: assigneeName || null
    },
    type: t.type,
    category: t.category,
    priority: t.priority,
    status: t.status,
    createdAt: t.created_at,
    closedAt: t.closed_at,
    resolutionNote: t.resolution_note,
    resolvedAt: t.resolved_at,
    resolvedByName: t.resolved_by_name,
    reopened: !!t.reopened,
    slaHours: SLA_HOURS[t.priority],
    dueAt: t.created_at + SLA_HOURS[t.priority] * 3600 * 1000
  };
}

function withLogs(ticket) {
  const logs = db.prepare("SELECT at, message, actor_name AS actorName FROM ticket_log WHERE ticket_id = ? ORDER BY at ASC").all(ticket.id);
  const comments = db.prepare("SELECT id, at, author_name AS authorName, body, is_internal AS isInternal FROM ticket_comments WHERE ticket_id = ? ORDER BY at ASC").all(ticket.id)
    .map(c => ({ ...c, isInternal: !!c.isInternal }));
  return { ...ticket, log: logs, comments };
}

// ---------- route handlers ----------

async function handleLogin(req, res) {
  const body = await readJsonBody(req);
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const ip = req.socket.remoteAddress || "unknown";
  const emailKey = "email:" + email;
  const ipKey = "ip:" + ip;

  const lockedUntil = Math.max(loginLockedUntil(emailKey), loginLockedUntil(ipKey));
  if (lockedUntil) {
    const waitMin = Math.ceil((lockedUntil - Date.now()) / 60000);
    return sendJson(res, 429, { error: `Too many failed login attempts. Try again in ${waitMin} minute(s).` });
  }

  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
  const hash = user ? hashPassword(password, user.salt) : null;
  if (!user || hash !== user.password_hash) {
    recordFailedLogin(emailKey);
    recordFailedLogin(ipKey);
    return sendJson(res, 401, { error: "Invalid email or password." });
  }

  clearLoginAttempts(emailKey);
  clearLoginAttempts(ipKey);
  const token = createSession(user.id);
  res.setHeader("Set-Cookie", `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`);
  sendJson(res, 200, { id: user.id, name: user.name, email: user.email, role: user.role, department: user.department, mustChangePassword: !!user.must_change_password });
}

// Public — self-registration for ordinary employees (distinct from IT-staff accounts, which are
// provisioned by a Manager/Administrator via "Manage IT Team"). Always creates role: "employee"
// regardless of any input; never lets this endpoint create agent/admin/superadmin. Sets its own
// password at signup, so — unlike the staff temp-password flow — must_change_password is 0.
async function handleEmployeeSignup(req, res) {
  const body = await readJsonBody(req);
  const name = String(body.name || "").trim();
  const email = String(body.email || "").trim().toLowerCase();
  const department = DEPARTMENTS.includes(body.department) ? body.department : null;
  const password = String(body.password || "");
  if (!name) return sendJson(res, 400, { error: "Name is required." });
  if (!isValidCorpEmail(email)) return sendJson(res, 400, { error: `Email must be a @${EMAIL_DOMAIN} address.` });
  if (!department) return sendJson(res, 400, { error: "Please select your Department." });
  if (password.length < 8) return sendJson(res, 400, { error: "Password must be at least 8 characters." });
  const existingName = db.prepare("SELECT id FROM users WHERE name = ?").get(name);
  if (existingName) return sendJson(res, 409, { error: "A user with that name already exists." });
  const existingEmail = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
  if (existingEmail) return sendJson(res, 409, { error: "An account with that email already exists." });
  createUser(name, email, "employee", password, department);
  db.prepare("UPDATE users SET must_change_password = 0 WHERE email = ?").run(email);
  const created = db.prepare("SELECT id, name, email, role, department FROM users WHERE email = ?").get(email);
  const token = createSession(created.id);
  res.setHeader("Set-Cookie", `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`);
  sendJson(res, 201, { id: created.id, name: created.name, email: created.email, role: created.role, department: created.department });
}

function handleLogout(req, res) {
  const cookies = parseCookies(req);
  if (cookies.sid) db.prepare("DELETE FROM sessions WHERE token = ?").run(cookies.sid);
  res.setHeader("Set-Cookie", "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
  sendJson(res, 200, { ok: true });
}

async function handleChangePassword(req, res, user) {
  const body = await readJsonBody(req);
  const current = String(body.currentPassword || "");
  const next = String(body.newPassword || "");
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(user.id);
  if (hashPassword(current, row.salt) !== row.password_hash) return sendJson(res, 400, { error: "Current password is incorrect." });
  if (next.length < 8) return sendJson(res, 400, { error: "New password must be at least 8 characters." });
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashPassword(next, salt);
  db.prepare("UPDATE users SET salt = ?, password_hash = ?, must_change_password = 0 WHERE id = ?").run(salt, hash, user.id);
  sendJson(res, 200, { ok: true });
}

function handleGetStaff(req, res, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const rows = db.prepare("SELECT id, name, email, role, department, is_default_assignee FROM users WHERE role != 'employee' ORDER BY name ASC").all();
  sendJson(res, 200, rows.map(r => ({ id: r.id, name: r.name, email: r.email, role: r.role, department: r.department, isDefaultAssignee: !!r.is_default_assignee })));
}

// Staff-only: for the "create ticket on behalf of an employee" picker.
function handleGetEmployees(req, res, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const rows = db.prepare("SELECT id, name, email, department FROM users WHERE role = 'employee' ORDER BY name ASC").all();
  sendJson(res, 200, rows);
}

async function handleCreateStaff(req, res, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const body = await readJsonBody(req);
  const name = String(body.name || "").trim();
  const email = String(body.email || "").trim().toLowerCase();
  const role = VALID_ROLES.includes(body.role) ? body.role : "agent";
  const department = DEPARTMENTS.includes(body.department) ? body.department : "Technology";
  if (!name) return sendJson(res, 400, { error: "Name is required." });
  if (!isValidCorpEmail(email)) return sendJson(res, 400, { error: `Email must be a @${EMAIL_DOMAIN} address.` });
  if (role === "superadmin" && superadminCount() >= 1) return sendJson(res, 409, { error: "Only one Super Admin is allowed." });
  const existingName = db.prepare("SELECT id FROM users WHERE name = ?").get(name);
  if (existingName) return sendJson(res, 409, { error: "A user with that name already exists." });
  const existingEmail = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
  if (existingEmail) return sendJson(res, 409, { error: "A user with that email already exists." });
  const temp = genTempPassword();
  createUser(name, email, role, temp, department);
  const created = db.prepare("SELECT id, name, email, role, department FROM users WHERE email = ?").get(email);
  sendJson(res, 201, { id: created.id, name: created.name, email: created.email, role: created.role, department: created.department, tempPassword: temp });
}

async function handleUpdateStaffDepartment(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const target = db.prepare("SELECT id FROM users WHERE id = ?").get(id);
  if (!target) return sendJson(res, 404, { error: "Not found." });
  const body = await readJsonBody(req);
  if (!DEPARTMENTS.includes(body.department)) return sendJson(res, 400, { error: "Invalid Department." });
  db.prepare("UPDATE users SET department = ? WHERE id = ?").run(body.department, id);
  sendJson(res, 200, { ok: true });
}

// Manager/Administrator only — reassigns which single staff member new tickets auto-route to.
async function handleSetDefaultAssignee(req, res, id, actingUser) {
  if (!actingUser || (actingUser.role !== "admin" && actingUser.role !== "superadmin")) {
    return sendJson(res, 403, { error: "Only a Manager or Administrator can change the default assignee." });
  }
  const target = db.prepare("SELECT id, role FROM users WHERE id = ?").get(id);
  if (!target || !STAFF_ROLES.includes(target.role)) return sendJson(res, 404, { error: "Not found." });
  db.prepare("UPDATE users SET is_default_assignee = 0 WHERE is_default_assignee = 1").run();
  db.prepare("UPDATE users SET is_default_assignee = 1 WHERE id = ?").run(id);
  sendJson(res, 200, { ok: true });
}

function handleUpdateStaffRole(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  return readJsonBody(req).then(body => {
    if (!VALID_ROLES.includes(body.role)) return sendJson(res, 400, { error: "Invalid role." });
    const target = db.prepare("SELECT id, role FROM users WHERE id = ?").get(id);
    if (!target) return sendJson(res, 404, { error: "Not found." });

    const isSelf = target.id === actingUser.id;
    if (isSelf) {
      if (actingUser.role === "admin") return sendJson(res, 403, { error: "Managers can't change their own role." });
      if (ROLE_TIER[body.role] > ROLE_TIER[actingUser.role]) return sendJson(res, 403, { error: "You can't promote yourself." });
    } else {
      if (target.role === "superadmin" && actingUser.role !== "superadmin") {
        return sendJson(res, 403, { error: "Only the Super Admin can change the Super Admin's role." });
      }
      if (target.role === "admin" && actingUser.role !== "superadmin") {
        return sendJson(res, 403, { error: "Only the Super Admin can change a Manager's role." });
      }
      if (target.role === "agent" && actingUser.role === "agent") {
        return sendJson(res, 403, { error: "Admins can't change another Admin's role." });
      }
    }

    if (body.role === "superadmin" && target.role !== "superadmin" && superadminCount() >= 1) {
      return sendJson(res, 409, { error: "Only one Super Admin is allowed." });
    }

    db.prepare("UPDATE users SET role = ? WHERE id = ?").run(body.role, id);
    sendJson(res, 200, { ok: true });
  });
}

function handleDeleteStaff(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  if (Number(id) === actingUser.id) return sendJson(res, 400, { error: "You can't remove your own account." });
  const target = db.prepare("SELECT id, role FROM users WHERE id = ?").get(id);
  if (!target) return sendJson(res, 404, { error: "Not found." });

  if (target.role === "superadmin") return sendJson(res, 403, { error: "The Super Admin account cannot be removed." });
  if (target.role === "admin" && actingUser.role !== "superadmin") {
    return sendJson(res, 403, { error: "Only the Super Admin can remove a Manager." });
  }
  if (target.role === "agent" && actingUser.role === "agent") {
    return sendJson(res, 403, { error: "Admins can't remove staff — only a Manager or Super Admin can." });
  }

  db.prepare("UPDATE tickets SET assignee_user_id = NULL WHERE assignee_user_id = ?").run(id);
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(id);
  db.prepare("DELETE FROM users WHERE id = ?").run(id);
  sendJson(res, 200, { ok: true });
}

function handleResetStaffPassword(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const user = db.prepare("SELECT id, name, role FROM users WHERE id = ?").get(id);
  if (!user) return sendJson(res, 404, { error: "Not found." });
  // Super Admin can reset anyone (including itself); Manager anyone but the Super Admin; Admin nobody.
  if (actingUser.role === "agent") return sendJson(res, 403, { error: "Only a Manager or the Super Admin can reset passwords." });
  if (user.role === "superadmin" && actingUser.role !== "superadmin") {
    return sendJson(res, 403, { error: "Only the Super Admin can reset the Super Admin's password." });
  }
  const temp = genTempPassword();
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashPassword(temp, salt);
  db.prepare("UPDATE users SET salt = ?, password_hash = ?, must_change_password = 1 WHERE id = ?").run(salt, hash, id);
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(id);
  sendJson(res, 200, { tempPassword: temp });
}

function staffNameMap() {
  const rows = db.prepare("SELECT id, name FROM users").all();
  const map = {};
  rows.forEach(r => { map[r.id] = r.name; });
  return map;
}

function handleGetTickets(req, res, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const rows = db.prepare("SELECT * FROM tickets ORDER BY created_at DESC").all();
  const names = staffNameMap();
  sendJson(res, 200, rows.map(t => withLogs(ticketPublic(t, names[t.assignee_user_id]))));
}

// An employee's own tickets (and, incidentally, any staff member's own filed tickets) — scoped
// by the real requester_user_id column, not the fragile name/email string-matching the staff
// dashboard's "My Tickets" still does over the full ticket list for tickets filed before this
// column existed.
function handleGetMyTickets(req, res, actingUser) {
  const rows = db.prepare("SELECT * FROM tickets WHERE requester_user_id = ? ORDER BY created_at DESC").all(actingUser.id);
  const names = staffNameMap();
  sendJson(res, 200, rows.map(t => withLogs(ticketPublic(t, names[t.assignee_user_id]))));
}

// Shared by the HTTP handler and the email-to-ticket poller. Returns the new ticket id, or throws
// Error with a .userMessage for validation failures the caller should surface.
//
// requesterAccount, when provided ({id, name, email, department}), is an AUTHENTICATED account —
// the requester's name/email/department are always taken from it, never from client-supplied
// text, and requester_user_id/requester_department are recorded as a permanent snapshot (so a
// later change to that person's own department doesn't rewrite ticket history). When absent,
// falls back to the free-text `data.requester` string (the anonymous-submitter / Slack / email
// intake paths) with requester_user_id/requester_department left null.
//
// Assigned To is likewise never accepted from the caller — every new ticket auto-assigns to
// whichever single staff member is currently the default assignee (Unassigned only as a fallback
// if none is configured). Requester Department plays no part in this decision.
function createTicketRecord(data, sourceNote, requesterAccount) {
  const title = String(data.title || "").trim();
  const priority = PRIORITIES.includes(data.priority) ? data.priority : "Medium";
  const type = TYPES.includes(data.type) ? data.type : "Incident";
  const category = CATEGORIES.includes(data.category) ? data.category : "Other";
  const description = String(data.description || "").trim();
  if (!title) { const e = new Error("Title is required."); e.userMessage = e.message; throw e; }

  let requester, requesterUserId, requesterDepartment;
  if (requesterAccount) {
    requester = `${requesterAccount.name} <${requesterAccount.email}>`;
    requesterUserId = requesterAccount.id;
    requesterDepartment = requesterAccount.department || null;
  } else {
    requester = String(data.requester || "").trim();
    if (!requester) { const e = new Error("Requester is required."); e.userMessage = e.message; throw e; }
    requesterUserId = null;
    requesterDepartment = null;
  }

  const defAssignee = defaultAssignee();
  const assigneeUserId = defAssignee ? defAssignee.id : null;

  const id = nextTicketId();
  const now = Date.now();
  db.prepare(`INSERT INTO tickets
              (id, title, description, requester, requester_user_id, requester_department, assignee_user_id, type, category, priority, status, created_at, closed_at, resolution_note)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, NULL, NULL)`)
    .run(id, title, description, requester, requesterUserId, requesterDepartment, assigneeUserId, type, category, priority, now);

  addLog(id, "Ticket created by " + requester + (sourceNote ? ". " + sourceNote : "."));
  if (requesterDepartment) addLog(id, "Requester Department: " + requesterDepartment);
  addLog(id, defAssignee ? "Ticket automatically assigned to " + defAssignee.name : "Ticket created Unassigned — no default assignee is configured.");

  slack.notify(`:ticket: *${id}* created (${priority}, ${category}) — _${title}_ — requester: ${requester}${defAssignee ? " — assigned to " + defAssignee.name : ""}`);
  return id;
}

async function handleCreateTicket(req, res) {
  const body = await readJsonBody(req);
  const sessionUser = getSessionUser(req);
  try {
    let requesterAccount = null;
    if (sessionUser && isStaff(sessionUser) && body.onBehalfOfEmployeeId) {
      // Staff explicitly creating a ticket on behalf of a selected employee (section 11).
      const emp = db.prepare("SELECT id, name, email, department FROM users WHERE id = ? AND role = 'employee'").get(Number(body.onBehalfOfEmployeeId));
      if (!emp) { const e = new Error("Unknown employee."); e.userMessage = e.message; throw e; }
      requesterAccount = emp;
    } else if (sessionUser) {
      // Any other logged-in caller (an employee filing their own ticket, or IT staff filing one
      // for themselves) — requester is always the authenticated account, never client text.
      requesterAccount = { id: sessionUser.id, name: sessionUser.name, email: sessionUser.email, department: sessionUser.department };
    }
    const id = createTicketRecord(body, null, requesterAccount);
    sendJson(res, 201, { id });
  } catch (e) {
    sendJson(res, 400, { error: e.userMessage || "Invalid ticket." });
  }
}

// Handles Slack's "/newticket" slash command. Slack POSTs application/x-www-form-urlencoded
// (not JSON) and expects a response within 3 seconds; every reply here is HTTP 200 with a
// Slack message payload — request-level rejection (bad signature) is the only non-200 case.
async function handleSlackSlashCommand(req, res) {
  const rawBody = await readRawBody(req);
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) headers[k.toLowerCase()] = v;
  if (!slack.verifySlackRequest(headers, rawBody)) return sendJson(res, 401, { error: "Invalid Slack signature." });

  const form = slack.parseFormBody(rawBody);
  const text = String(form.text || "").trim();
  const slackUser = form.user_name || form.user_id || "unknown-slack-user";
  if (!text) {
    return sendJson(res, 200, { response_type: "ephemeral", text: "Usage: `/newticket <what's wrong>` — e.g. `/newticket VPN keeps disconnecting on my laptop`" });
  }
  try {
    const title = text.split("\n")[0].slice(0, 120);
    const id = createTicketRecord(
      { title, description: text, requester: `Slack: ${slackUser}`, type: "Incident", category: "Other", priority: "Medium" },
      `Created via Slack slash command by ${slackUser}.`
    );
    sendJson(res, 200, { response_type: "ephemeral", text: `Created *${id}*: "${title}"` });
  } catch (e) {
    sendJson(res, 200, { response_type: "ephemeral", text: e.userMessage || "Couldn't create a ticket from that." });
  }
}

function getTicketOr404(res, id) {
  const t = db.prepare("SELECT * FROM tickets WHERE id = ?").get(id);
  if (!t) { sendJson(res, 404, { error: "Ticket not found." }); return null; }
  return t;
}

async function handleUpdateStatus(req, res, id, actingUser) {
  const t = getTicketOr404(res, id);
  if (!t) return;
  const body = await readJsonBody(req);
  const newStatus = body.status;
  // A normal employee may only ever perform one specific transition — reopening their OWN
  // ticket (Closed -> In Progress). Every other status change is IT-staff only.
  if (!isStaff(actingUser)) {
    const isOwnReopen = t.status === "Closed" && newStatus === "In Progress" && t.requester_user_id === actingUser.id;
    if (!isOwnReopen) return sendJson(res, 403, { error: "Not authorized." });
  }
  const allowed = TRANSITIONS[t.status] || [];
  if (!allowed.includes(newStatus)) return sendJson(res, 400, { error: "Invalid status transition." });
  const needsNote = (newStatus === "Resolved" || newStatus === "Closed") && !t.resolution_note;
  const actorLabel = actingUser ? actingUser.name : "System";
  // Closed's only allowed target is "In Progress", and it's reached exclusively through the
  // dedicated Reopen Ticket action in the UI — flag it here so it gets its own log wording and
  // sets the persistent "reopened" marker (shown in the UI without replacing the real status).
  const isReopenFromClosed = t.status === "Closed" && newStatus === "In Progress";
  const holdReason = newStatus === "On Hold" ? String(body.holdReason || "").trim() : "";
  // First time a ticket reaches Resolved, its resolved-at/resolved-by are captured permanently —
  // a later Resolved -> Closed (or a later re-resolve after a reopen) doesn't overwrite them.
  const resolvedAt = newStatus === "Resolved" && !t.resolved_at ? Date.now() : t.resolved_at;
  const resolvedByName = newStatus === "Resolved" && !t.resolved_at ? actorLabel : t.resolved_by_name;

  if (needsNote) {
    const note = String(body.resolutionNote || "").trim();
    const label = newStatus === "Resolved" ? "Resolution note is required to resolve a ticket." : "A note (what was done / reason for closing) is required to close a ticket.";
    if (!note) return sendJson(res, 400, { error: label });
    db.prepare("UPDATE tickets SET status = ?, closed_at = ?, resolution_note = ?, resolved_at = ?, resolved_by_name = ? WHERE id = ?")
      .run(newStatus, Date.now(), note, resolvedAt, resolvedByName, id);
    addLog(id, "Status changed from " + t.status + " to " + newStatus + ". " + (newStatus === "Resolved" ? "Resolution" : "Closure") + ": " + note, actingUser);
    slack.notify(`:white_check_mark: *${id}* ${t.status} → *${newStatus}* by ${actorLabel} — ${note}`);
  } else {
    const closedAt = TERMINAL.includes(newStatus) ? Date.now() : null;
    const reopened = isReopenFromClosed ? 1 : t.reopened;
    db.prepare("UPDATE tickets SET status = ?, closed_at = ?, resolved_at = ?, resolved_by_name = ?, reopened = ? WHERE id = ?")
      .run(newStatus, closedAt, resolvedAt, resolvedByName, reopened, id);
    let message;
    if (isReopenFromClosed) message = "Ticket reopened and moved to In Progress.";
    else if (newStatus === "On Hold" && holdReason) message = "Status changed from " + t.status + " to On Hold (" + holdReason + ")";
    else message = "Status changed from " + t.status + " to " + newStatus;
    addLog(id, message, actingUser);
    slack.notify(isReopenFromClosed
      ? `:leftwards_arrow_with_hook: *${id}* reopened and moved to *In Progress* by ${actorLabel}`
      : `:arrows_counterclockwise: *${id}* ${t.status} → *${newStatus}* by ${actorLabel}`);
  }
  sendJson(res, 200, { ok: true });
}

async function handleUpdatePriority(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const t = getTicketOr404(res, id);
  if (!t) return;
  if (TERMINAL.includes(t.status)) return sendJson(res, 400, { error: "Cannot change priority on a closed/resolved ticket." });
  const body = await readJsonBody(req);
  if (!PRIORITIES.includes(body.priority)) return sendJson(res, 400, { error: "Invalid priority." });
  if (body.priority === t.priority) return sendJson(res, 200, { ok: true });
  db.prepare("UPDATE tickets SET priority = ? WHERE id = ?").run(body.priority, id);
  addLog(id, "Priority changed: " + t.priority + " → " + body.priority, actingUser);
  sendJson(res, 200, { ok: true });
}

async function handleUpdateCategory(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const t = getTicketOr404(res, id);
  if (!t) return;
  const body = await readJsonBody(req);
  if (!CATEGORIES.includes(body.category)) return sendJson(res, 400, { error: "Invalid category." });
  if (body.category === t.category) return sendJson(res, 200, { ok: true });
  db.prepare("UPDATE tickets SET category = ? WHERE id = ?").run(body.category, id);
  addLog(id, "Category changed: " + t.category + " → " + body.category, actingUser);
  sendJson(res, 200, { ok: true });
}

async function handleUpdateType(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const t = getTicketOr404(res, id);
  if (!t) return;
  const body = await readJsonBody(req);
  if (!TYPES.includes(body.type)) return sendJson(res, 400, { error: "Invalid type." });
  if (body.type === t.type) return sendJson(res, 200, { ok: true });
  db.prepare("UPDATE tickets SET type = ? WHERE id = ?").run(body.type, id);
  addLog(id, "Type changed: " + t.type + " → " + body.type, actingUser);
  sendJson(res, 200, { ok: true });
}

// Assigned To has NO department/eligibility filtering at all — any IT staff account (agent/admin/
// superadmin) can be assigned, full stop. (An earlier version of this app filtered eligible
// assignees by a "ticket handling department" that has since been retired — see the Department
// model note near the top of this file.) Only staff may call this at all; a normal employee has
// no UI control for it and is rejected here regardless.
async function handleUpdateAssignee(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const t = getTicketOr404(res, id);
  if (!t) return;
  const body = await readJsonBody(req);
  const names = staffNameMap();
  let newUserId = null;
  let newName = "Unassigned";
  if (body.assigneeUserId != null) {
    newUserId = Number(body.assigneeUserId);
    const newUser = db.prepare("SELECT id, name, role FROM users WHERE id = ?").get(newUserId);
    if (!newUser || !STAFF_ROLES.includes(newUser.role)) return sendJson(res, 400, { error: "Unknown staff member." });
    newName = names[newUserId];
  }
  const oldUserId = t.assignee_user_id || null;
  if (newUserId === oldUserId) return sendJson(res, 200, { ok: true });
  const oldName = names[oldUserId] || "Unassigned";
  db.prepare("UPDATE tickets SET assignee_user_id = ? WHERE id = ?").run(newUserId, id);
  let message;
  if (newUserId === null) message = "Ticket unassigned";
  else if (oldUserId === null) message = "Ticket assigned to " + newName;
  else message = "Ticket reassigned from " + oldName + " to " + newName;
  addLog(id, message, actingUser);
  sendJson(res, 200, { ok: true });
}

function handleDeleteTicket(req, res, id, actingUser) {
  if (!isStaff(actingUser)) return sendJson(res, 403, { error: "Not authorized." });
  const t = getTicketOr404(res, id);
  if (!t) return;
  db.prepare("DELETE FROM ticket_log WHERE ticket_id = ?").run(id);
  db.prepare("DELETE FROM ticket_comments WHERE ticket_id = ?").run(id);
  db.prepare("DELETE FROM tickets WHERE id = ?").run(id);
  sendJson(res, 200, { ok: true });
}

// Two comment kinds on the same ticket: a customer-visible comment (visible to the requester and
// IT staff) and an internal note (IT staff only, never the requester). Employee accounts now give
// this a real audience: an employee may add a customer-visible comment on their OWN ticket only,
// and can never mark one internal; IT staff may comment on any ticket, either kind.
async function handleAddComment(req, res, id, actingUser) {
  const t = getTicketOr404(res, id);
  if (!t) return;
  const body = await readJsonBody(req);
  const text = String(body.body || "").trim();
  let isInternal = !!body.isInternal;
  if (!isStaff(actingUser)) {
    if (t.requester_user_id !== actingUser.id) return sendJson(res, 403, { error: "Not authorized." });
    isInternal = false;
  }
  if (!text) return sendJson(res, 400, { error: "Comment text is required." });
  db.prepare("INSERT INTO ticket_comments (ticket_id, at, author_id, author_name, body, is_internal) VALUES (?, ?, ?, ?, ?, ?)")
    .run(id, Date.now(), actingUser.id, actingUser.name, text, isInternal ? 1 : 0);
  addLog(id, isInternal ? "Internal note added" : "Comment added", actingUser);
  sendJson(res, 201, { ok: true });
}

// ---------- static file serving ----------

const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml" };

function serveStatic(req, res, pathname) {
  let filePath = pathname === "/" ? "/index.html" : pathname;
  filePath = path.join(PUBLIC_DIR, filePath);
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); res.end("Forbidden"); return; }
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404); res.end("Not found"); return; }
    const ext = path.extname(filePath);
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    res.end(data);
  });
}

// ---------- router ----------

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    const pathname = url.pathname;
    const user = getSessionUser(req);

    if (!pathname.startsWith("/api/")) return serveStatic(req, res, pathname);

    if (pathname === "/api/login" && req.method === "POST") return handleLogin(req, res);
    if (pathname === "/api/logout" && req.method === "POST") return handleLogout(req, res);
    if (pathname === "/api/employee/signup" && req.method === "POST") return handleEmployeeSignup(req, res);

    if (pathname === "/api/tickets" && req.method === "POST") return handleCreateTicket(req, res);
    if (pathname === "/api/slack/command" && req.method === "POST") return handleSlackSlashCommand(req, res);

    // Everything else under /api requires a logged-in account — staff OR employee. Individual
    // handlers reject non-staff callers themselves where the action is IT-staff only.
    if (!user) return sendJson(res, 401, { error: "Not logged in." });

    if (pathname === "/api/me" && req.method === "GET") return sendJson(res, 200, userPublic(user));
    if (pathname === "/api/me/password" && req.method === "POST") return handleChangePassword(req, res, user);
    if (pathname === "/api/my-tickets" && req.method === "GET") return handleGetMyTickets(req, res, user);

    if (pathname === "/api/staff" && req.method === "GET") return handleGetStaff(req, res, user);
    if (pathname === "/api/employees" && req.method === "GET") return handleGetEmployees(req, res, user);
    if (pathname === "/api/tickets" && req.method === "GET") return handleGetTickets(req, res, user);

    let m;
    if ((m = pathname.match(/^\/api\/tickets\/([^/]+)\/status$/)) && req.method === "PATCH") return handleUpdateStatus(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/tickets\/([^/]+)\/priority$/)) && req.method === "PATCH") return handleUpdatePriority(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/tickets\/([^/]+)\/category$/)) && req.method === "PATCH") return handleUpdateCategory(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/tickets\/([^/]+)\/type$/)) && req.method === "PATCH") return handleUpdateType(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/tickets\/([^/]+)\/assignee$/)) && req.method === "PATCH") return handleUpdateAssignee(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/tickets\/([^/]+)\/comments$/)) && req.method === "POST") return handleAddComment(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/tickets\/([^/]+)$/)) && req.method === "DELETE") return handleDeleteTicket(req, res, m[1], user);

    // Staff management: open to all three IT-staff roles per current design (each handler applies
    // its own finer-grained tier checks); never reachable by an employee account.
    if (pathname === "/api/staff" && req.method === "POST") return handleCreateStaff(req, res, user);
    if ((m = pathname.match(/^\/api\/staff\/(\d+)\/role$/)) && req.method === "PATCH") return handleUpdateStaffRole(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/staff\/(\d+)\/department$/)) && req.method === "PATCH") return handleUpdateStaffDepartment(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/staff\/(\d+)\/default-assignee$/)) && req.method === "PATCH") return handleSetDefaultAssignee(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/staff\/(\d+)\/reset-password$/)) && req.method === "POST") return handleResetStaffPassword(req, res, m[1], user);
    if ((m = pathname.match(/^\/api\/staff\/(\d+)$/)) && req.method === "DELETE") return handleDeleteStaff(req, res, m[1], user);

    sendJson(res, 404, { error: "Not found." });
  } catch (e) {
    console.error(e);
    sendJson(res, 500, { error: "Server error." });
  }
});

server.listen(PORT, () => {
  console.log(`Zerodha Fund House ITSM server running at http://localhost:${PORT}`);
  startEmailPolling(db, createTicketRecord);
  slack.logStatus();
});
