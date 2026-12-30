const { DatabaseSync } = require("node:sqlite");
const crypto = require("node:crypto");
const path = require("node:path");
const fs = require("node:fs");

const DATA_DIR = path.join(__dirname, "data");
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, "itsm.db"));

const EMAIL_DOMAIN = "zerodhafundhouse.com";

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    email TEXT,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('agent','admin','superadmin','employee')),
    must_change_password INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT,
    requester TEXT NOT NULL,
    requester_user_id INTEGER,
    requester_department TEXT,
    assignee_user_id INTEGER,
    type TEXT NOT NULL,
    category TEXT NOT NULL,
    priority TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    closed_at INTEGER,
    resolution_note TEXT,
    FOREIGN KEY (assignee_user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS ticket_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT NOT NULL,
    at INTEGER NOT NULL,
    message TEXT NOT NULL,
    actor_id INTEGER,
    actor_name TEXT,
    FOREIGN KEY (ticket_id) REFERENCES tickets(id)
  );

  CREATE TABLE IF NOT EXISTS email_tickets (
    gmail_message_id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL,
    from_address TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS ticket_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT NOT NULL,
    at INTEGER NOT NULL,
    author_id INTEGER,
    author_name TEXT,
    body TEXT NOT NULL,
    is_internal INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (ticket_id) REFERENCES tickets(id)
  );
`);

// Schema migration: add email to a users table created before this column existed.
const userCols = db.prepare("PRAGMA table_info(users)").all();
if (!userCols.some(c => c.name === "email")) {
  db.exec("ALTER TABLE users ADD COLUMN email TEXT");
}

// Schema migration: add actor attribution to a ticket_log table created before these columns existed.
const ticketLogCols = db.prepare("PRAGMA table_info(ticket_log)").all();
if (!ticketLogCols.some(c => c.name === "actor_id")) {
  db.exec("ALTER TABLE ticket_log ADD COLUMN actor_id INTEGER");
}
if (!ticketLogCols.some(c => c.name === "actor_name")) {
  db.exec("ALTER TABLE ticket_log ADD COLUMN actor_name TEXT");
}

// Schema migration: add resolution-tracking / reopen-tracking columns to a tickets table
// created before the New/In Progress/On Hold/Resolved/Closed status workflow existed.
const ticketCols = db.prepare("PRAGMA table_info(tickets)").all();
if (!ticketCols.some(c => c.name === "resolved_at")) {
  db.exec("ALTER TABLE tickets ADD COLUMN resolved_at INTEGER");
}
if (!ticketCols.some(c => c.name === "resolved_by_name")) {
  db.exec("ALTER TABLE tickets ADD COLUMN resolved_by_name TEXT");
}
if (!ticketCols.some(c => c.name === "reopened")) {
  db.exec("ALTER TABLE tickets ADD COLUMN reopened INTEGER NOT NULL DEFAULT 0");
}

// Data migration: the ticket workflow's "Reopened" status was folded into "In Progress" (tracked
// instead via the reopened flag above) — update any tickets created under that old status name so
// they remain valid under the current state machine.
db.exec("UPDATE tickets SET status = 'In Progress', reopened = 1 WHERE status = 'Reopened'");

// Data migration: the ticket workflow's "New" status was renamed back to "Open" — update any
// tickets created under the old status name so they remain valid under the current state machine.
db.exec("UPDATE tickets SET status = 'Open' WHERE status = 'New'");

// Schema migration (still needed): users keep a single Department (added last session) — reused
// unchanged here for both IT staff and, as of this session, ordinary employee accounts too.
const usersColsForDept = db.prepare("PRAGMA table_info(users)").all();
if (!usersColsForDept.some(c => c.name === "department")) {
  db.exec("ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT 'Technology'");
  db.exec("UPDATE users SET department = 'Technology'");
}
if (usersColsForDept.some(c => c.name === "assignment_groups")) {
  db.exec("ALTER TABLE users DROP COLUMN assignment_groups");
}

// Schema migration: RETIRE last session's "ticket handling department" (tickets.department,
// auto-routed from category, used to filter Assigned To). That model conflated two different
// things — who the requester is/where they work vs. who handles the ticket — and is replaced
// below by requester_user_id/requester_department (purely informational, snapshotted at
// creation) plus a single default-assignee mechanism with NO department filtering at all.
if (ticketCols.some(c => c.name === "department")) {
  db.exec("ALTER TABLE tickets DROP COLUMN department");
}

// Schema migration: add requester identity/department snapshot columns to a tickets table
// created before they existed (CREATE TABLE above already includes them for a fresh DB).
if (!ticketCols.some(c => c.name === "requester_user_id")) {
  db.exec("ALTER TABLE tickets ADD COLUMN requester_user_id INTEGER");
}
if (!ticketCols.some(c => c.name === "requester_department")) {
  db.exec("ALTER TABLE tickets ADD COLUMN requester_department TEXT");
}

// Schema migration: a single designated default assignee (the IT admin new tickets are
// auto-assigned to) — at most one user may hold this at a time, enforced in server.js whenever
// it's changed, not by a DB constraint. Seeded onto "Parishad Karki", the sole existing
// Manager-tier account, the first time this column is added.
if (!usersColsForDept.some(c => c.name === "is_default_assignee")) {
  db.exec("ALTER TABLE users ADD COLUMN is_default_assignee INTEGER NOT NULL DEFAULT 0");
  db.prepare("UPDATE users SET is_default_assignee = 1 WHERE email = ?").run(`parishad@${EMAIL_DOMAIN}`);
}

// Schema migration: rebuild the table if its role CHECK constraint predates the 'superadmin'
// tier or the new 'employee' account type. SQLite can't ALTER a CHECK constraint in place, so
// this copies existing rows into a fresh table. Runs AFTER the department/is_default_assignee
// ALTERs above, so both columns always exist on users_old_v1 by now and must be carried through
// explicitly here — otherwise this rebuild would silently drop them.
const usersTableDef = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='users'").get();
if (usersTableDef && (!usersTableDef.sql.includes("superadmin") || !usersTableDef.sql.includes("'employee'"))) {
  // tickets.assignee_user_id has a FK into users(id); SQLite's own recommended
  // procedure for rebuilding a referenced table is to disable FK checks for the swap.
  db.exec("PRAGMA foreign_keys = OFF;");
  // Without this, SQLite's modern (non-legacy) ALTER TABLE RENAME auto-rewrites OTHER tables'
  // stored FOREIGN KEY text to follow the rename — so tickets' "REFERENCES users(id)" would
  // silently become "REFERENCES users_old_v1(id)" and stay broken after users_old_v1 is dropped
  // below (this bit the very first run of this migration in this project). legacy_alter_table
  // suppresses that auto-rewrite, so tickets' FK text never changes.
  db.exec("PRAGMA legacy_alter_table = ON;");
  // A users_old_v1 left over from an earlier INTERRUPTED run of this same migration (e.g. the
  // process was killed mid-migration) would otherwise block the rename below with "already
  // another table with this name" — safe to drop: it only ever exists transiently mid-migration
  // in a successful run, so its presence here always means a stale, orphaned leftover.
  db.exec("DROP TABLE IF EXISTS users_old_v1;");
  db.exec(`
    ALTER TABLE users RENAME TO users_old_v1;
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE NOT NULL,
      email TEXT,
      salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('agent','admin','superadmin','employee')),
      must_change_password INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      department TEXT NOT NULL DEFAULT 'Technology',
      is_default_assignee INTEGER NOT NULL DEFAULT 0
    );
    INSERT INTO users (id, name, email, salt, password_hash, role, must_change_password, created_at, department, is_default_assignee)
      SELECT id, name, email, salt, password_hash, role, must_change_password, created_at, department, is_default_assignee FROM users_old_v1;
    DROP TABLE users_old_v1;
  `);
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA legacy_alter_table = OFF;");
}

// Self-healing migration: repair a `tickets` table whose FOREIGN KEY got auto-rewritten to
// "users_old_v1" by an earlier (buggy) run of the users-rebuild migration above, before the
// legacy_alter_table fix existed — every INSERT/UPDATE on tickets.assignee_user_id fails once
// that stale target table is gone. Rebuilds tickets with the FK correctly pointing at "users",
// carrying every current column through explicitly (safe to run unconditionally — it's a no-op
// data-preserving copy when the FK is already correct... but only actually needed/triggered when
// broken, checked via the FK's stored target table name).
const ticketsFk = db.prepare("PRAGMA foreign_key_list(tickets)").all();
if (ticketsFk.some(fk => fk.table !== "users")) {
  db.exec("PRAGMA foreign_keys = OFF;");
  db.exec("PRAGMA legacy_alter_table = ON;");
  const ticketColsNow = db.prepare("PRAGMA table_info(tickets)").all().map(c => c.name);
  const colList = ticketColsNow.join(", ");
  db.exec(`
    ALTER TABLE tickets RENAME TO tickets_old_v1;
    CREATE TABLE tickets (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT,
      requester TEXT NOT NULL,
      requester_user_id INTEGER,
      requester_department TEXT,
      assignee_user_id INTEGER,
      type TEXT NOT NULL,
      category TEXT NOT NULL,
      priority TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      closed_at INTEGER,
      resolution_note TEXT,
      resolved_at INTEGER,
      resolved_by_name TEXT,
      reopened INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY (assignee_user_id) REFERENCES users(id)
    );
    INSERT INTO tickets (${colList})
      SELECT ${colList} FROM tickets_old_v1;
    DROP TABLE tickets_old_v1;
  `);
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA legacy_alter_table = OFF;");
}

// Backfill accounts created before email was required, using firstname@domain as a best guess.
const missingEmail = db.prepare("SELECT id, name FROM users WHERE email IS NULL OR email = ''").all();
for (const u of missingEmail) {
  const local = u.name.trim().split(/\s+/)[0].toLowerCase();
  db.prepare("UPDATE users SET email = ? WHERE id = ?").run(`${local}@${EMAIL_DOMAIN}`, u.id);
}
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)");

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function genTempPassword() {
  return crypto.randomBytes(9).toString("base64").replace(/[+/=]/g, "x");
}

function isValidCorpEmail(email) {
  const re = new RegExp(`^[^\\s@]+@${EMAIL_DOMAIN.replace(/\./g, "\\.")}$`, "i");
  return re.test(String(email || ""));
}

function createUser(name, email, role, plainPassword, department) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashPassword(plainPassword, salt);
  db.prepare(
    `INSERT INTO users (name, email, salt, password_hash, role, must_change_password, created_at, department) VALUES (?, ?, ?, ?, ?, 1, ?, ?)`
  ).run(name, email.toLowerCase(), salt, hash, role, Date.now(), department || "Technology");
}

// Snapshot BEFORE any seeding below, so the "first run" check isn't thrown off
// by the Super Admin row we're about to add.
const wasFreshInstall = db.prepare("SELECT COUNT(*) AS n FROM users").get().n === 0;

// Fixed break-glass Super Admin account. Login is "zfh" (not an email) — seeded
// unconditionally so it exists even on a database that already has other accounts.
// SECURITY NOTE: this password is hardcoded in source, not generated or rotated.
// Treat it as a recovery-only credential and consider rotating/retiring it (via
// "Manage IT Team" -> Reset Password) once normal accounts are working.
const SUPERADMIN_LOGIN = "zfh";
const SUPERADMIN_PASSWORD = "Zamc@560028";
const existingSuperadmin = db.prepare("SELECT id FROM users WHERE email = ?").get(SUPERADMIN_LOGIN);
if (!existingSuperadmin) {
  createUser("Super Admin", SUPERADMIN_LOGIN, "superadmin", SUPERADMIN_PASSWORD);
  db.prepare("UPDATE users SET must_change_password = 0 WHERE email = ?").run(SUPERADMIN_LOGIN);
  console.log(`\nCreated fixed Super Admin recovery account. Login: "${SUPERADMIN_LOGIN}" (case-insensitive), password as configured in db.js.\n`);
}

// Seed default IT staff on first run only.
if (wasFreshInstall) {
  const seeds = [
    { name: "Parishad Karki", email: `parishad@${EMAIL_DOMAIN}`, role: "admin", department: "Technology" },
    { name: "Deepak Sharma", email: `deepak@${EMAIL_DOMAIN}`, role: "agent", department: "Technology" }
  ];
  console.log("\n=== First run: created IT staff accounts ===");
  console.log("Temporary passwords below are shown ONCE. Log in and change them immediately.\n");
  for (const s of seeds) {
    const temp = genTempPassword();
    createUser(s.name, s.email, s.role, temp, s.department);
    console.log(`  ${s.name} <${s.email}>  (${s.role})  temp password: ${temp}`);
  }
  console.log("\n=============================================\n");
  // Parishad Karki (the sole seeded Manager-tier account) starts as the default assignee new
  // tickets auto-route to — a Manager/Administrator can hand this off later.
  db.prepare("UPDATE users SET is_default_assignee = 1 WHERE email = ?").run(`parishad@${EMAIL_DOMAIN}`);
}

module.exports = { db, hashPassword, genTempPassword, createUser, isValidCorpEmail, EMAIL_DOMAIN };
