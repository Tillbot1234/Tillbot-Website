// Render redeploy trigger: daily quest API reward is 200 T-Coins.
import express from "express";
import { status } from "minecraft-server-util";
import pg from "pg";
import { randomBytes, scrypt as scryptCallback, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";

const app = express();
const PORT = process.env.PORT || 3000;
const HOST = "Tillbot1234.aternos.me";
const FRONTEND_ORIGIN = "https://tillbot1234.github.io";
const ADMIN_USERNAMES = new Set((process.env.ADMIN_USERNAMES || "").split(",").map(name => name.trim().toLowerCase()).filter(Boolean));
const isAdminUsername = username => ADMIN_USERNAMES.has(String(username).toLowerCase());
const scrypt = promisify(scryptCallback);
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : undefined, max: 5 });

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", FRONTEND_ORIGIN);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
app.use(express.json({ limit: "10kb" }));

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(24) UNIQUE NOT NULL,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS user_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS user_sessions_expiry_idx ON user_sessions(expires_at);
    CREATE TABLE IF NOT EXISTS tcoin_wallets (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance BIGINT NOT NULL DEFAULT 0 CHECK (balance >= 0),
      last_daily_reward DATE
    );
    CREATE TABLE IF NOT EXISTS user_ranks (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      rank_key TEXT NOT NULL DEFAULT 'player' CHECK (rank_key IN ('player','vipplus','supreme','titan')),
      purchased_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS rank_purchases (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      username VARCHAR(24) NOT NULL,
      rank_key TEXT NOT NULL CHECK (rank_key IN ('vipplus','supreme','titan')),
      price BIGINT NOT NULL,
      purchased_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS rank_purchases_date_idx ON rank_purchases(purchased_at DESC);
    ALTER TABLE user_ranks DROP CONSTRAINT IF EXISTS user_ranks_rank_key_check;
    ALTER TABLE user_ranks ADD CONSTRAINT user_ranks_rank_key_check CHECK (rank_key IN ('player','vipplus','supreme','titan'));
    ALTER TABLE rank_purchases DROP CONSTRAINT IF EXISTS rank_purchases_rank_key_check;
    ALTER TABLE rank_purchases ADD CONSTRAINT rank_purchases_rank_key_check CHECK (rank_key IN ('vipplus','supreme','titan'));
    CREATE TABLE IF NOT EXISTS supporter_applications (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      account_username VARCHAR(24) NOT NULL,
      minecraft_username VARCHAR(24) NOT NULL,
      reason TEXT NOT NULL,
      experience TEXT NOT NULL DEFAULT '',
      availability TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','rejected')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS supporter_applications_date_idx ON supporter_applications(created_at DESC);
    CREATE TABLE IF NOT EXISTS tcoin_quest_claims (
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      quest_date DATE NOT NULL,
      quest_key TEXT NOT NULL,
      reward BIGINT NOT NULL CHECK (reward > 0),
      claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, quest_date, quest_key)
    );
  `);
}
const hashToken = token => createHash("sha256").update(token).digest("hex");
async function makePasswordHash(password, salt) {
  return (await scrypt(password, salt, 64)).toString("hex");
}
function validUsername(value) {
  return typeof value === "string" && /^[A-Za-z0-9_]{3,24}$/.test(value);
}
function validPassword(value) {
  return typeof value === "string" && value.length >= 10 && value.length <= 128;
}
async function createSession(userId) {
  const token = randomBytes(32).toString("base64url");
  await pool.query(
    "INSERT INTO user_sessions(token_hash,user_id,expires_at) VALUES($1,$2,NOW()+INTERVAL '7 days')",
    [hashToken(token), userId]
  );
  return token;
}
async function requireAuth(req, res, next) {
  try {
    const token = req.get("authorization")?.match(/^Bearer (.+)$/i)?.[1];
    if (!token) return res.status(401).json({ error: "Bitte anmelden." });
    const result = await pool.query(
      "SELECT u.id,u.username FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW()",
      [hashToken(token)]
    );
    if (!result.rowCount) return res.status(401).json({ error: "Sitzung abgelaufen. Bitte erneut anmelden." });
    req.user = { ...result.rows[0], isAdmin: isAdminUsername(result.rows[0].username) };
    next();
  } catch (error) {
    console.error("Auth check failed:", error.message);
    res.status(500).json({ error: "Anmeldung gerade nicht verfügbar." });
  }
}

app.get("/healthz", (_req, res) => res.json({ ok: true }));
app.post("/api/auth/register", async (req, res) => {
  try {
    const { username, password } = req.body ?? {};
    if (!validUsername(username)) return res.status(400).json({ error: "Benutzername: 3–24 Zeichen, nur Buchstaben, Zahlen und _." });
    if (!validPassword(password)) return res.status(400).json({ error: "Das Passwort muss 10 bis 128 Zeichen lang sein." });
    const salt = randomBytes(16).toString("hex");
    const passwordHash = await makePasswordHash(password, salt);
    const result = await pool.query(
      "INSERT INTO users(username,password_salt,password_hash) VALUES($1,$2,$3) RETURNING id,username",
      [username, salt, passwordHash]
    );
    const token = await createSession(result.rows[0].id);
    res.status(201).json({ token, username: result.rows[0].username, isAdmin: isAdminUsername(result.rows[0].username) });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "Dieser Benutzername ist bereits vergeben." });
    console.error("Registration failed:", error.message);
    res.status(500).json({ error: "Konto konnte nicht erstellt werden." });
  }
});
app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body ?? {};
    if (!validUsername(username) || typeof password !== "string" || password.length > 128) {
      return res.status(401).json({ error: "Benutzername oder Passwort falsch." });
    }
    const result = await pool.query("SELECT id,username,password_salt,password_hash FROM users WHERE LOWER(username)=LOWER($1)", [username]);
    if (!result.rowCount) return res.status(401).json({ error: "Benutzername oder Passwort falsch." });
    const user = result.rows[0];
    const candidate = Buffer.from(await makePasswordHash(password, user.password_salt), "hex");
    const expected = Buffer.from(user.password_hash, "hex");
    if (candidate.length !== expected.length || !timingSafeEqual(candidate, expected)) {
      return res.status(401).json({ error: "Benutzername oder Passwort falsch." });
    }
    const token = await createSession(user.id);
    res.json({ token, username: user.username, isAdmin: isAdminUsername(user.username) });
  } catch (error) {
    console.error("Login failed:", error.message);
    res.status(500).json({ error: "Anmeldung gerade nicht verfügbar." });
  }
});
app.get("/api/auth/me", requireAuth, (req, res) => res.json({ username: req.user.username, isAdmin: req.user.isAdmin }));

app.get("/api/coins/me", requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "INSERT INTO tcoin_wallets(user_id,balance) VALUES($1,0) ON CONFLICT(user_id) DO NOTHING",
      [req.user.id]
    );
    const reward = await client.query(
      "UPDATE tcoin_wallets SET balance=balance+$2,last_daily_reward=CURRENT_DATE WHERE user_id=$1 AND last_daily_reward IS DISTINCT FROM CURRENT_DATE RETURNING balance",
      [req.user.id, (await client.query("SELECT rank_key FROM user_ranks WHERE user_id=$1", [req.user.id])).rows[0]?.rank_key === "titan" ? 300 : 100]
    );
    const wallet = reward.rowCount
      ? reward.rows[0]
      : (await client.query("SELECT balance FROM tcoin_wallets WHERE user_id=$1", [req.user.id])).rows[0];
    await client.query("COMMIT");
    res.set("Cache-Control", "no-store");
    res.json({ balance: Number(wallet.balance), dailyReward: reward.rowCount === 1, rewardAmount: (await client.query("SELECT rank_key FROM user_ranks WHERE user_id=$1", [req.user.id])).rows[0]?.rank_key === "titan" ? 300 : 100 });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("T-Coins balance failed:", error.message);
    res.status(500).json({ error: "T-Coins konnten gerade nicht geladen werden." });
  } finally {
    client.release();
  }
});

const DAILY_QUESTS = [
  { question: "Welcher Gegenstand wird zum Zähmen von Wölfen benötigt?", answers: ["knochen", "knochen"], key: "wolf-knochen" },
  { question: "Wie heißt die Dimension mit dem Enderdrachen?", answers: ["das ende", "ende", "the end"], key: "dimension-ende" },
  { question: "Welches Erz benötigt man für Diamanten?", answers: ["diamantenerz", "diamant erz", "diamant"], key: "diamantenerz" },
  { question: "Welcher Mob explodiert, wenn er Spielern nahe kommt?", answers: ["creeper"], key: "creeper" },
  { question: "Was braucht man, um ein Netherportal zu entzünden?", answers: ["feuerzeug", "feuerstein und stahl"], key: "feuerzeug" },
  { question: "Wie heißt der Händler-Mob mit grüner Kleidung?", answers: ["wandernder händler", "wanderhaendler", "wandernderhaendler"], key: "wandernder-haendler" },
  { question: "Welches Material erhält man beim Abbauen von Kohleerz?", answers: ["kohle"], key: "kohle" }
];
function getDailyQuest(dateText) {
  const day = Math.floor(Date.parse(dateText + "T00:00:00Z") / 86400000);
  return DAILY_QUESTS[((day % DAILY_QUESTS.length) + DAILY_QUESTS.length) % DAILY_QUESTS.length];
}
function normalizeQuestAnswer(value) {
  return String(value || "").trim().toLocaleLowerCase("de-DE").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, " ").trim();
}

app.get("/api/quests/daily", requireAuth, async (req, res) => {
  try {
    const day = await pool.query("SELECT CURRENT_DATE::text AS today");
    const quest = getDailyQuest(day.rows[0].today);
    const claim = await pool.query("SELECT 1 FROM tcoin_quest_claims WHERE user_id=$1 AND quest_date=CURRENT_DATE AND quest_key=$2", [req.user.id, quest.key]);
    res.set("Cache-Control", "no-store");
    res.json({ question: quest.question, reward: 200, claimed: claim.rowCount > 0 });
  } catch (error) {
    console.error("Daily quest lookup failed:", error.message);
    res.status(500).json({ error: "Tagesquest konnte nicht geladen werden." });
  }
});
app.post("/api/quests/daily/claim", requireAuth, async (req, res) => {
  const answer = typeof req.body?.answer === "string" ? req.body.answer.slice(0, 80) : "";
  if (!answer.trim()) return res.status(400).json({ error: "Bitte gib eine Antwort ein." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const day = await client.query("SELECT CURRENT_DATE::text AS today");
    const quest = getDailyQuest(day.rows[0].today);
    const normalized = normalizeQuestAnswer(answer);
    if (!quest.answers.some(value => normalizeQuestAnswer(value) === normalized)) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Leider nicht richtig. Versuch es noch einmal!" });
    }
    const inserted = await client.query(
      "INSERT INTO tcoin_quest_claims(user_id,quest_date,quest_key,reward) VALUES($1,CURRENT_DATE,$2,200) ON CONFLICT DO NOTHING RETURNING reward",
      [req.user.id, quest.key]
    );
    if (!inserted.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Diese Tagesquest hast du bereits abgeschlossen." });
    }
    await client.query("INSERT INTO tcoin_wallets(user_id,balance) VALUES($1,0) ON CONFLICT(user_id) DO NOTHING", [req.user.id]);
    const wallet = await client.query("UPDATE tcoin_wallets SET balance=balance+200 WHERE user_id=$1 RETURNING balance", [req.user.id]);
    await client.query("COMMIT");
    res.set("Cache-Control", "no-store");
    res.json({ ok: true, reward: 200, balance: Number(wallet.rows[0].balance) });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Daily quest claim failed:", error.message);
    res.status(500).json({ error: "Quest konnte gerade nicht abgeschlossen werden." });
  } finally {
    client.release();
  }
});

app.get("/api/ranks/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query("SELECT rank_key FROM user_ranks WHERE user_id=$1", [req.user.id]);
    res.set("Cache-Control", "no-store");
    res.json({ rank: result.rows[0]?.rank_key || "player" });
  } catch (error) {
    console.error("Rank lookup failed:", error.message);
    res.status(500).json({ error: "Rang konnte nicht geladen werden." });
  }
});

app.post("/api/supporter/apply", requireAuth, async (req, res) => {
  const { minecraftUsername, reason, experience = "", availability } = req.body ?? {};
  if (typeof minecraftUsername !== "string" || !/^[A-Za-z0-9_]{3,24}$/.test(minecraftUsername) || typeof reason !== "string" || reason.trim().length < 30 || reason.length > 1200 || typeof experience !== "string" || experience.length > 800 || typeof availability !== "string" || !availability.trim() || availability.length > 160) return res.status(400).json({ error: "Bitte prüfe deine Angaben. Die Motivation muss mindestens 30 Zeichen haben." });
  try {
    const existing = await pool.query("SELECT id FROM supporter_applications WHERE user_id=$1 AND status='pending' LIMIT 1", [req.user.id]);
    if (existing.rowCount) return res.status(409).json({ error: "Du hast bereits eine offene Bewerbung." });
    await pool.query("INSERT INTO supporter_applications(user_id,account_username,minecraft_username,reason,experience,availability) VALUES($1,$2,$3,$4,$5,$6)", [req.user.id, req.user.username, minecraftUsername.trim(), reason.trim(), experience.trim(), availability.trim()]);
    res.status(201).json({ ok: true });
  } catch (error) {
    console.error("Supporter application failed:", error.message);
    res.status(500).json({ error: "Bewerbung konnte gerade nicht gespeichert werden." });
  }
});
app.get("/api/admin/supporter-applications", requireAuth, async (req, res) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: "Keine Berechtigung." });
  try {
    const result = await pool.query("SELECT id,account_username,minecraft_username,reason,experience,availability,status,created_at FROM supporter_applications ORDER BY created_at DESC LIMIT 200");
    res.set("Cache-Control", "no-store");
    res.json({ applications: result.rows });
  } catch (error) {
    console.error("Supporter applications lookup failed:", error.message);
    res.status(500).json({ error: "Bewerbungen konnten nicht geladen werden." });
  }
});
app.patch("/api/admin/supporter-applications/:id", requireAuth, async (req, res) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: "Keine Berechtigung." });
  const id = Number(req.params.id), nextStatus = req.body?.status;
  if (!Number.isSafeInteger(id) || id < 1 || !["accepted", "rejected"].includes(nextStatus)) return res.status(400).json({ error: "Ungültige Entscheidung." });
  try {
    const result = await pool.query("UPDATE supporter_applications SET status=$2,reviewed_at=NOW() WHERE id=$1 AND status='pending' RETURNING id,status", [id, nextStatus]);
    if (!result.rowCount) return res.status(404).json({ error: "Offene Bewerbung nicht gefunden." });
    res.json({ ok: true, application: result.rows[0] });
  } catch (error) {
    console.error("Supporter application review failed:", error.message);
    res.status(500).json({ error: "Entscheidung konnte nicht gespeichert werden." });
  }
});

app.get("/api/admin/purchases", requireAuth, async (req, res) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: "Keine Berechtigung." });
  try {
    const result = await pool.query(
      "SELECT id,username,rank_key,price,purchased_at FROM rank_purchases ORDER BY purchased_at DESC LIMIT 200"
    );
    res.set("Cache-Control", "no-store");
    res.json({ purchases: result.rows });
  } catch (error) {
    console.error("Admin purchase history failed:", error.message);
    res.status(500).json({ error: "Kaufhistorie konnte nicht geladen werden." });
  }
});

app.post("/api/admin/console", requireAuth, async (req, res) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: "Keine Berechtigung." });
  const raw = typeof req.body?.command === "string" ? req.body.command.trim() : "";
  if (!raw || raw.length > 160) return res.status(400).json({ error: "Befehl fehlt oder ist zu lang." });
  const parts = raw.replace(/^\//, "").split(/\s+/);
  const command = (parts.shift() || "").toLowerCase();
  const usage = "Befehle: /help | /balance <konto> | /coins add <konto> <menge> | /coins set <konto> <menge> | /coins remove <konto> <menge> | /rank set <konto> <player|vipplus|supreme|titan>";
  try {
    if (command === "help") return res.json({ output: usage });
    if (command === "balance") {
      if (parts.length !== 1) return res.status(400).json({ error: "Verwendung: /balance <konto>" });
      const user = await pool.query("SELECT id,username FROM users WHERE LOWER(username)=LOWER($1)", [parts[0]]);
      if (!user.rowCount) return res.status(404).json({ error: "Konto nicht gefunden." });
      const wallet = await pool.query("SELECT balance FROM tcoin_wallets WHERE user_id=$1", [user.rows[0].id]);
      const rank = await pool.query("SELECT rank_key FROM user_ranks WHERE user_id=$1", [user.rows[0].id]);
      return res.json({ output: user.rows[0].username + ": " + Number(wallet.rows[0]?.balance || 0).toLocaleString("de-DE") + " T-Coins | Rang: " + (rank.rows[0]?.rank_key || "player") });
    }
    if (command === "coins") {
      const action = (parts[0] || "").toLowerCase(), username = parts[1], amountText = parts[2];
      const amount = Number(amountText);
      if (!["add","set","remove"].includes(action) || !username || parts.length !== 3 || !/^\d+$/.test(amountText || "") || !Number.isSafeInteger(amount) || amount < 0 || amount > 1000000000) {
        return res.status(400).json({ error: "Verwendung: /coins <add|set|remove> <konto> <menge> (0 bis 1.000.000.000)" });
      }
      const user = await pool.query("SELECT id,username FROM users WHERE LOWER(username)=LOWER($1)", [username]);
      if (!user.rowCount) return res.status(404).json({ error: "Konto nicht gefunden." });
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("INSERT INTO tcoin_wallets(user_id,balance) VALUES($1,0) ON CONFLICT(user_id) DO NOTHING", [user.rows[0].id]);
        const sql = action === "add"
          ? "UPDATE tcoin_wallets SET balance=balance+$2 WHERE user_id=$1 RETURNING balance"
          : action === "set"
            ? "UPDATE tcoin_wallets SET balance=$2 WHERE user_id=$1 RETURNING balance"
            : "UPDATE tcoin_wallets SET balance=balance-$2 WHERE user_id=$1 AND balance >= $2 RETURNING balance";
        const updated = await client.query(sql, [user.rows[0].id, amount]);
        if (!updated.rowCount) { await client.query("ROLLBACK"); return res.status(400).json({ error: "Nicht genug T-Coins zum Abziehen." }); }
        await client.query("COMMIT");
        return res.json({ output: user.rows[0].username + " hat jetzt " + Number(updated.rows[0].balance).toLocaleString("de-DE") + " T-Coins." });
      } catch (error) { await client.query("ROLLBACK"); throw error; }
      finally { client.release(); }
    }
    if (command === "rank") {
      if ((parts[0] || "").toLowerCase() !== "set" || parts.length !== 3 || !["player","vipplus","supreme","titan"].includes((parts[2] || "").toLowerCase())) {
        return res.status(400).json({ error: "Verwendung: /rank set <konto> <player|vipplus|supreme>" });
      }
      const user = await pool.query("SELECT id,username FROM users WHERE LOWER(username)=LOWER($1)", [parts[1]]);
      if (!user.rowCount) return res.status(404).json({ error: "Konto nicht gefunden." });
      const rank = parts[2].toLowerCase();
      await pool.query("INSERT INTO user_ranks(user_id,rank_key,purchased_at) VALUES($1,$2,CASE WHEN $2='player' THEN NULL ELSE NOW() END) ON CONFLICT(user_id) DO UPDATE SET rank_key=EXCLUDED.rank_key,purchased_at=EXCLUDED.purchased_at", [user.rows[0].id, rank]);
      return res.json({ output: "Rang von " + user.rows[0].username + " wurde auf " + rank.toUpperCase() + " gesetzt." });
    }
    return res.status(400).json({ error: usage });
  } catch (error) {
    console.error("Admin console command failed:", error.message);
    return res.status(500).json({ error: "Befehl konnte nicht ausgeführt werden." });
  }
});

app.post("/api/ranks/purchase", requireAuth, async (req, res) => {
  const prices = { vipplus: 1000, supreme: 3500, titan: 5000 };
  const rank = req.body?.rank;
  if (!Object.hasOwn(prices, rank)) return res.status(400).json({ error: "Ungültiger Rang." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("INSERT INTO tcoin_wallets(user_id,balance) VALUES($1,0) ON CONFLICT(user_id) DO NOTHING", [req.user.id]);
    await client.query("INSERT INTO user_ranks(user_id,rank_key) VALUES($1,'player') ON CONFLICT(user_id) DO NOTHING", [req.user.id]);
    const wallet = await client.query("SELECT balance FROM tcoin_wallets WHERE user_id=$1 FOR UPDATE", [req.user.id]);
    const current = await client.query("SELECT rank_key FROM user_ranks WHERE user_id=$1 FOR UPDATE", [req.user.id]);
    const order = { player: 0, vipplus: 1, supreme: 2, titan: 3 };
    if (order[current.rows[0].rank_key] >= order[rank]) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Du besitzt diesen Rang bereits oder einen höheren." });
    }
    const price = prices[rank], balance = Number(wallet.rows[0].balance);
    if (balance < price) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Nicht genug T-Coins. Du brauchst " + price.toLocaleString("de-DE") + " T-Coins." });
    }
    const updated = await client.query("UPDATE tcoin_wallets SET balance=balance-$2 WHERE user_id=$1 RETURNING balance", [req.user.id, price]);
    await client.query("UPDATE user_ranks SET rank_key=$2,purchased_at=NOW() WHERE user_id=$1", [req.user.id, rank]);
    await client.query("INSERT INTO rank_purchases(user_id,username,rank_key,price) VALUES($1,$2,$3,$4)", [req.user.id, req.user.username, rank, price]);
    await client.query("COMMIT");
    res.set("Cache-Control", "no-store");
    res.json({ ok: true, rank, balance: Number(updated.rows[0].balance), price });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Rank purchase failed:", error.message);
    res.status(500).json({ error: "Kauf gerade nicht möglich." });
  } finally { client.release(); }
});

app.post("/api/auth/logout", async (req, res) => {
  const token = req.get("authorization")?.match(/^Bearer (.+)$/i)?.[1];
  if (token) await pool.query("DELETE FROM user_sessions WHERE token_hash=$1", [hashToken(token)]);
  res.json({ ok: true });
});

function getText(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(getText).join(" ");
  if (value && typeof value === "object") return Object.values(value).map(getText).join(" ");
  return "";
}
app.get("/api/status", async (_req, res) => {
  res.set("Cache-Control", "no-store");
  try {
    const result = await status(HOST, 25565, { timeout: 7000, enableSRV: true });
    const motd = getText(result.description).replace(/§[0-9a-fk-or]/gi, " ");
    const version = String(result.version?.name ?? "");
    const offlineMessage =
      /server\s+is\s+offline|this\s+server\s+is\s+offline|server\s+offline|start\s+(?:your|the)\s+server/i.test(motd) ||
      /server\s+is\s+offline|server\s+offline/i.test(version);
    if (offlineMessage) return res.json({ online: false, host: HOST, players: { online: 0, max: null }, checkedAt: new Date().toISOString(), source: "aternos-offline-motd", reason: "Aternos meldet, dass der Server ausgeschaltet ist." });
    return res.json({ online: true, host: HOST, players: { online: result.players.online, max: result.players.max }, version, motd, checkedAt: new Date().toISOString(), source: "minecraft-java-ping" });
  } catch (_error) {
    return res.json({ online: false, host: HOST, players: { online: 0, max: null }, checkedAt: new Date().toISOString(), source: "minecraft-java-ping", reason: "Server antwortet nicht auf den Minecraft-Ping." });
  }
});

initDb().then(() => {
  app.listen(PORT, "0.0.0.0", () => console.log(`TILLBOT API listening on ${PORT}`));
}).catch(error => {
  console.error("Database initialization failed:", error);
  process.exit(1);
});
