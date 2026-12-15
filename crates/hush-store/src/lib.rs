//! SQLite persistence (`docs/DESIGN.md` section 7).
//!
//! Configuration records are stored as JSON so the schema does not churn
//! with every new field. Logs and statistics use real columns so they can be
//! filtered and aggregated. Traffic tables are keyed time-first and are
//! `WITHOUT ROWID`, so one minute's writes land on adjacent pages.

use std::path::Path;

use hush_core::{
    AppGroup, BlocklistInfo, CodeId, Direction, GroupId, ListId, Profile, ProfileId, RuleGroupId, RuleGroupInfo, RuleId, RuleRecord,
    Settings, UnixTime,
};
use hush_ipc::{
    AppGroupInfo, AppInfo, ConnectionEvent, ConnectionQuery, DecidedBy, DnsQuery, DnsRecord, Location, Resolution, TrafficPoint,
    TrafficQuery, Verdict,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Storage errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failed.
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A stored record could not be read or written.
    #[error("record: {0}")]
    Json(#[from] serde_json::Error),
    /// The database is newer than this build.
    #[error("database schema {0} is newer than this build supports")]
    TooNew(i64),
    /// The encryption key does not open the database.
    #[error("the database cannot be decrypted with this key")]
    WrongKey,
    /// A file operation failed.
    #[error("file: {0}")]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, StoreError>;

/// Whether the file at `path` is an unencrypted SQLite database.
pub fn is_plaintext(path: &Path) -> bool {
    use std::io::Read;
    let mut header = [0u8; 16];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut header)).is_ok() && &header == b"SQLite format 3\0"
}

fn key_literal(key: &[u8; 32]) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    format!("\"x'{hex}'\"")
}

fn open_with_key(path: &Path, key: &[u8; 32]) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch(&format!("PRAGMA key = {};", key_literal(key)))?;
    // The key is only checked on first read.
    db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)).map_err(|_| StoreError::WrongKey)?;
    Ok(db)
}

/// Encrypts a plain database in place: export to a new encrypted file, check
/// it opens, then replace the original.
pub fn encrypt_in_place(path: &Path, key: &[u8; 32]) -> Result<()> {
    let tmp = path.with_extension("encrypting");
    let _ = std::fs::remove_file(&tmp);
    {
        let plain = Connection::open(path)?;
        plain.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        let version: i64 = plain.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let quoted = tmp.to_string_lossy().replace('\'', "''");
        plain.execute_batch(&format!("ATTACH DATABASE '{quoted}' AS encrypted KEY {};", key_literal(key)))?;
        plain.query_row("SELECT sqlcipher_export('encrypted')", [], |_| Ok(()))?;
        plain.execute_batch(&format!("PRAGMA encrypted.user_version = {version}; DETACH DATABASE encrypted;"))?;
    }
    // The copy must open with the key and hold the same tables.
    let tables = |db: &Connection| db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0));
    let want = tables(&Connection::open(path)?)?;
    let got = tables(&open_with_key(&tmp, key)?)?;
    if want != got {
        let _ = std::fs::remove_file(&tmp);
        return Err(StoreError::WrongKey);
    }
    std::fs::rename(&tmp, path)?;
    for ext in ["sqlite-wal", "sqlite-shm"] {
        let _ = std::fs::remove_file(path.with_extension(ext));
    }
    Ok(())
}

/// Per-app traffic: (app, first seen, bytes in, bytes out, allowed, denied).
pub type AppTraffic = (AppInfo, UnixTime, u64, u64, u64, u64);

const SCHEMA_VERSION: i64 = 4;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS setting(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rule(id INTEGER PRIMARY KEY, body TEXT NOT NULL, hit_count INTEGER NOT NULL DEFAULT 0, last_hit INTEGER);
CREATE TABLE IF NOT EXISTS rule_group(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app_group(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS profile(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocklist(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app(
    id INTEGER PRIMARY KEY, path TEXT NOT NULL, team TEXT NOT NULL DEFAULT '', signing_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL, is_system INTEGER NOT NULL, first_seen INTEGER, UNIQUE(path, team, signing_id));
CREATE TABLE IF NOT EXISTS remote(
    id INTEGER PRIMARY KEY, host TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL,
    country TEXT, city TEXT, lat REAL, lon REAL, UNIQUE(host, ip));
CREATE TABLE IF NOT EXISTS connection(
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, app_id INTEGER NOT NULL, helper_path TEXT, remote_id INTEGER NOT NULL,
    direction INTEGER NOT NULL, protocol INTEGER NOT NULL, remote_port INTEGER NOT NULL, local_port INTEGER NOT NULL,
    verdict INTEGER NOT NULL, decided TEXT NOT NULL, host_source TEXT, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
    pid INTEGER NOT NULL, uid INTEGER NOT NULL, open INTEGER NOT NULL, site TEXT);
CREATE INDEX IF NOT EXISTS connection_ts ON connection(ts);
CREATE TABLE IF NOT EXISTS dns_lookup(
    id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, app TEXT, name TEXT NOT NULL, qtype TEXT NOT NULL, rcode TEXT NOT NULL,
    answers TEXT NOT NULL, resolver TEXT NOT NULL, millis INTEGER NOT NULL, blocked TEXT);
CREATE INDEX IF NOT EXISTS dns_ts ON dns_lookup(ts);
CREATE TABLE IF NOT EXISTS traffic_minute(bucket INTEGER, app_id INTEGER, remote_id INTEGER, bytes_in INTEGER, bytes_out INTEGER,
    allowed INTEGER, denied INTEGER, PRIMARY KEY(bucket, app_id, remote_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS traffic_hour(bucket INTEGER, app_id INTEGER, remote_id INTEGER, bytes_in INTEGER, bytes_out INTEGER,
    allowed INTEGER, denied INTEGER, PRIMARY KEY(bucket, app_id, remote_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS traffic_day(bucket INTEGER, app_id INTEGER, remote_id INTEGER, bytes_in INTEGER, bytes_out INTEGER,
    allowed INTEGER, denied INTEGER, PRIMARY KEY(bucket, app_id, remote_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS device(network TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL, name TEXT, vendor TEXT,
    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY(network, mac));
CREATE TABLE IF NOT EXISTS sensor_use(id INTEGER PRIMARY KEY, sensor TEXT NOT NULL, app TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER);
CREATE INDEX IF NOT EXISTS sensor_start ON sensor_use(start);
"#;

/// Retention of traffic statistics per resolution, in seconds.
pub const MINUTE_RETENTION: u64 = 48 * 3600;
/// See [`MINUTE_RETENTION`].
pub const HOUR_RETENTION: u64 = 30 * 86_400;

/// Counts to add to a traffic bucket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficDelta {
    /// Received bytes.
    pub bytes_in: u64,
    /// Sent bytes.
    pub bytes_out: u64,
    /// New allowed connections.
    pub allowed: u64,
    /// New denied connections.
    pub denied: u64,
}

/// Everything needed to rebuild the configuration (not the history).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Backup {
    /// Format version.
    pub version: u32,
    /// Settings.
    pub settings: Settings,
    /// Rules.
    pub rules: Vec<RuleRecord>,
    /// Rule groups.
    pub rule_groups: Vec<RuleGroupInfo>,
    /// Application groups.
    pub app_groups: Vec<AppGroupInfo>,
    /// Profiles.
    pub profiles: Vec<Profile>,
    /// Blocklist sources (entries are downloaded again).
    pub blocklists: Vec<BlocklistInfo>,
}

/// A handle to the database. Not `Sync`: use one per thread.
pub struct Store {
    db: Connection,
}

fn dir_code(d: Direction) -> i64 {
    match d {
        Direction::Outgoing => 0,
        Direction::Incoming => 1,
    }
}

fn verdict_code(v: Verdict) -> i64 {
    match v {
        Verdict::Allowed => 0,
        Verdict::Denied => 1,
        Verdict::Pending => 2,
    }
}

fn verdict_from(code: i64) -> Verdict {
    match code {
        0 => Verdict::Allowed,
        1 => Verdict::Denied,
        _ => Verdict::Pending,
    }
}

fn traffic_table(r: Resolution) -> (&'static str, u64) {
    match r {
        Resolution::Minute => ("traffic_minute", 60),
        Resolution::Hour => ("traffic_hour", 3600),
        Resolution::Day => ("traffic_day", 86_400),
    }
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Escapes `%`, `_` and `\` for a LIKE pattern used with `ESCAPE '\'`.
fn like(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('%');
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

impl Store {
    /// Opens (creating if needed) a database file.
    pub fn open(path: &Path) -> Result<Self> {
        Self::setup(Connection::open(path)?)
    }

    /// Opens a database encrypted with `key` (SQLCipher: AES-256, per page).
    /// A database still in plain form is encrypted first, in place.
    pub fn open_encrypted(path: &Path, key: &[u8; 32]) -> Result<Self> {
        if is_plaintext(path) {
            encrypt_in_place(path, key)?;
        }
        Self::setup(open_with_key(path, key)?)
    }

    /// A private in-memory database, for tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::setup(Connection::open_in_memory()?)
    }

    fn setup(db: Connection) -> Result<Self> {
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::TooNew(version));
        }
        db.execute_batch(SCHEMA)?;
        // Version 2: why a DNS lookup was blocked.
        // Version 3: when each app was first seen; the browser page of a connection.
        // Columns are added only where missing: a table created above already has them.
        for (table, column, kind) in [("dns_lookup", "blocked", "TEXT"), ("app", "first_seen", "INTEGER"), ("connection", "site", "TEXT")] {
            let has: bool =
                db.query_row(&format!("SELECT COUNT(*) > 0 FROM pragma_table_info('{table}') WHERE name = ?1"), params![column], |r| {
                    r.get(0)
                })?;
            if !has {
                db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))?;
            }
        }
        db.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Store { db })
    }

    /// Runs `f` in a transaction.
    pub fn transaction<T>(&mut self, f: impl FnOnce(&Store) -> Result<T>) -> Result<T> {
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        match f(self) {
            Ok(v) => {
                self.db.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    // ---- configuration ----

    /// Stored settings, or defaults.
    pub fn settings(&self) -> Result<Settings> {
        let v: Option<String> = self.db.query_row("SELECT value FROM setting WHERE key = 'settings'", [], |r| r.get(0)).optional()?;
        Ok(match v {
            Some(v) => serde_json::from_str(&v)?,
            None => Settings::default(),
        })
    }

    /// Replaces settings.
    pub fn put_settings(&self, s: &Settings) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO setting(key, value) VALUES('settings', ?1)", params![serde_json::to_string(s)?])?;
        Ok(())
    }

    fn list_json<T: for<'de> Deserialize<'de>>(&self, table: &str) -> Result<Vec<T>> {
        let mut stmt = self.db.prepare(&format!("SELECT body FROM {table} ORDER BY id"))?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    fn next_id(&self, table: &str) -> Result<u64> {
        let max: i64 = self.db.query_row(&format!("SELECT COALESCE(MAX(id), 0) FROM {table}"), [], |r| r.get(0))?;
        Ok(to_u64(max) + 1)
    }

    fn put_json<T: Serialize>(&self, table: &str, id: u64, body: &T) -> Result<()> {
        self.db.execute(
            &format!("INSERT OR REPLACE INTO {table}(id, body) VALUES(?1, ?2)"),
            params![to_i64(id), serde_json::to_string(body)?],
        )?;
        Ok(())
    }

    /// All rules, with current hit statistics.
    pub fn rules(&self) -> Result<Vec<RuleRecord>> {
        let mut stmt = self.db.prepare("SELECT body, hit_count, last_hit FROM rule ORDER BY id")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<i64>>(2)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (body, hits, last) = row?;
            let mut rec: RuleRecord = serde_json::from_str(&body)?;
            rec.meta.hit_count = to_u64(hits);
            rec.meta.last_hit = last.map(to_u64);
            out.push(rec);
        }
        Ok(out)
    }

    /// Stores a rule. ID 0 assigns a new ID, which is written back.
    pub fn put_rule(&self, rec: &mut RuleRecord) -> Result<()> {
        if rec.rule.id.0 == 0 {
            rec.rule.id = RuleId(self.next_id("rule")?);
        }
        self.db.execute(
            "INSERT INTO rule(id, body, hit_count, last_hit) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET body = excluded.body",
            params![to_i64(rec.rule.id.0), serde_json::to_string(rec)?, to_i64(rec.meta.hit_count), rec.meta.last_hit.map(to_i64)],
        )?;
        Ok(())
    }

    /// Deletes rules.
    pub fn delete_rules(&self, ids: &[RuleId]) -> Result<()> {
        for id in ids {
            self.db.execute("DELETE FROM rule WHERE id = ?1", params![to_i64(id.0)])?;
        }
        Ok(())
    }

    /// Adds hits to rules.
    pub fn record_hits(&self, hits: &[(RuleId, u64, UnixTime)]) -> Result<()> {
        let mut stmt =
            self.db.prepare("UPDATE rule SET hit_count = hit_count + ?2, last_hit = MAX(COALESCE(last_hit, 0), ?3) WHERE id = ?1")?;
        for (id, n, ts) in hits {
            stmt.execute(params![to_i64(id.0), to_i64(*n), to_i64(*ts)])?;
        }
        Ok(())
    }

    /// Rule groups.
    pub fn rule_groups(&self) -> Result<Vec<RuleGroupInfo>> {
        self.list_json("rule_group")
    }

    /// Stores a rule group; ID 0 assigns one.
    pub fn put_rule_group(&self, g: &mut RuleGroupInfo) -> Result<()> {
        if g.id.0 == 0 {
            g.id = RuleGroupId(u32::try_from(self.next_id("rule_group")?).unwrap_or(u32::MAX));
        }
        self.put_json("rule_group", u64::from(g.id.0), g)
    }

    /// Deletes a rule group and its rules.
    pub fn delete_rule_group(&self, id: RuleGroupId) -> Result<()> {
        let doomed: Vec<RuleId> = self.rules()?.into_iter().filter(|r| r.rule.group == Some(id)).map(|r| r.rule.id).collect();
        self.delete_rules(&doomed)?;
        self.db.execute("DELETE FROM rule_group WHERE id = ?1", params![i64::from(id.0)])?;
        Ok(())
    }

    /// Application groups.
    pub fn app_groups(&self) -> Result<Vec<AppGroupInfo>> {
        self.list_json("app_group")
    }

    /// Stores an application group; ID 0 assigns one.
    pub fn put_app_group(&self, g: &mut AppGroupInfo) -> Result<()> {
        if g.group.id.0 == 0 {
            g.group.id = GroupId(u32::try_from(self.next_id("app_group")?).unwrap_or(u32::MAX));
        }
        self.put_json("app_group", u64::from(g.group.id.0), g)
    }

    /// Deletes an application group.
    pub fn delete_app_group(&self, id: GroupId) -> Result<()> {
        self.db.execute("DELETE FROM app_group WHERE id = ?1", params![i64::from(id.0)])?;
        Ok(())
    }

    /// Profiles.
    pub fn profiles(&self) -> Result<Vec<Profile>> {
        self.list_json("profile")
    }

    /// Stores a profile; ID 0 assigns one.
    pub fn put_profile(&self, p: &mut Profile) -> Result<()> {
        if p.id.0 == 0 {
            p.id = ProfileId(u32::try_from(self.next_id("profile")?).unwrap_or(u32::MAX));
        }
        self.put_json("profile", u64::from(p.id.0), p)
    }

    /// Deletes a profile and the rules limited to it.
    pub fn delete_profile(&self, id: ProfileId) -> Result<()> {
        let doomed: Vec<RuleId> = self.rules()?.into_iter().filter(|r| r.rule.profile == Some(id)).map(|r| r.rule.id).collect();
        self.delete_rules(&doomed)?;
        self.db.execute("DELETE FROM profile WHERE id = ?1", params![i64::from(id.0)])?;
        Ok(())
    }

    /// Blocklist sources.
    pub fn blocklists(&self) -> Result<Vec<BlocklistInfo>> {
        self.list_json("blocklist")
    }

    /// Stores a blocklist source; ID 0 assigns one.
    pub fn put_blocklist(&self, b: &mut BlocklistInfo) -> Result<()> {
        if b.id.0 == 0 {
            b.id = ListId(u32::try_from(self.next_id("blocklist")?).unwrap_or(u32::MAX));
        }
        self.put_json("blocklist", u64::from(b.id.0), b)
    }

    /// Deletes a blocklist source.
    pub fn delete_blocklist(&self, id: ListId) -> Result<()> {
        self.db.execute("DELETE FROM blocklist WHERE id = ?1", params![i64::from(id.0)])?;
        Ok(())
    }

    /// Configuration as one document.
    pub fn backup(&self) -> Result<Backup> {
        Ok(Backup {
            version: 1,
            settings: self.settings()?,
            rules: self.rules()?,
            rule_groups: self.rule_groups()?,
            app_groups: self.app_groups()?,
            profiles: self.profiles()?,
            blocklists: self.blocklists()?,
        })
    }

    /// Replaces all configuration with a backup. History is kept.
    pub fn restore(&mut self, b: &Backup) -> Result<()> {
        self.transaction(|s| {
            for t in ["rule", "rule_group", "app_group", "profile", "blocklist"] {
                s.db.execute(&format!("DELETE FROM {t}"), [])?;
            }
            s.put_settings(&b.settings)?;
            for r in &b.rules {
                s.put_rule(&mut r.clone())?;
            }
            for g in &b.rule_groups {
                s.put_rule_group(&mut g.clone())?;
            }
            for g in &b.app_groups {
                s.put_app_group(&mut g.clone())?;
            }
            for p in &b.profiles {
                s.put_profile(&mut p.clone())?;
            }
            for l in &b.blocklists {
                s.put_blocklist(&mut l.clone())?;
            }
            Ok(())
        })
    }

    // ---- history ----

    /// Row ID for an app, creating it if needed.
    pub fn app_id(&self, app: &AppInfo) -> Result<i64> {
        let (team, sid) = match &app.code_id {
            Some(c) => (c.team.as_deref().unwrap_or("").to_owned(), c.signing_id.to_string()),
            None => (String::new(), String::new()),
        };
        self.db.execute(
            "INSERT INTO app(path, team, signing_id, name, is_system) VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(path, team, signing_id) DO UPDATE SET name = excluded.name",
            params![app.path, team, sid, app.name, app.is_system],
        )?;
        Ok(self.db.query_row(
            "SELECT id FROM app WHERE path = ?1 AND team = ?2 AND signing_id = ?3",
            params![app.path, team, sid],
            |r| r.get(0),
        )?)
    }

    /// Row ID for an app, and whether it was seen for the first time just now.
    pub fn app_id_first(&self, app: &AppInfo, now: UnixTime) -> Result<(i64, bool)> {
        let (team, sid) = match &app.code_id {
            Some(c) => (c.team.as_deref().unwrap_or("").to_owned(), c.signing_id.to_string()),
            None => (String::new(), String::new()),
        };
        let existing: Option<i64> = self
            .db
            .query_row("SELECT id FROM app WHERE path = ?1 AND team = ?2 AND signing_id = ?3", params![app.path, team, sid], |r| r.get(0))
            .optional()?;
        match existing {
            Some(id) => Ok((id, false)),
            None => {
                self.db.execute(
                    "INSERT INTO app(path, team, signing_id, name, is_system, first_seen) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                    params![app.path, team, sid, app.name, app.is_system, to_i64(now)],
                )?;
                Ok((self.db.last_insert_rowid(), true))
            }
        }
    }

    /// Per-app traffic since `since`.
    /// Uses minute buckets for the last day and hourly ones beyond.
    pub fn app_traffic(&self, since: UnixTime, now: UnixTime) -> Result<Vec<AppTraffic>> {
        let fine = now.saturating_sub(since) <= 86_400;
        let sql = format!(
            "SELECT a.path, a.team, a.signing_id, a.name, a.is_system,
                    COALESCE(a.first_seen, (SELECT MIN(ts) FROM connection c WHERE c.app_id = a.id), 0),
                    SUM(t.bytes_in), SUM(t.bytes_out), SUM(t.allowed), SUM(t.denied)
             FROM {} t JOIN app a ON a.id = t.app_id WHERE t.bucket >= ?1 GROUP BY a.id",
            if fine { "traffic_minute" } else { "traffic_hour" }
        );
        let mut stmt = self.db.prepare(&sql)?;
        let rows = stmt.query_map(params![to_i64(since)], |r| {
            let team: String = r.get(1)?;
            let sid: String = r.get(2)?;
            Ok((
                AppInfo {
                    path: r.get(0)?,
                    code_id: (!sid.is_empty()).then(|| CodeId { team: (!team.is_empty()).then(|| team.into()), signing_id: sid.into() }),
                    name: r.get(3)?,
                    is_system: r.get(4)?,
                    pid: 0,
                    uid: 0,
                },
                to_u64(r.get(5)?),
                to_u64(r.get(6)?),
                to_u64(r.get(7)?),
                to_u64(r.get(8)?),
                to_u64(r.get(9)?),
            ))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Records devices seen on `network`; returns those seen for the first time.
    pub fn upsert_devices(&self, network: &str, seen: &[hush_ipc::Device], now: UnixTime) -> Result<Vec<hush_ipc::Device>> {
        let mut new = Vec::new();
        for d in seen {
            let exists: bool =
                self.db
                    .query_row("SELECT COUNT(*) > 0 FROM device WHERE network = ?1 AND mac = ?2", params![network, d.mac], |r| r.get(0))?;
            self.db.execute(
                "INSERT INTO device(network, mac, ip, name, vendor, first_seen, last_seen) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?6)
                 ON CONFLICT(network, mac) DO UPDATE SET ip = excluded.ip, last_seen = excluded.last_seen,
                 name = COALESCE(excluded.name, device.name), vendor = COALESCE(excluded.vendor, device.vendor)",
                params![network, d.mac, d.ip, d.name, d.vendor, to_i64(now)],
            )?;
            if !exists {
                new.push(hush_ipc::Device { network: network.to_owned(), first_seen: now, last_seen: now, ..d.clone() });
            }
        }
        Ok(new)
    }

    /// Whether any device was ever recorded on `network`.
    pub fn network_known(&self, network: &str) -> Result<bool> {
        Ok(self.db.query_row("SELECT COUNT(*) > 0 FROM device WHERE network = ?1", params![network], |r| r.get(0))?)
    }

    /// Devices of a network, most recently seen first.
    pub fn devices(&self, network: Option<&str>) -> Result<Vec<hush_ipc::Device>> {
        let mut stmt = self.db.prepare(
            "SELECT network, mac, ip, name, vendor, first_seen, last_seen FROM device WHERE ?1 IS NULL OR network = ?1 ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map(params![network], |r| {
            Ok(hush_ipc::Device {
                network: r.get(0)?,
                mac: r.get(1)?,
                ip: r.get(2)?,
                name: r.get(3)?,
                vendor: r.get(4)?,
                first_seen: to_u64(r.get(5)?),
                last_seen: to_u64(r.get(6)?),
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// A sensor started being used.
    pub fn sensor_started(&self, sensor: &str, app: &str, now: UnixTime) -> Result<()> {
        self.db.execute("INSERT INTO sensor_use(sensor, app, start) VALUES(?1, ?2, ?3)", params![sensor, app, to_i64(now)])?;
        Ok(())
    }

    /// A sensor stopped being used (closes the open record).
    pub fn sensor_stopped(&self, sensor: &str, app: &str, now: UnixTime) -> Result<()> {
        self.db
            .execute("UPDATE sensor_use SET end = ?3 WHERE sensor = ?1 AND app = ?2 AND end IS NULL", params![sensor, app, to_i64(now)])?;
        Ok(())
    }

    /// Sensor use since `since`, newest first, with what the app sent meanwhile
    /// (matched by its code signing identifier, which is usually its bundle ID).
    pub fn sensor_log(&self, since: UnixTime, now: UnixTime) -> Result<Vec<hush_ipc::SensorUse>> {
        let mut stmt = self.db.prepare(
            "SELECT s.sensor, s.app, s.start, s.end,
                    (SELECT COALESCE(SUM(t.bytes_out), 0) FROM traffic_minute t JOIN app a ON a.id = t.app_id
                     WHERE a.signing_id = s.app AND t.bucket >= s.start / 60 * 60 AND t.bucket <= COALESCE(s.end, ?2))
             FROM sensor_use s WHERE s.start >= ?1 ORDER BY s.start DESC LIMIT 500",
        )?;
        let rows = stmt.query_map(params![to_i64(since), to_i64(now)], |r| {
            Ok(hush_ipc::SensorUse {
                sensor: r.get(0)?,
                app: r.get(1)?,
                start: to_u64(r.get(2)?),
                end: r.get::<_, Option<i64>>(3)?.map(to_u64),
                bytes_out: to_u64(r.get(4)?),
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Minutes since `since` in which any of these sites moved more than 20 KB
    /// (for time budgets). `domains` match themselves and their subdomains.
    pub fn active_minutes(&self, since: UnixTime, domains: &[String]) -> Result<u32> {
        if domains.is_empty() {
            return Ok(0);
        }
        let cond: Vec<String> = (0..domains.len()).map(|i| format!("(r.host = ?{0} OR r.host LIKE '%.' || ?{0})", i + 2)).collect();
        let sql = format!(
            "SELECT COUNT(*) FROM (SELECT t.bucket FROM traffic_minute t JOIN remote r ON r.id = t.remote_id
             WHERE t.bucket >= ?1 AND ({}) GROUP BY t.bucket HAVING SUM(t.bytes_in + t.bytes_out) > 20000)",
            cond.join(" OR ")
        );
        let mut args: Vec<rusqlite::types::Value> = vec![to_i64(since).into()];
        args.extend(domains.iter().map(|d| rusqlite::types::Value::from(d.clone())));
        Ok(self.db.query_row(&sql, rusqlite::params_from_iter(args), |r| r.get::<_, i64>(0))?.try_into().unwrap_or(0))
    }

    /// DNS names looked up since `since`, by asking app: (app, name, count).
    pub fn dns_names_by_app(&self, since: UnixTime) -> Result<Vec<(Option<String>, String, u64)>> {
        let mut stmt = self.db.prepare("SELECT app, name, COUNT(*) FROM dns_lookup WHERE ts >= ?1 GROUP BY app, name")?;
        let rows = stmt.query_map(params![to_i64(since)], |r| Ok((r.get(0)?, r.get(1)?, to_u64(r.get(2)?))))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Row ID for a remote end, creating it if needed.
    pub fn remote_id(&self, host: Option<&str>, ip: std::net::IpAddr, loc: &Location) -> Result<i64> {
        let host = host.unwrap_or("");
        self.db.execute(
            "INSERT INTO remote(host, ip, country, city, lat, lon) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(host, ip) DO UPDATE SET country = COALESCE(excluded.country, country), city = COALESCE(excluded.city, city),
             lat = COALESCE(excluded.lat, lat), lon = COALESCE(excluded.lon, lon)",
            params![host, ip.to_string(), loc.country, loc.city, loc.lat, loc.lon],
        )?;
        Ok(self.db.query_row("SELECT id FROM remote WHERE host = ?1 AND ip = ?2", params![host, ip.to_string()], |r| r.get(0))?)
    }

    /// Logs a connection; returns its row ID.
    pub fn insert_connection(&self, c: &ConnectionEvent, app_id: i64, remote_id: i64) -> Result<i64> {
        self.db.execute(
            "INSERT INTO connection(ts, app_id, helper_path, remote_id, direction, protocol, remote_port, local_port, verdict, decided,
             host_source, bytes_in, bytes_out, pid, uid, open, site) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            params![
                to_i64(c.ts),
                app_id,
                c.helper.as_ref().map(|h| h.path.clone()),
                remote_id,
                dir_code(c.direction),
                c.protocol,
                c.remote_port,
                c.local_port,
                verdict_code(c.verdict),
                serde_json::to_string(&c.decided_by)?,
                c.hostname_source.map(|s| serde_json::to_string(&s)).transpose()?,
                to_i64(c.bytes_in),
                to_i64(c.bytes_out),
                c.app.pid,
                c.app.uid,
                c.open,
                c.site,
            ],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// Updates a logged connection's verdict, byte counts and open state.
    pub fn update_connection(
        &self,
        row: i64,
        verdict: Verdict,
        decided: DecidedBy,
        bytes_in: u64,
        bytes_out: u64,
        open: bool,
    ) -> Result<()> {
        self.db.execute(
            "UPDATE connection SET verdict = ?2, decided = ?3, bytes_in = ?4, bytes_out = ?5, open = ?6 WHERE id = ?1",
            params![row, verdict_code(verdict), serde_json::to_string(&decided)?, to_i64(bytes_in), to_i64(bytes_out), open],
        )?;
        Ok(())
    }

    /// Marks every connection closed (after a restart, nothing is open).
    pub fn close_all_connections(&self) -> Result<()> {
        self.db.execute("UPDATE connection SET open = 0 WHERE open = 1", [])?;
        Ok(())
    }

    /// Adds to the minute bucket containing `ts`.
    pub fn add_traffic(&self, ts: UnixTime, app_id: i64, remote_id: i64, d: TrafficDelta) -> Result<()> {
        let TrafficDelta { bytes_in, bytes_out, allowed, denied } = d;
        self.db.execute(
            "INSERT INTO traffic_minute(bucket, app_id, remote_id, bytes_in, bytes_out, allowed, denied) VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(bucket, app_id, remote_id) DO UPDATE SET bytes_in = bytes_in + excluded.bytes_in,
             bytes_out = bytes_out + excluded.bytes_out, allowed = allowed + excluded.allowed, denied = denied + excluded.denied",
            params![to_i64(ts / 60 * 60), app_id, remote_id, to_i64(bytes_in), to_i64(bytes_out), to_i64(allowed), to_i64(denied)],
        )?;
        Ok(())
    }

    /// Recomputes hour buckets from minutes and day buckets from hours for the
    /// range `[from, to)`. Idempotent: safe to repeat after a crash.
    pub fn rollup(&self, from: UnixTime, to: UnixTime) -> Result<()> {
        let (h0, h1) = (from / 3600 * 3600, to.div_ceil(3600) * 3600);
        self.db.execute(
            "INSERT OR REPLACE INTO traffic_hour SELECT bucket / 3600 * 3600, app_id, remote_id, SUM(bytes_in), SUM(bytes_out),
             SUM(allowed), SUM(denied) FROM traffic_minute WHERE bucket >= ?1 AND bucket < ?2 GROUP BY bucket / 3600, app_id, remote_id",
            params![to_i64(h0), to_i64(h1)],
        )?;
        let (d0, d1) = (from / 86_400 * 86_400, to.div_ceil(86_400) * 86_400);
        self.db.execute(
            "INSERT OR REPLACE INTO traffic_day SELECT bucket / 86400 * 86400, app_id, remote_id, SUM(bytes_in), SUM(bytes_out),
             SUM(allowed), SUM(denied) FROM traffic_hour WHERE bucket >= ?1 AND bucket < ?2 GROUP BY bucket / 86400, app_id, remote_id",
            params![to_i64(d0), to_i64(d1)],
        )?;
        Ok(())
    }

    /// Deletes data older than its retention period.
    pub fn apply_retention(&self, now: UnixTime, settings: &Settings) -> Result<()> {
        let cutoff = |secs: u64| to_i64(now.saturating_sub(secs));
        let log = cutoff(u64::from(settings.log_retention_days) * 86_400);
        let months = u64::from(settings.traffic_retention_months.clamp(1, 12));
        self.db.execute("DELETE FROM connection WHERE ts < ?1 AND open = 0", params![log])?;
        self.db.execute("DELETE FROM dns_lookup WHERE ts < ?1", params![log])?;
        self.db.execute("DELETE FROM traffic_minute WHERE bucket < ?1", params![cutoff(MINUTE_RETENTION)])?;
        self.db.execute("DELETE FROM traffic_hour WHERE bucket < ?1", params![cutoff(HOUR_RETENTION)])?;
        self.db.execute("DELETE FROM traffic_day WHERE bucket < ?1", params![cutoff(months * 31 * 86_400)])?;
        Ok(())
    }

    /// Erases connection, DNS and traffic history.
    pub fn clear_history(&self) -> Result<()> {
        self.db.execute_batch(
            "DELETE FROM connection; DELETE FROM dns_lookup; DELETE FROM traffic_minute; DELETE FROM traffic_hour;
             DELETE FROM traffic_day; DELETE FROM remote; DELETE FROM app;",
        )?;
        Ok(())
    }

    /// Searches the connection log, newest first.
    pub fn connections(&self, q: &ConnectionQuery) -> Result<Vec<ConnectionEvent>> {
        let mut sql = String::from(
            "SELECT c.id, c.ts, a.name, a.path, a.team, a.signing_id, a.is_system, c.pid, c.uid, c.helper_path, c.direction, c.protocol,
             r.ip, c.remote_port, c.local_port, r.host, c.host_source, c.verdict, c.decided, c.bytes_in, c.bytes_out, c.open,
             r.country, r.city, r.lat, r.lon, c.site
             FROM connection c JOIN app a ON a.id = c.app_id JOIN remote r ON r.id = c.remote_id WHERE 1 = 1",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        // Appends a condition, numbering each `?` after the parameters so far.
        let mut add = |cond: &str, vals: Vec<rusqlite::types::Value>| {
            for (i, part) in cond.split('?').enumerate() {
                if i > 0 {
                    sql.push_str(&format!("?{}", args.len() + i));
                }
                sql.push_str(part);
            }
            args.extend(vals);
        };
        if let Some(s) = q.since {
            add(" AND c.ts >= ?", vec![to_i64(s).into()]);
        }
        if let Some(u) = q.until {
            add(" AND c.ts < ?", vec![to_i64(u).into()]);
        }
        if let Some(a) = &q.app {
            add(" AND (a.name LIKE ? ESCAPE '\\' OR a.path LIKE ? ESCAPE '\\')", vec![like(a).into(), like(a).into()]);
        }
        if let Some(h) = &q.host {
            add(" AND (r.host LIKE ? ESCAPE '\\' OR r.ip LIKE ? ESCAPE '\\')", vec![like(h).into(), like(h).into()]);
        }
        if let Some(c) = &q.country {
            add(" AND r.country = ?", vec![c.to_uppercase().into()]);
        }
        if let Some(c) = &q.city {
            add(" AND r.city LIKE ? ESCAPE '\\'", vec![like(c).into()]);
        }
        if q.denied_only {
            sql.push_str(" AND c.verdict = 1");
        }
        if q.incoming_only {
            sql.push_str(" AND c.direction = 1");
        }
        let limit = if q.limit == 0 { 1000 } else { q.limit.min(100_000) };
        sql.push_str(&format!(" ORDER BY c.ts DESC, c.id DESC LIMIT {limit}"));
        let mut stmt = self.db.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| {
            let team: String = r.get(4)?;
            let sid: String = r.get(5)?;
            let ip: String = r.get(12)?;
            let host: String = r.get(15)?;
            let decided: String = r.get(18)?;
            let source: Option<String> = r.get(16)?;
            let pid: u32 = r.get(7)?;
            let uid: u32 = r.get(8)?;
            let is_system: bool = r.get(6)?;
            Ok((
                ConnectionEvent {
                    id: to_u64(r.get(0)?),
                    ts: to_u64(r.get(1)?),
                    app: AppInfo {
                        name: r.get(2)?,
                        path: r.get(3)?,
                        code_id: (!sid.is_empty())
                            .then(|| CodeId { team: (!team.is_empty()).then(|| team.into()), signing_id: sid.into() }),
                        pid,
                        uid,
                        is_system,
                    },
                    helper: r.get::<_, Option<String>>(9)?.map(|p| AppInfo {
                        name: p.rsplit('/').next().unwrap_or(&p).to_owned(),
                        path: p,
                        code_id: None,
                        pid: 0,
                        uid,
                        is_system: false,
                    }),
                    direction: if r.get::<_, i64>(10)? == 1 { Direction::Incoming } else { Direction::Outgoing },
                    protocol: r.get(11)?,
                    remote_ip: ip.parse().unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    remote_port: r.get(13)?,
                    local_port: r.get(14)?,
                    hostname: (!host.is_empty()).then_some(host),
                    hostname_source: None,
                    verdict: verdict_from(r.get(17)?),
                    decided_by: DecidedBy::Fallback,
                    bytes_in: to_u64(r.get(19)?),
                    bytes_out: to_u64(r.get(20)?),
                    open: r.get(21)?,
                    location: Location { country: r.get(22)?, city: r.get(23)?, lat: r.get(24)?, lon: r.get(25)? },
                    site: r.get(26)?,
                },
                decided,
                source,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mut ev, decided, source) = row?;
            ev.decided_by = serde_json::from_str(&decided)?;
            ev.hostname_source = source.map(|s| serde_json::from_str(&s)).transpose()?;
            out.push(ev);
        }
        Ok(out)
    }

    /// Traffic over time, summed across apps (or for one app path).
    ///
    /// Finished periods come from the table of the requested resolution; the
    /// current, not yet rolled-up period comes from the finer tables.
    pub fn traffic(&self, q: &TrafficQuery, now: UnixTime) -> Result<Vec<TrafficPoint>> {
        let span = q.to.saturating_sub(q.from);
        let age = now.saturating_sub(q.from);
        let resolution = q.resolution.unwrap_or(if age <= MINUTE_RETENTION && span <= 6 * 3600 {
            Resolution::Minute
        } else if age <= HOUR_RETENTION && span <= 14 * 86_400 {
            Resolution::Hour
        } else {
            Resolution::Day
        });
        let (_, step) = traffic_table(resolution);
        let hour_start = now / 3600 * 3600;
        let day_start = now / 86_400 * 86_400;
        let sources: Vec<(&str, u64, u64)> = match resolution {
            Resolution::Minute => vec![("traffic_minute", 0, u64::MAX)],
            Resolution::Hour => vec![("traffic_hour", 0, hour_start), ("traffic_minute", hour_start, u64::MAX)],
            Resolution::Day => {
                vec![("traffic_day", 0, day_start), ("traffic_hour", day_start, hour_start), ("traffic_minute", hour_start, u64::MAX)]
            }
        };
        let mut points: std::collections::BTreeMap<u64, TrafficPoint> = std::collections::BTreeMap::new();
        for (table, lo, hi) in sources {
            let (lo, hi) = (lo.max(q.from), hi.min(q.to));
            if lo >= hi {
                continue;
            }
            let sql = format!(
                "SELECT t.bucket / {step} * {step}, SUM(t.bytes_in), SUM(t.bytes_out), SUM(t.allowed), SUM(t.denied)
                 FROM {table} t JOIN app a ON a.id = t.app_id
                 WHERE t.bucket >= ?1 AND t.bucket < ?2 AND (?3 IS NULL OR a.path = ?3)
                 GROUP BY t.bucket / {step}"
            );
            let mut stmt = self.db.prepare_cached(&sql)?;
            let rows = stmt.query_map(params![to_i64(lo), to_i64(hi), q.app], |r| {
                Ok((to_u64(r.get(0)?), to_u64(r.get(1)?), to_u64(r.get(2)?), to_u64(r.get(3)?), to_u64(r.get(4)?)))
            })?;
            for row in rows {
                let (ts, bin, bout, allowed, denied) = row?;
                let p = points.entry(ts).or_insert(TrafficPoint { ts, ..TrafficPoint::default() });
                p.bytes_in += bin;
                p.bytes_out += bout;
                p.allowed += allowed;
                p.denied += denied;
            }
        }
        Ok(points.into_values().collect())
    }

    /// Logs a DNS lookup.
    pub fn insert_dns(&self, d: &DnsRecord) -> Result<()> {
        self.db.execute(
            "INSERT INTO dns_lookup(ts, app, name, qtype, rcode, answers, resolver, millis, blocked) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![to_i64(d.ts), d.app, d.name, d.qtype, d.rcode, serde_json::to_string(&d.answers)?, d.resolver, d.millis, d.blocked],
        )?;
        Ok(())
    }

    /// Searches the DNS log, newest first.
    pub fn dns(&self, q: &DnsQuery) -> Result<Vec<DnsRecord>> {
        let limit = if q.limit == 0 { 1000 } else { q.limit.min(100_000) };
        let mut stmt = self.db.prepare(&format!(
            "SELECT ts, app, name, qtype, rcode, answers, resolver, millis, blocked FROM dns_lookup
             WHERE ts >= ?1 AND (?2 IS NULL OR name LIKE ?2 ESCAPE '\\' OR app LIKE ?2 ESCAPE '\\') AND (?3 = 0 OR blocked IS NOT NULL)
             ORDER BY ts DESC, id DESC LIMIT {limit}"
        ))?;
        let rows = stmt.query_map(params![to_i64(q.since.unwrap_or(0)), q.search.as_deref().map(like), q.blocked_only], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get::<_, String>(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get::<_, Option<String>>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (ts, app, name, qtype, rcode, answers, resolver, millis, blocked) = row?;
            out.push(DnsRecord {
                ts: to_u64(ts),
                app,
                name,
                qtype,
                rcode,
                answers: serde_json::from_str(&answers)?,
                resolver,
                millis,
                blocked,
            });
        }
        Ok(out)
    }

    /// DNS protection statistics since `since`.
    pub fn dns_stats(&self, since: UnixTime) -> Result<hush_ipc::DnsStats> {
        let since = to_i64(since);
        let (total, blocked): (i64, i64) =
            self.db.query_row("SELECT COUNT(*), COUNT(blocked) FROM dns_lookup WHERE ts >= ?1", params![since], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let top = |sql: &str| -> Result<Vec<(String, u64)>> {
            let mut stmt = self.db.prepare(sql)?;
            let rows = stmt.query_map(params![since], |r| {
                Ok((r.get::<_, Option<String>>(0)?.unwrap_or_else(|| "system".into()), to_u64(r.get(1)?)))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        Ok(hush_ipc::DnsStats {
            total: to_u64(total),
            blocked: to_u64(blocked),
            by_reason: top(
                "SELECT blocked, COUNT(*) c FROM dns_lookup WHERE ts >= ?1 AND blocked IS NOT NULL GROUP BY blocked ORDER BY c DESC LIMIT 20",
            )?,
            top_blocked: top(
                "SELECT name, COUNT(*) c FROM dns_lookup WHERE ts >= ?1 AND blocked IS NOT NULL GROUP BY name ORDER BY c DESC LIMIT 15",
            )?,
            top_names: top("SELECT name, COUNT(*) c FROM dns_lookup WHERE ts >= ?1 GROUP BY name ORDER BY c DESC LIMIT 15")?,
            top_apps: top("SELECT app, COUNT(*) c FROM dns_lookup WHERE ts >= ?1 GROUP BY app ORDER BY c DESC LIMIT 10")?,
        })
    }
}

/// Ensures the built-in application groups exist.
pub fn ensure_builtin_groups(store: &Store) -> Result<()> {
    let existing = store.app_groups()?;
    let builtin = [
        (1, "System processes", hush_core::GroupMembers::System),
        (2, "Simulator", hush_core::GroupMembers::PathContains("/Library/Developer/CoreSimulator/".into())),
        (3, "macOS services", hush_core::GroupMembers::AppleServices),
        (
            4,
            "Background downloads (macOS)",
            hush_core::GroupMembers::Keys(
                [
                    "com.apple.softwareupdated",
                    "com.apple.mobileassetd",
                    "com.apple.appstored",
                    "com.apple.bird",
                    "com.apple.cloudd",
                    "com.apple.backupd",
                ]
                .iter()
                .map(|id| hush_core::ProcessKey::Code(hush_core::CodeId { team: None, signing_id: (*id).into() }))
                .collect(),
            ),
        ),
        (
            5,
            "Background sync and updates (apps)",
            hush_core::GroupMembers::PathsContaining(
                [
                    "/Dropbox.app/",
                    "/Google Drive.app/",
                    "/OneDrive.app/",
                    "/Box.app/",
                    "/pCloud Drive.app/",
                    "/MEGAsync.app/",
                    "/Synology Drive Client.app/",
                    "/Backblaze",
                    "/Steam.app/",
                    "/Steam Helper",
                    "/Creative Cloud",
                    "/Adobe Desktop Common/",
                    "/Microsoft AutoUpdate.app/",
                    "/GoogleUpdater",
                    "/Keystone",
                ]
                .iter()
                .map(|p| (*p).into())
                .collect(),
            ),
        ),
    ];
    for (id, name, members) in builtin {
        // Built-in definitions are refreshed on every start so fixes reach existing installs.
        let want = AppGroupInfo { group: AppGroup { id: GroupId(id), members }, name: name.into(), builtin: true };
        if existing.iter().find(|g| g.group.id.0 == id) != Some(&want) {
            store.put_app_group(&mut want.clone())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
