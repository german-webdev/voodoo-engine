use crate::{queue::State, *};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::path::Path;

pub(crate) struct Store(Connection);

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode::*;
        match e.sqlite_error_code() {
            Some(DatabaseBusy | DatabaseLocked) => Self::Busy,
            Some(DiskFull) => Self::DiskFull,
            Some(DatabaseCorrupt | NotADatabase) => Self::CorruptStore,
            _ => Self::Storage,
        }
    }
}

fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let mut blob = serde_json::to_vec(v).map_err(|_| Error::Internal)?;
    blob.extend(Sha256::digest(&blob));
    Ok(blob)
}
fn decode<T: DeserializeOwned>(blob: Vec<u8>) -> Result<T> {
    let (data, digest) = blob.split_at(blob.len().checked_sub(32).ok_or(Error::CorruptStore)?);
    if Sha256::digest(data)[..] != *digest {
        return Err(Error::CorruptStore);
    }
    serde_json::from_slice(data).map_err(|_| Error::CorruptStore)
}

const SCHEMA: &str = "
CREATE TABLE profile (id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL);
CREATE TABLE requests (id BLOB PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE effects (id BLOB PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE changes (rev INTEGER PRIMARY KEY, body BLOB NOT NULL);
PRAGMA user_version=1;";

impl Store {
    pub fn open(path: &Path, new: bool, roots: Vec<queue::Identity>) -> Result<(Self, State)> {
        let flags = OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if !new {
            if !path.try_exists()? || path.metadata()?.len() < 100 {
                return Err(Error::CorruptStore);
            }
            let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            match db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))? {
                1 => (),
                0 => return Err(Error::CorruptStore),
                _ => return Err(Error::SchemaTooNew),
            }
            if db.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))? != "ok" {
                return Err(Error::CorruptStore);
            }
        }
        let mut mode = flags | OpenFlags::SQLITE_OPEN_READ_WRITE;
        if new {
            mode |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let mut db = Connection::open_with_flags(path, mode)?;
        db.busy_timeout(std::time::Duration::from_millis(100))?;
        let journal: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")?;
        if journal != "wal" || db.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))? != 2
        {
            return Err(Error::Storage);
        }
        let state = if new {
            let state = State::new(roots)?;
            let tx = db.transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.execute("INSERT INTO profile VALUES (1,?1)", [encode(&state)?])?;
            tx.commit()?;
            state
        } else {
            let s: State = decode(
                db.query_row("SELECT body FROM profile WHERE id=1", [], |r| r.get(0))
                    .map_err(|_| Error::CorruptStore)?,
            )?;
            let last: i64 =
                db.query_row("SELECT COALESCE(MAX(rev),0) FROM changes", [], |r| r.get(0))?;
            if s.roots.len() != 8
                || s.tasks.iter().any(|t| {
                    t.spec.root >= 8
                        || t.view.durable > t.spec.length
                        || t.view.total != Some(t.spec.length)
                })
                || i64::try_from(s.revision).ok() != Some(last)
            {
                return Err(Error::CorruptStore);
            }
            if last != 0 {
                let event: Event = decode(db.query_row(
                    "SELECT body FROM changes WHERE rev=?1",
                    [last],
                    |r| r.get(0),
                )?)?;
                if event.after != s.snapshot() {
                    return Err(Error::CorruptStore);
                }
            }
            s
        };
        Ok((Self(db), state))
    }
    pub fn receipt(&self, e: &Envelope) -> Result<Option<Receipt>> {
        let data = self
            .0
            .query_row(
                "SELECT body FROM requests WHERE id=?1",
                [&e.request.0],
                |r| r.get(0),
            )
            .optional()?;
        let Some(data) = data else { return Ok(None) };
        let (input, receipt): (Envelope, Receipt) = decode(data)?;
        if input != *e {
            return Err(Error::IdConflict);
        }
        Ok(Some(receipt))
    }
    pub fn outcome(&self, effect: Id) -> Result<Outcome> {
        let data = self
            .0
            .query_row("SELECT body FROM effects WHERE id=?1", [&effect.0], |r| {
                r.get(0)
            })
            .optional()?;
        decode(data.ok_or(Error::UnknownOutcome)?)
    }
    pub fn commit(
        &mut self,
        state: &State,
        event: &Event,
        command: Option<(&Envelope, &Receipt)>,
        observer: &dyn Observer,
    ) -> Result<()> {
        let tx = self.0.transaction()?;
        if tx.execute("UPDATE profile SET body=?1 WHERE id=1", [encode(state)?])? != 1 {
            return Err(Error::CorruptStore);
        }
        tx.execute(
            "INSERT INTO changes VALUES (?1,?2)",
            params![
                i64::try_from(state.revision).map_err(|_| Error::Internal)?,
                encode(event)?
            ],
        )?;
        if state.revision > HISTORY {
            tx.execute(
                "DELETE FROM changes WHERE rev<=?1",
                [(state.revision - HISTORY) as i64],
            )?;
        }
        if let Some((e, r)) = command {
            tx.execute(
                "INSERT INTO requests VALUES (?1,?2)",
                params![e.request.0, encode(&(e, r))?],
            )?;
        }
        for (id, outcome) in &event.finished {
            tx.execute(
                "INSERT INTO effects VALUES (?1,?2)",
                params![id.0, encode(outcome)?],
            )?;
        }
        if matches!(event.change, Change::Checkpoint(_)) {
            observer.at(Point::BeforeCheckpoint)?;
        }
        tx.commit()?;
        Ok(())
    }
    pub fn since(&self, after: Cursor, now: Cursor) -> Result<Vec<Event>> {
        if after.ordinal != 0
            || after.incarnation != now.incarnation
            || after.revision > now.revision
            || now.revision - after.revision > SUBSCRIBER
        {
            return Err(Error::ResetRequired);
        }
        let mut stmt = self
            .0
            .prepare("SELECT body FROM changes WHERE rev>?1 ORDER BY rev")?;
        let mut out = Vec::new();
        for row in stmt.query_map([after.revision as i64], |r| r.get(0))? {
            let event: Event = decode(row?)?;
            if event.after.cursor.revision != after.revision + 1 + out.len() as u64
                || event.after.cursor.incarnation != now.incarnation
            {
                return Err(Error::ResetRequired);
            }
            out.push(event);
        }
        if out.len() as u64 != now.revision - after.revision {
            return Err(Error::ResetRequired);
        }
        Ok(out)
    }
}

#[cfg(feature = "http")]
impl Store {
    pub(crate) fn http_list(&self) -> Result<Vec<crate::http::Record>> {
        self.0.execute_batch(
            "CREATE TABLE IF NOT EXISTS http_downloads(id INTEGER PRIMARY KEY, body BLOB NOT NULL)",
        )?;
        let mut stmt = self
            .0
            .prepare("SELECT id, body FROM http_downloads ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut out = vec![];
        while let Some(row) = rows.next()? {
            let item: crate::http::Record = decode(row.get(1)?)?;
            if row.get::<_, i64>(0)? != item.view.id as i64 || item.view.id != out.len() as u64 + 1
            {
                return Err(Error::CorruptStore);
            }
            out.push(item);
        }
        Ok(out)
    }
    pub(crate) fn http_until(&self, origin: [u8; 32], delay: Option<u64>) -> Result<u64> {
        self.0.execute_batch("CREATE TABLE IF NOT EXISTS http_cooldowns(origin BLOB PRIMARY KEY, body BLOB NOT NULL)")?;
        let old = self
            .0
            .query_row(
                "SELECT body FROM http_cooldowns WHERE origin=?1",
                [origin],
                |r| r.get(0),
            )
            .optional()?
            .map(decode::<([u8; 32], u64)>)
            .transpose()?
            .unwrap_or((origin, 0));
        if old.0 != origin {
            return Err(Error::CorruptStore);
        }
        if let Some(deadline) = delay
            && deadline > old.1
        {
            self.0.execute(
                "INSERT OR REPLACE INTO http_cooldowns VALUES(?1,?2)",
                params![origin, encode(&(origin, deadline))?],
            )?;
            return Ok(deadline);
        }
        Ok(old.1)
    }
    pub(crate) fn http_save(&self, item: &crate::http::Record) -> Result<()> {
        self.0.execute("INSERT INTO http_downloads VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
            params![i64::try_from(item.view.id).map_err(|_|Error::CorruptStore)?,encode(item)?])?;
        Ok(())
    }
}
