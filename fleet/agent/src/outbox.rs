//! Durable local outbox for Fleet agent events. Events are written here before any network call,
//! so protection and evidence survive server outages; they are deleted only after the server
//! acknowledges the batch.
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

pub struct Outbox {
    conn: Mutex<Connection>,
}

impl Outbox {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        let conn = Connection::open(path).map_err(|e| format!("Could not open agent outbox: {e}"))?;
        Self::init(conn)
    }
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        Self::init(conn)
    }
    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS outbox (
               event_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, created_at INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_outbox_created ON outbox(created_at);
             CREATE TABLE IF NOT EXISTS executed_actions (
               action_id TEXT PRIMARY KEY, executed_at INTEGER NOT NULL, success INTEGER NOT NULL, message TEXT NOT NULL
             );",
        ).map_err(|e| format!("Agent local store migration failed: {e}"))?;
        Ok(Outbox { conn: Mutex::new(conn) })
    }

    /// Queue an event. Duplicate event ids are ignored (idempotent).
    pub fn enqueue(&self, event_id: &str, payload_json: &str, now: i64) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        let n = conn.execute("INSERT OR IGNORE INTO outbox(event_id, payload_json, created_at) VALUES (?1, ?2, ?3)", params![event_id, payload_json, now]).map_err(|e| e.to_string())?;
        Ok(n == 1)
    }

    pub fn count(&self) -> Result<i64, String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        conn.query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0)).map_err(|e| e.to_string())
    }

    /// Oldest events first, bounded batch.
    pub fn take_batch(&self, limit: usize) -> Result<Vec<(String, String)>, String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        let mut stmt = conn.prepare("SELECT event_id, payload_json FROM outbox ORDER BY created_at ASC, rowid ASC LIMIT ?1").map_err(|e| e.to_string())?;
        let rows = stmt.query_map(params![limit as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn ack(&self, event_ids: &[String]) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        for id in event_ids {
            conn.execute("DELETE FROM outbox WHERE event_id = ?1", params![id]).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn mark_failed(&self, event_ids: &[String]) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        for id in event_ids {
            conn.execute("UPDATE outbox SET tries = tries + 1 WHERE event_id = ?1", params![id]).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Keep the queue bounded: drop the oldest events beyond `max_events` and return how many.
    pub fn trim(&self, max_events: usize) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        let n = conn.execute("DELETE FROM outbox WHERE event_id IN (SELECT event_id FROM outbox ORDER BY created_at ASC, rowid ASC LIMIT MAX(0, (SELECT COUNT(*) FROM outbox) - ?1))", params![max_events as i64]).map_err(|e| e.to_string())?;
        Ok(n)
    }

    pub fn action_result(&self, action_id: &str) -> Result<Option<(bool, String)>, String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        let row: Option<(i64, String)> = conn.query_row("SELECT success, message FROM executed_actions WHERE action_id = ?1", params![action_id], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(|e| e.to_string())?;
        Ok(row.map(|(s, m)| (s != 0, m)))
    }

    pub fn record_action_result(&self, action_id: &str, success: bool, message: &str, now: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "outbox lock poisoned".to_string())?;
        conn.execute("INSERT OR REPLACE INTO executed_actions(action_id, executed_at, success, message) VALUES (?1,?2,?3,?4)", params![action_id, now, success as i64, message]).map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_survive_until_acknowledged_and_deduplicate() {
        let ob = Outbox::open_in_memory().unwrap();
        assert!(ob.enqueue("e1", "{\"a\":1}", 10).unwrap());
        assert!(!ob.enqueue("e1", "{\"a\":1}", 11).unwrap());
        assert!(ob.enqueue("e2", "{\"a\":2}", 12).unwrap());
        assert_eq!(ob.count().unwrap(), 2);
        let batch = ob.take_batch(10).unwrap();
        assert_eq!(batch[0].0, "e1");
        assert_eq!(batch[1].0, "e2");
        // Batch was not acked yet (for example, server offline): events are still queued.
        assert_eq!(ob.count().unwrap(), 2);
        ob.ack(&["e1".to_string()]).unwrap();
        assert_eq!(ob.count().unwrap(), 1);
        assert_eq!(ob.take_batch(10).unwrap()[0].0, "e2");
    }

    #[test]
    fn queue_trim_and_action_dedupe() {
        let ob = Outbox::open_in_memory().unwrap();
        for i in 0..5 { ob.enqueue(&format!("e{i}"), "{}", i as i64).unwrap(); }
        assert_eq!(ob.trim(2).unwrap(), 3);
        let left: Vec<String> = ob.take_batch(10).unwrap().into_iter().map(|(id, _)| id).collect();
        assert_eq!(left, vec!["e3".to_string(), "e4".to_string()]);
        assert!(ob.action_result("a1").unwrap().is_none());
        ob.record_action_result("a1", false, "needs elevation", 5).unwrap();
        assert_eq!(ob.action_result("a1").unwrap(), Some((false, "needs elevation".into())));
    }
}
