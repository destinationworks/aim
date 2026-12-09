use std::collections::HashSet;

use aim_proto::address::Selector;
use rusqlite::Connection;

/// Reuse the host's registered selectors across a scan of the same SQLite snapshot.
pub(crate) struct HostVisibility<'a> {
    db: &'a Connection,
    host: &'a str,
    registered_selectors: Option<HashSet<Selector>>,
}

impl<'a> HostVisibility<'a> {
    pub(crate) fn new(db: &'a Connection, host: &'a str) -> Self {
        Self {
            db,
            host,
            registered_selectors: None,
        }
    }

    fn load_registered_selectors(&self) -> rusqlite::Result<HashSet<Selector>> {
        let mut selectors = HashSet::new();
        let mut stmt = self
            .db
            .prepare("SELECT harness, session, repo, caps_json FROM agents WHERE host=?1")?;
        let mut agents = stmt.query([self.host])?;
        while let Some(row) = agents.next()? {
            selectors.insert(Selector::Harness(row.get(0)?));
            selectors.insert(Selector::Session(row.get(1)?));
            if let Some(repo) = row.get(2)? {
                selectors.insert(Selector::Repo(repo));
            }
            let caps: String = row.get(3)?;
            let caps: Vec<String> = serde_json::from_str(&caps).unwrap_or_default();
            selectors.extend(caps.into_iter().map(Selector::Cap));
        }
        Ok(selectors)
    }

    pub(crate) fn can_view(&mut self, sender: &str, to_json: &str) -> rusqlite::Result<bool> {
        if sender
            .split_once(':')
            .is_some_and(|(host, _)| host == self.host)
        {
            return Ok(true);
        }
        let recipients: Vec<String> = serde_json::from_str(to_json).unwrap_or_default();
        for recipient in recipients {
            let Ok(selector) = Selector::parse(&recipient) else {
                continue;
            };
            let visible = match selector {
                Selector::All => true,
                Selector::Host(host) => host == self.host,
                Selector::Agent(id) => id.host == self.host,
                group => {
                    let registered = match &self.registered_selectors {
                        Some(registered) => registered,
                        None => {
                            let registered = self.load_registered_selectors()?;
                            self.registered_selectors.insert(registered)
                        }
                    };
                    registered.contains(&group)
                }
            };
            if visible {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

pub fn host_can_view_message(
    conn: &Connection,
    caller_host: &str,
    sender_str: &str,
    to_json: &str,
) -> rusqlite::Result<bool> {
    HostVisibility::new(conn, caller_host).can_view(sender_str, to_json)
}

#[cfg(test)]
mod visibility_tests {
    use super::*;

    #[test]
    fn visibility_scopes_by_sender_host_explicit_target_and_registered_selectors() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agents (
                id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                harness TEXT NOT NULL,
                session TEXT NOT NULL,
                repo TEXT,
                caps_json TEXT NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO agents(id, host, harness, session, repo, caps_json)
             VALUES('mac:codex:s1', 'mac', 'codex', 's1', 'aim', '[\"rust\"]')",
            [],
        )
        .unwrap();

        assert!(
            host_can_view_message(&conn, "mac", "mac:codex:s1", "[\"win:claude:w1\"]").unwrap()
        );
        assert!(host_can_view_message(&conn, "win", "mac:codex:s1", "[\"*\"]").unwrap());
        assert!(host_can_view_message(&conn, "mac", "win:claude:w1", "[\"host:mac\"]").unwrap());
        assert!(!host_can_view_message(&conn, "linux", "win:claude:w1", "[\"host:mac\"]").unwrap());
        assert!(host_can_view_message(&conn, "mac", "win:claude:w1", "[\"repo:aim\"]").unwrap());
        assert!(host_can_view_message(&conn, "mac", "win:claude:w1", "[\"cap:rust\"]").unwrap());
        assert!(!host_can_view_message(&conn, "mac", "win:claude:w1", "[\"cap:python\"]").unwrap());
    }
}
