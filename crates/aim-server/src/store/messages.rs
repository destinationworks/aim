use std::collections::{HashMap, HashSet};

use crate::config::GroupRole;
use aim_proto::address::{deliverable, AgentId, Recipient, Selector};
use aim_proto::names::check_name;
use aim_proto::wire::{
    AckRequest, AckResponse, InboxResponse, Message, MultiInboxEntry, MultiInboxRequest,
    MultiInboxResponse, SendRequest, SendResponse, ThreadResponse, MAX_EXPIRY_SECS,
};
use aim_proto::{
    Performative, MAX_INBOX_LIMIT, MAX_JSON_RESPONSE_BYTES as RESPONSE_BYTES, UNTRUSTED_NOTICE,
};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    explicit_artifact_refs, host_can_view_message_with_authz, now_ms, CachedAgentMeta,
    HostAuthzPolicy, HostVisibility, SendNotify, Store, StoreError, VISIBLE_MESSAGE_LIMIT,
};

fn encoded_len(value: &impl serde::Serialize) -> Result<usize, StoreError> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|e| StoreError::Internal(e.to_string()))
}

struct ExistingSendRequest {
    seq: i64,
    msg_id: String,
    thread: String,
    expires_ms: i64,
    assigned_group: Option<String>,
    assigned_to: Option<String>,
    task_category: Option<String>,
    assigned_role: Option<String>,
    not_before_ms: Option<i64>,
    idempotency_fingerprint: Option<String>,
    created_ms: i64,
    to_json: String,
    performative: String,
    reply_to: Option<i64>,
    body: String,
    payload_json: Option<String>,
}

fn new_msg_id(now: i64) -> String {
    let mut r = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut r);
    let rand_u64 = u64::from_be_bytes(r);
    format!("msg-{now:012x}-{rand_u64:016x}")
}

fn new_thread_id(now: i64) -> String {
    let mut r = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut r);
    let rand_u64 = u64::from_be_bytes(r);
    format!("thr-{now:012x}-{rand_u64:016x}")
}

fn insert_message_recipients(
    tx: &rusqlite::Transaction<'_>,
    seq: i64,
    to: &[String],
) -> Result<(), StoreError> {
    let mut stmt =
        tx.prepare("INSERT OR IGNORE INTO message_recipients(seq, selector) VALUES(?1, ?2)")?;
    for raw in to {
        if let Ok(sel) = Selector::parse(raw) {
            stmt.execute(params![seq, sel.to_string()])?;
        }
    }
    Ok(())
}

fn notify_targets(to: &[String]) -> Option<Vec<String>> {
    let mut hosts = Vec::new();
    for raw in to {
        let Ok(sel) = Selector::parse(raw) else {
            return None;
        };
        let host = match sel {
            Selector::Host(h) => h,
            Selector::Agent(id) => id.host,
            _ => return None,
        };
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() {
        None
    } else {
        Some(hosts)
    }
}

fn send_request_fingerprint(request: &SendRequest) -> Result<String, StoreError> {
    let encoded = serde_json::to_vec(request).map_err(|error| {
        StoreError::Internal(format!("cannot encode request fingerprint: {error}"))
    })?;
    let digest = Sha256::digest(encoded);
    let hex = b"0123456789abcdef";
    let mut fingerprint = String::with_capacity(digest.len() * 2);
    for byte in digest {
        fingerprint.push(hex[(byte >> 4) as usize] as char);
        fingerprint.push(hex[(byte & 0x0f) as usize] as char);
    }
    Ok(fingerprint)
}

fn touch_sender(
    tx: &rusqlite::Transaction<'_>,
    sender_id: &AgentId,
    sender: &str,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute("DELETE FROM wake_owners WHERE agent=?1", [sender])?;
    tx.execute(
        "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, active_ms, read_position)
         VALUES(?1, ?2, ?3, ?4, '[]', ?5, ?5, 0)
         ON CONFLICT(id) DO UPDATE SET seen_ms=excluded.seen_ms, active_ms=excluded.active_ms",
        params![
            sender,
            sender_id.host,
            sender_id.harness,
            sender_id.session,
            now
        ],
    )?;
    Ok(())
}

impl Store {
    pub fn send(
        &self,
        host: &str,
        mut req: SendRequest,
    ) -> Result<(SendResponse, Option<SendNotify>), StoreError> {
        let selectors = req.validate().map_err(StoreError::BadRequest)?;
        let request_fingerprint = req
            .idempotency_key
            .as_ref()
            .map(|_| send_request_fingerprint(&req))
            .transpose()?;
        let sender_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        let authz = self.authz();
        authz
            .check_agent_identity(&sender_id)
            .map_err(StoreError::Forbidden)?;
        let sender_str = sender_id.to_string();
        let now = now_ms();
        let requested_group = selectors.iter().find_map(|selector| match selector {
            Selector::Group(name) => Some(name.as_str()),
            _ => None,
        });
        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        if let Some(ref idem) = req.idempotency_key {
            let existing: Option<ExistingSendRequest> = tx
                .query_row(
                    "SELECT seq, msg_id, thread, expires_ms, assigned_group, assigned_to,
                            task_category, assigned_role, not_before_ms,
                            idempotency_fingerprint, created_ms, to_json, performative,
                            reply_to, body, payload_json
                     FROM messages WHERE sender=?1 AND idempotency_key=?2",
                    params![&sender_str, idem],
                    |r| {
                        Ok(ExistingSendRequest {
                            seq: r.get(0)?,
                            msg_id: r.get(1)?,
                            thread: r.get(2)?,
                            expires_ms: r.get(3)?,
                            assigned_group: r.get(4)?,
                            assigned_to: r.get(5)?,
                            task_category: r.get(6)?,
                            assigned_role: r.get(7)?,
                            not_before_ms: r.get(8)?,
                            idempotency_fingerprint: r.get(9)?,
                            created_ms: r.get(10)?,
                            to_json: r.get(11)?,
                            performative: r.get(12)?,
                            reply_to: r.get(13)?,
                            body: r.get(14)?,
                            payload_json: r.get(15)?,
                        })
                    },
                )
                .optional()?;
            if let Some(existing) = existing {
                let ExistingSendRequest {
                    seq,
                    msg_id,
                    thread,
                    expires_ms,
                    assigned_group: stored_group,
                    assigned_to: stored_assignee,
                    task_category: stored_category,
                    assigned_role: stored_role,
                    not_before_ms: stored_not_before_ms,
                    idempotency_fingerprint: stored_fingerprint,
                    created_ms,
                    to_json: stored_to_json,
                    performative: stored_performative,
                    reply_to: stored_reply_to,
                    body: stored_body,
                    payload_json: stored_payload_json,
                } = existing;
                if expires_ms <= now {
                    return Err(StoreError::Conflict(
                        "idempotency key belongs to an expired retained message".into(),
                    ));
                }
                let legacy_request_matches = || -> Result<bool, StoreError> {
                    let request_to_json = serde_json::to_string(&req.to)
                        .map_err(|error| StoreError::Internal(error.to_string()))?;
                    let request_payload_json = req
                        .payload
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|error| StoreError::Internal(error.to_string()))?;
                    let requested_ttl_ms = req
                        .expires_in_secs
                        .map(|secs| (secs as i64).saturating_mul(1000))
                        .unwrap_or(self.cfg.default_message_ttl_ms);
                    let expiry_matches = expires_ms.saturating_sub(created_ms) == requested_ttl_ms;
                    let recipient_matches = if let Some(group) = stored_group.as_deref() {
                        let group_selector = vec![format!("group:{group}")];
                        let assigned_recipient = stored_assignee
                            .as_ref()
                            .map(|assignee| vec![assignee.clone()])
                            .map(|recipient| serde_json::to_string(&recipient))
                            .transpose()
                            .map_err(|error| StoreError::Internal(error.to_string()))?;
                        requested_group == Some(group)
                            && req.to == group_selector
                            && assigned_recipient.as_deref() == Some(stored_to_json.as_str())
                            && stored_assignee.is_some()
                            && stored_role.is_some()
                            && req.task_category == stored_category
                            && req.not_before_ms == stored_not_before_ms
                    } else {
                        requested_group.is_none()
                            && stored_assignee.is_none()
                            && stored_role.is_none()
                            && req.task_category == stored_category
                            && req.not_before_ms == stored_not_before_ms
                            && request_to_json == stored_to_json
                    };
                    Ok(stored_fingerprint.is_none()
                        && req.lease_secs.is_none()
                        && recipient_matches
                        && req.performative.as_str() == stored_performative
                        && req.reply_to.map(|seq| seq as i64) == stored_reply_to
                        && req.thread.as_ref().is_none_or(|value| value == &thread)
                        && req.body == stored_body
                        && request_payload_json == stored_payload_json
                        && expiry_matches)
                };
                if stored_fingerprint
                    .as_deref()
                    .is_some_and(|stored| request_fingerprint.as_deref() == Some(stored))
                    || (stored_fingerprint.is_none() && legacy_request_matches()?)
                {
                    self.check_agent_quota(&tx, &sender_str)?;
                    touch_sender(&tx, &sender_id, &sender_str, now)?;
                    tx.commit()?;
                    return Ok((
                        SendResponse {
                            seq: seq as u64,
                            msg_id,
                            thread,
                            duplicate: true,
                            assigned_to: stored_assignee,
                            assigned_group: stored_group,
                            task_category: stored_category,
                            assigned_role: stored_role,
                            not_before_ms: stored_not_before_ms,
                        },
                        None,
                    ));
                }
                return Err(StoreError::Conflict(
                    "idempotency key was already used with different request content".into(),
                ));
            }
        }

        let requested_category = req.task_category.as_deref();
        let group_config = requested_group
            .map(|group_name| {
                let (group, enabled_hosts) = match &self.keyring {
                    Some(keyring) => keyring
                        .group_policy(group_name)
                        .map(|(group, hosts)| (Some(group), Some(hosts)))
                        .unwrap_or((None, None)),
                    None => (
                        self.cfg
                            .groups
                            .iter()
                            .find(|group| group.name == group_name)
                            .cloned(),
                        None,
                    ),
                };
                let group = group.ok_or_else(|| StoreError::NotFound("group not found".into()))?;
                let category =
                    requested_category.expect("group request validation requires task_category");
                let permission = group.posting_permissions.iter().find(|permission| {
                    permission.host == host
                        && permission
                            .task_categories
                            .iter()
                            .any(|allowed| allowed == category)
                });
                let Some(permission) = permission else {
                    return Err(StoreError::NotFound("group not found".into()));
                };
                let max_schedule_delay_secs = permission.max_schedule_delay_secs;
                let expires_in_secs = req
                    .expires_in_secs
                    .expect("group request validation requires expires_in_secs");
                if expires_in_secs > permission.max_expires_in_secs {
                    return Err(StoreError::BadRequest(
                        "expires_in_secs exceeds the group posting grant".into(),
                    ));
                }
                Ok((group, enabled_hosts, max_schedule_delay_secs))
            })
            .transpose()?;

        // Keep sender's last-seen fresh without overwriting registered metadata.
        self.check_agent_quota(&tx, &sender_str)?;
        touch_sender(&tx, &sender_id, &sender_str, now)?;

        if let Some(not_before_ms) = req.not_before_ms {
            let max_schedule_delay_secs = group_config
                .as_ref()
                .map(|(_, _, max_delay)| *max_delay)
                .unwrap_or(MAX_EXPIRY_SECS);
            let ttl_ms = req
                .expires_in_secs
                .map(|secs| (secs as i64).saturating_mul(1000))
                .unwrap_or(self.cfg.default_message_ttl_ms);
            let expires_ms = now.saturating_add(ttl_ms);
            let latest_not_before_ms =
                now.saturating_add((max_schedule_delay_secs as i64).saturating_mul(1000));
            if not_before_ms <= now
                || not_before_ms > latest_not_before_ms
                || not_before_ms >= expires_ms
            {
                return Err(StoreError::BadRequest(
                    "not_before_ms is outside the allowed schedule horizon or message lifetime"
                        .into(),
                ));
            }
        }

        // Existing idempotent messages remain retryable when the storage quota
        // has since filled.
        let host_start = format!("{host}:");
        let host_end = format!("{host};");
        let host_msg_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM messages WHERE sender >= ?1 AND sender < ?2",
            params![host_start, host_end],
            |r| r.get(0),
        )?;
        if host_msg_count as usize >= self.cfg.max_messages_per_host {
            return Err(StoreError::StorageFull(format!(
                "message storage full for host '{host}' (max {} messages)",
                self.cfg.max_messages_per_host
            )));
        }
        let msg_count: i64 = tx.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?;
        if msg_count as usize >= self.cfg.max_messages {
            return Err(StoreError::StorageFull(format!(
                "message storage full (max {} messages)",
                self.cfg.max_messages
            )));
        }

        let (assigned_to, assigned_role) = if let Some((group, enabled_hosts, _)) = group_config {
            let cutoff_ms = now.saturating_sub(self.cfg.agent_ttl_ms);
            let category = requested_category.expect("group request validation requires category");
            let candidates: Vec<String> = group
                .members
                .iter()
                .filter(|member| {
                    let permitted_role = match req.performative {
                        Performative::Request => member.role == GroupRole::Specialist,
                        Performative::RequestVerify => member.role == GroupRole::Reviewer,
                        _ => false,
                    };
                    permitted_role
                        && member
                            .responsibilities
                            .iter()
                            .any(|responsibility| responsibility == category)
                        && enabled_hosts.as_ref().is_none_or(|hosts| {
                            AgentId::parse_full(&member.agent)
                                .is_ok_and(|agent| hosts.contains(&agent.host))
                        })
                })
                .map(|member| member.agent.clone())
                .collect();
            let assignee = crate::assignment::choose(
                &tx,
                &group.name,
                category,
                &candidates,
                cutoff_ms,
                &sender_str,
            )?;
            let selected_member = group
                .members
                .iter()
                .find(|member| member.agent == assignee)
                .ok_or_else(|| StoreError::Internal("selected group member disappeared".into()))?;
            req.to = vec![assignee.clone()];
            (
                Some(assignee),
                Some(selected_member.role.as_str().to_string()),
            )
        } else {
            (None, None)
        };
        let assigned_group = requested_group.map(str::to_string);
        let task_category = req.task_category.clone();
        let not_before_ms = req.not_before_ms;

        let artifact_refs =
            explicit_artifact_refs(req.payload.as_ref()).map_err(StoreError::BadRequest)?;
        let mut shareable_artifact_refs = Vec::new();
        for sha256 in &artifact_refs {
            let owned_and_live: bool = tx
                .query_row(
                    "SELECT 1 FROM artifacts a
                     JOIN artifact_owners o ON o.sha256 = a.sha256
                     WHERE a.sha256=?1 AND a.expires_ms > ?2 AND o.host=?3 AND o.expires_ms > ?2",
                    params![sha256, now, host],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            // Keep an arbitrary non-owner reference as message data, but never
            // let it grant access to the referenced artifact.
            if owned_and_live {
                shareable_artifact_refs.push(sha256.clone());
            }
        }

        let msg_id = new_msg_id(now);
        let thread = if let Some(parent_seq_u64) = req.reply_to {
            let parent_seq = i64::try_from(parent_seq_u64)
                .map_err(|_| StoreError::BadRequest("reply_to out of range".into()))?;
            struct ParentRow {
                sender: String,
                to_json: String,
                perf_str: String,
                thread: String,
                accepted_by: Option<String>,
                accept_expires_ms: Option<i64>,
                closed: i64,
                expires_ms: i64,
                assigned_group: Option<String>,
                assigned_to: Option<String>,
            }
            let parent_row: Option<ParentRow> = tx
                .query_row(
                    "SELECT sender, to_json, performative, thread, accepted_by, accept_expires_ms, closed, expires_ms,
                            assigned_group, assigned_to
                     FROM messages WHERE seq=?1",
                    [parent_seq],
                    |r| {
                        Ok(ParentRow {
                            sender: r.get(0)?,
                            to_json: r.get(1)?,
                            perf_str: r.get(2)?,
                            thread: r.get(3)?,
                            accepted_by: r.get(4)?,
                            accept_expires_ms: r.get(5)?,
                            closed: r.get(6)?,
                            expires_ms: r.get(7)?,
                            assigned_group: r.get(8)?,
                            assigned_to: r.get(9)?,
                        })
                    },
                )
                .optional()?;
            let Some(ParentRow {
                sender: parent_sender,
                to_json: parent_to_json,
                perf_str: parent_perf_str,
                thread: parent_thread,
                accepted_by,
                accept_expires_ms,
                closed,
                expires_ms: parent_expires,
                assigned_group: parent_assigned_group,
                assigned_to: parent_assigned_to,
            }) = parent_row
            else {
                return Err(StoreError::NotFound(format!(
                    "parent message seq {parent_seq_u64} not found"
                )));
            };

            // Host isolation: can caller host view this parent message?
            if !host_can_view_message_with_authz(
                &tx,
                host,
                &parent_sender,
                &parent_to_json,
                &authz,
            )? {
                return Err(StoreError::NotFound(format!(
                    "parent message seq {parent_seq_u64} not found"
                )));
            }

            if parent_expires <= now {
                return Err(StoreError::BadRequest(format!(
                    "parent message seq {parent_seq_u64} has expired"
                )));
            }
            let parent_perf = Performative::parse(&parent_perf_str)
                .ok_or_else(|| StoreError::Internal("corrupt parent performative".into()))?;
            if !req.performative.may_reply_to(parent_perf) {
                return Err(StoreError::BadRequest(format!(
                    "{} cannot reply to {}",
                    req.performative.as_str(),
                    parent_perf.as_str()
                )));
            }
            if let Some(ref req_thread) = req.thread {
                if req_thread != &parent_thread {
                    return Err(StoreError::BadRequest(format!(
                        "reply thread '{req_thread}' must match parent thread '{parent_thread}'"
                    )));
                }
            }

            if parent_perf.is_request() {
                if closed != 0 {
                    return Err(StoreError::Conflict(format!(
                        "request seq {parent_seq_u64} is already closed"
                    )));
                }
                let sender_is_direct_recipient = parent_assigned_to.as_deref()
                    == Some(sender_str.as_str())
                    || (parent_assigned_group.is_none()
                        && serde_json::from_str::<Vec<String>>(&parent_to_json)
                            .unwrap_or_default()
                            .iter()
                            .any(|raw| {
                                Selector::parse(raw)
                                    .is_ok_and(|sel| sel.is_direct_match(&sender_id))
                            }));
                let sender_requester_progress = req.performative == Performative::Progress
                    && parent_sender == sender_str
                    && !sender_is_direct_recipient;
                if parent_assigned_group.is_some()
                    && matches!(
                        req.performative,
                        Performative::Accept
                            | Performative::Reject
                            | Performative::Progress
                            | Performative::Result
                    )
                    && !sender_requester_progress
                    && parent_assigned_to.as_deref() != Some(sender_str.as_str())
                {
                    return Err(StoreError::Conflict(
                        "group task controls are limited to the persisted assignee".into(),
                    ));
                }
                if parent_assigned_group.is_none()
                    && parent_sender == sender_str
                    && !sender_is_direct_recipient
                    && matches!(
                        req.performative,
                        Performative::Accept | Performative::Reject | Performative::Result
                    )
                {
                    return Err(StoreError::Conflict(
                        "original requester cannot ACCEPT, REJECT, or send RESULT on own request"
                            .into(),
                    ));
                }
                if parent_assigned_group.is_none()
                    && !sender_requester_progress
                    && matches!(
                        req.performative,
                        Performative::Accept
                            | Performative::Reject
                            | Performative::Progress
                            | Performative::Result
                    )
                {
                    let parent_sender_id = AgentId::parse_full(&parent_sender).map_err(|_| {
                        StoreError::Internal("corrupt parent sender in request".into())
                    })?;
                    let visible_selectors: Vec<Selector> =
                        serde_json::from_str::<Vec<String>>(&parent_to_json)
                            .unwrap_or_default()
                            .iter()
                            .filter_map(|raw| Selector::parse(raw).ok())
                            .filter(|sel| {
                                authz.selector_visible_to_host(sel, &parent_sender_id.host, host)
                            })
                            .collect();
                    let sender_meta: Option<(Option<String>, String)> = tx
                        .query_row(
                            "SELECT repo, caps_json FROM agents WHERE id=?1",
                            [&sender_str],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    let (raw_repo, raw_caps): (Option<String>, Vec<String>) = match sender_meta {
                        Some((repo, caps_json)) => (
                            repo,
                            serde_json::from_str::<Vec<String>>(&caps_json).unwrap_or_default(),
                        ),
                        None => (None, Vec::new()),
                    };
                    let effective_repo = raw_repo
                        .as_deref()
                        .filter(|repo| authz.host_allows_repo(&sender_id.host, repo));
                    let effective_caps: Vec<String> = raw_caps
                        .into_iter()
                        .filter(|cap| authz.host_allows_cap(&sender_id.host, cap))
                        .collect();
                    let recipient = Recipient {
                        id: &sender_id,
                        repo: effective_repo,
                        caps: &effective_caps,
                    };
                    if !deliverable(
                        &visible_selectors,
                        &parent_sender_id,
                        &recipient,
                        sender_is_direct_recipient,
                    ) {
                        return Err(StoreError::Conflict(
                            "only an addressed recipient may ACCEPT, REJECT, PROGRESS, or send RESULT on this request".into(),
                        ));
                    }
                }
                if sender_requester_progress && req.lease_secs.is_some() {
                    return Err(StoreError::BadRequest(
                        "original requester cannot set lease_secs on own request".into(),
                    ));
                }
                let lease_ms = req
                    .lease_secs
                    .map(|s| (s as i64).saturating_mul(1000))
                    .unwrap_or(self.cfg.default_accept_lease_ms);
                let active_holder = accepted_by
                    .as_deref()
                    .filter(|holder| *holder != sender_str && accept_expires_ms.unwrap_or(0) > now);

                match req.performative {
                    Performative::Accept => {
                        if let Some(holder) = active_holder {
                            return Err(StoreError::Conflict(format!(
                                "request seq {parent_seq_u64} is already accepted by {holder}"
                            )));
                        }
                        tx.execute(
                            "UPDATE messages SET accepted_by=?1, accept_expires_ms=?2 WHERE seq=?3",
                            params![&sender_str, now.saturating_add(lease_ms), parent_seq],
                        )?;
                    }
                    Performative::Progress => {
                        if !sender_requester_progress {
                            if let Some(holder) = active_holder {
                                return Err(StoreError::Conflict(format!(
                                    "request seq {parent_seq_u64} is accepted by {holder}"
                                )));
                            }
                            tx.execute(
                                "UPDATE messages SET accepted_by=?1, accept_expires_ms=?2 WHERE seq=?3",
                                params![&sender_str, now.saturating_add(lease_ms), parent_seq],
                            )?;
                        }
                    }
                    Performative::Reject => {
                        if let Some(holder) = active_holder {
                            return Err(StoreError::Conflict(format!(
                                "request seq {parent_seq_u64} is accepted by {holder}"
                            )));
                        }
                        if accepted_by.as_deref() == Some(sender_str.as_str()) {
                            tx.execute(
                                "UPDATE messages SET accepted_by=NULL, accept_expires_ms=NULL WHERE seq=?1",
                                [parent_seq],
                            )?;
                        }
                    }
                    Performative::Result => {
                        if let Some(holder) = active_holder {
                            return Err(StoreError::Conflict(format!(
                                "request seq {parent_seq_u64} is leased by {holder}"
                            )));
                        }
                        // RESULT closes the request; accept_expires_ms is cleared to NULL
                        tx.execute(
                            "UPDATE messages SET closed=1, accepted_by=COALESCE(accepted_by, ?1), accept_expires_ms=NULL WHERE seq=?2",
                            params![&sender_str, parent_seq],
                        )?;
                    }
                    Performative::Cancel => {
                        if parent_sender != sender_str {
                            return Err(StoreError::Conflict(
                                "only the original sender may CANCEL a request or query".into(),
                            ));
                        }
                        tx.execute(
                            "UPDATE messages SET closed=1, accept_expires_ms=NULL WHERE seq=?1",
                            [parent_seq],
                        )?;
                    }
                    _ => {}
                }
            } else if parent_perf == Performative::Query {
                if closed != 0 {
                    return Err(StoreError::Conflict(format!(
                        "query seq {parent_seq_u64} is already closed"
                    )));
                }
                if req.performative == Performative::Cancel {
                    if parent_sender != sender_str {
                        return Err(StoreError::Conflict(
                            "only the original sender may CANCEL a request or query".into(),
                        ));
                    }
                    tx.execute("UPDATE messages SET closed=1 WHERE seq=?1", [parent_seq])?;
                }
            } else if req.performative == Performative::Cancel {
                if parent_sender != sender_str {
                    return Err(StoreError::Conflict(
                        "only the original sender may CANCEL a request or query".into(),
                    ));
                }
                if closed != 0 {
                    return Err(StoreError::Conflict(format!(
                        "query seq {parent_seq_u64} is already closed"
                    )));
                }
                tx.execute("UPDATE messages SET closed=1 WHERE seq=?1", [parent_seq])?;
            }
            parent_thread
        } else {
            // New root message: block injecting into an existing thread
            if let Some(ref req_thread) = req.thread {
                let thread_exists: bool = tx
                    .query_row(
                        "SELECT 1 FROM messages WHERE thread=?1 LIMIT 1",
                        [req_thread],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if thread_exists {
                    return Err(StoreError::Conflict(format!(
                        "thread '{req_thread}' already exists; use reply_to to participate"
                    )));
                }
                req_thread.clone()
            } else {
                new_thread_id(now)
            }
        };

        let ttl_ms = req
            .expires_in_secs
            .map(|s| (s as i64).saturating_mul(1000))
            .unwrap_or(self.cfg.default_message_ttl_ms);
        let expires_ms = now.saturating_add(ttl_ms);
        let to_json =
            serde_json::to_string(&req.to).map_err(|e| StoreError::Internal(e.to_string()))?;
        let payload_json = req
            .payload
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::Internal(e.to_string()))?;

        let reply_to_i64 = match req.reply_to {
            Some(v) => Some(
                i64::try_from(v)
                    .map_err(|_| StoreError::BadRequest("reply_to out of range".into()))?,
            ),
            None => None,
        };

        tx.execute(
            "INSERT INTO messages(msg_id, created_ms, expires_ms, sender, to_json, performative, thread,
             reply_to, body, payload_json, idempotency_key, idempotency_fingerprint,
             assigned_group, assigned_to, task_category, assigned_role, not_before_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                msg_id,
                now,
                expires_ms,
                sender_str,
                to_json,
                req.performative.as_str(),
                thread,
                reply_to_i64,
                req.body,
                payload_json,
                req.idempotency_key,
                request_fingerprint.as_deref(),
                assigned_group,
                assigned_to,
                task_category,
                assigned_role,
                not_before_ms,
            ],
        )?;
        let seq = tx.last_insert_rowid() as u64;
        for sha256 in shareable_artifact_refs {
            tx.execute(
                "INSERT INTO artifact_shares(sha256, message_seq, shared_by_host)
                 VALUES(?1, ?2, ?3)",
                params![sha256, seq as i64, host],
            )?;
        }
        insert_message_recipients(&tx, seq as i64, &req.to)?;
        let target_hosts = notify_targets(&req.to);
        tx.commit()?;

        Ok((
            SendResponse {
                seq,
                msg_id,
                thread,
                duplicate: false,
                assigned_to,
                assigned_group,
                task_category,
                assigned_role,
                not_before_ms,
            },
            Some(SendNotify { seq, target_hosts }),
        ))
    }

    pub fn inbox(
        &self,
        host: &str,
        agent: &str,
        after: Option<u64>,
        limit: Option<u32>,
        thread: Option<&str>,
        include_self: bool,
    ) -> Result<InboxResponse, StoreError> {
        self.inbox_with_options(host, agent, after, limit, thread, include_self, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn inbox_with_options(
        &self,
        host: &str,
        agent: &str,
        after: Option<u64>,
        limit: Option<u32>,
        thread: Option<&str>,
        include_self: bool,
        passive: bool,
    ) -> Result<InboxResponse, StoreError> {
        let agent_id = AgentId::from_local(host, agent).map_err(StoreError::BadRequest)?;
        if let Some(t) = thread {
            check_name("thread", t).map_err(StoreError::BadRequest)?;
        }
        let after_i64 = match after {
            Some(v) => Some(
                i64::try_from(v)
                    .map_err(|_| StoreError::BadRequest("after out of range".into()))?,
            ),
            None => None,
        };
        let max_rows = limit.unwrap_or(100).clamp(1, MAX_INBOX_LIMIT) as usize;
        let now = now_ms();

        let db = self.read_pool.acquire()?;
        let tx = db.unchecked_transaction()?;

        let agent_str = agent_id.to_string();
        let meta = Self::lookup_agent_meta(&tx, &agent_str)?;
        let read_position = meta.read_position;
        let seen_ms = meta.seen_ms;
        let active_ms = meta.active_ms;

        // Read the boundary and recipient-visible messages from the same
        // SQLite snapshot. A send committed after this snapshot is established
        // is deferred to the next request and cannot be skipped by a persisted
        // `next_after` cursor.
        let seq_head: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;
        let seq_head = seq_head.max(0) as u64;

        let authz = self.authz();
        authz
            .check_agent_identity(&agent_id)
            .map_err(StoreError::Forbidden)?;
        let envelope = InboxResponse {
            notice: UNTRUSTED_NOTICE.into(),
            messages: Vec::new(),
            seq_head,
            next_after: u64::MAX,
            read_position,
        };
        let (messages, next_after, _) = Self::inbox_in_tx(
            &tx,
            &agent_id,
            &meta,
            after_i64,
            max_rows,
            thread,
            include_self,
            now,
            seq_head,
            Some(RESPONSE_BYTES.saturating_sub(encoded_len(&envelope)?)),
            &authz,
        )?;

        tx.commit()?;
        drop(db);

        self.refresh_stale_agents(vec![(agent_str, seen_ms, active_ms)], now, !passive)?;

        Ok(InboxResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            messages,
            seq_head,
            next_after,
            read_position,
        })
    }

    pub fn inbox_multi(
        &self,
        host: &str,
        req: &MultiInboxRequest,
    ) -> Result<MultiInboxResponse, StoreError> {
        const MAX_MULTI_INBOX_TOTAL_MESSAGES: usize = 500;

        req.validate().map_err(StoreError::BadRequest)?;
        let max_rows = req.limit.unwrap_or(100).clamp(1, MAX_INBOX_LIMIT) as usize;
        let now = now_ms();

        struct ResolvedQuery<'a> {
            id: AgentId,
            id_str: String,
            raw_agent: &'a str,
            after_i64: Option<i64>,
            thread: Option<&'a str>,
            include_self: bool,
        }

        let mut resolved = Vec::with_capacity(req.agents.len());
        let mut seen = HashSet::with_capacity(req.agents.len());
        for q in &req.agents {
            let id = AgentId::from_local(host, &q.agent).map_err(StoreError::BadRequest)?;
            let id_str = id.to_string();
            let after_i64 = match q.after {
                Some(v) => Some(
                    i64::try_from(v)
                        .map_err(|_| StoreError::BadRequest("after out of range".into()))?,
                ),
                None => None,
            };
            if !seen.insert((id_str.clone(), q.thread.clone(), after_i64, q.include_self)) {
                return Err(StoreError::BadRequest(
                    "duplicate agent inbox query in multi-inbox request".into(),
                ));
            }
            resolved.push(ResolvedQuery {
                id,
                id_str,
                raw_agent: q.agent.as_str(),
                after_i64,
                thread: q.thread.as_deref(),
                include_self: q.include_self,
            });
        }

        let db = self.read_pool.acquire()?;
        let tx = db.unchecked_transaction()?;

        let seq_head: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;
        let seq_head = seq_head.max(0) as u64;

        let authz = self.authz();
        let mut meta_cache: HashMap<String, CachedAgentMeta> = HashMap::new();
        let mut stale_candidates = Vec::new();
        let mut inboxes = Vec::with_capacity(resolved.len());
        let mut remaining_messages = MAX_MULTI_INBOX_TOTAL_MESSAGES;
        // Reserve the actual escaped envelope, including every entry and worst-case cursors.
        let envelope = MultiInboxResponse {
            notice: UNTRUSTED_NOTICE.into(),
            seq_head,
            inboxes: resolved
                .iter()
                .map(|q| MultiInboxEntry {
                    agent: q.raw_agent.into(),
                    thread: q.thread.map(str::to_owned),
                    messages: Vec::new(),
                    seq_head,
                    next_after: u64::MAX,
                    read_position: u64::MAX,
                })
                .collect(),
        };
        let mut remaining_bytes = RESPONSE_BYTES.saturating_sub(encoded_len(&envelope)?);

        for q in &resolved {
            authz
                .check_agent_identity(&q.id)
                .map_err(StoreError::Forbidden)?;
            if !meta_cache.contains_key(&q.id_str) {
                let meta = Self::lookup_agent_meta(&tx, &q.id_str)?;
                stale_candidates.push((q.id_str.clone(), meta.seen_ms, meta.active_ms));
                meta_cache.insert(q.id_str.clone(), meta);
            }
            let meta = &meta_cache[&q.id_str];
            let entry_limit = max_rows.min(remaining_messages);
            let (messages, next_after, used_bytes) = Self::inbox_in_tx(
                &tx,
                &q.id,
                meta,
                q.after_i64,
                entry_limit,
                q.thread,
                q.include_self,
                now,
                seq_head,
                Some(remaining_bytes),
                &authz,
            )?;
            remaining_messages = remaining_messages.saturating_sub(messages.len());
            remaining_bytes = remaining_bytes.saturating_sub(used_bytes);
            inboxes.push(MultiInboxEntry {
                agent: q.raw_agent.to_string(),
                thread: q.thread.map(str::to_string),
                messages,
                seq_head,
                next_after,
                read_position: meta.read_position,
            });
        }

        tx.commit()?;
        drop(db);

        // Default multi-inbox polls to passive so un-upgraded wake daemons
        // cannot falsely extend claim owner activity (`active_ms`).
        let passive = req.passive.unwrap_or(true);
        self.refresh_stale_agents(stale_candidates, now, !passive)?;

        Ok(MultiInboxResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            seq_head,
            inboxes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn inbox_in_tx(
        tx: &rusqlite::Transaction<'_>,
        agent_id: &AgentId,
        meta: &CachedAgentMeta,
        after_i64: Option<i64>,
        max_rows: usize,
        thread: Option<&str>,
        include_self: bool,
        now: i64,
        seq_head: u64,
        remaining_bytes: Option<usize>,
        authz: &HostAuthzPolicy,
    ) -> Result<(Vec<Message>, u64, usize), StoreError> {
        use rusqlite::types::Value as SqlValue;

        let effective_repo = meta
            .repo
            .as_deref()
            .filter(|repo| authz.host_allows_repo(&agent_id.host, repo));
        let effective_caps: Vec<String> = meta
            .caps
            .iter()
            .filter(|cap| authz.host_allows_cap(&agent_id.host, cap))
            .cloned()
            .collect();
        let recipient = Recipient {
            id: agent_id,
            repo: effective_repo,
            caps: &effective_caps,
        };
        let effective_after = after_i64.unwrap_or(meta.read_position as i64);

        let mut candidate_selectors = vec![
            "*".to_string(),
            format!("host:{}", agent_id.host),
            format!("harness:{}", agent_id.harness),
            agent_id.to_string(),
            agent_id.session.clone(),
        ];
        if let Some(repo) = effective_repo {
            candidate_selectors.push(format!("repo:{repo}"));
        }
        for cap in &effective_caps {
            candidate_selectors.push(format!("cap:{cap}"));
        }

        let start_idx = if thread.is_some() { 4 } else { 3 };
        let placeholders = (0..candidate_selectors.len())
            .map(|offset| format!("?{}", start_idx + offset))
            .collect::<Vec<_>>()
            .join(", ");

        let sql = if thread.is_some() {
            format!(
                "SELECT m.seq, m.msg_id, m.created_ms, m.expires_ms, m.sender, m.to_json, m.performative, m.thread, m.reply_to, m.body, m.payload_json,
                        m.assigned_group, m.task_category, m.assigned_role, m.not_before_ms
                 FROM messages m
                 WHERE m.thread = ?3 AND m.seq > ?1 AND m.expires_ms > ?2
                   AND EXISTS (
                       SELECT 1 FROM message_recipients mr
                       WHERE mr.seq = m.seq AND mr.selector IN ({placeholders})
                   )
                 ORDER BY m.seq ASC"
            )
        } else {
            format!(
                "SELECT DISTINCT m.seq, m.msg_id, m.created_ms, m.expires_ms, m.sender, m.to_json, m.performative, m.thread, m.reply_to, m.body, m.payload_json,
                        m.assigned_group, m.task_category, m.assigned_role, m.not_before_ms
                 FROM message_recipients mr
                 JOIN messages m ON m.seq = mr.seq
                 WHERE mr.selector IN ({placeholders}) AND mr.seq > ?1 AND m.expires_ms > ?2
                 ORDER BY m.seq ASC"
            )
        };

        let mut sql_params: Vec<SqlValue> = Vec::with_capacity(3 + candidate_selectors.len());
        sql_params.push(SqlValue::Integer(effective_after));
        sql_params.push(SqlValue::Integer(now));
        if let Some(t) = thread {
            sql_params.push(SqlValue::Text(t.to_string()));
        }
        for sel in candidate_selectors {
            sql_params.push(SqlValue::Text(sel));
        }

        let mut messages = Vec::new();
        let mut used_bytes = 0usize;
        let mut hit_limit = false;
        let mut stmt = tx.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(sql_params))?;
        while let Some(row) = rows.next()? {
            let sender: String = row.get(4)?;
            let Ok(sender_id) = AgentId::parse_full(&sender) else {
                continue;
            };
            let to_json: String = row.get(5)?;
            let to_strings: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
            let selectors: Vec<Selector> = to_strings
                .iter()
                .filter_map(|s| Selector::parse(s).ok())
                .filter(|sel| authz.selector_visible_to_host(sel, &sender_id.host, &agent_id.host))
                .collect();
            if deliverable(&selectors, &sender_id, &recipient, include_self) {
                if messages.len() >= max_rows {
                    hit_limit = true;
                    break;
                }
                let msg = decode_message_row(row)?;
                let msg_bytes = encoded_len(&msg)? + usize::from(!messages.is_empty());
                if let Some(budget) = remaining_bytes {
                    if used_bytes.saturating_add(msg_bytes) > budget {
                        hit_limit = true;
                        break;
                    }
                }
                used_bytes = used_bytes.saturating_add(msg_bytes);
                messages.push(msg);
            }
        }
        drop(rows);
        drop(stmt);

        let last_seq = messages
            .last()
            .map_or(effective_after.max(0) as u64, |message| message.seq);
        let next_after = if !hit_limit && thread.is_none() {
            seq_head.max(last_seq).max(effective_after.max(0) as u64)
        } else {
            last_seq
        };

        Ok((messages, next_after, used_bytes))
    }

    pub fn ack(&self, host: &str, req: AckRequest) -> Result<AckResponse, StoreError> {
        req.validate().map_err(StoreError::BadRequest)?;
        let agent_id = AgentId::from_local(host, &req.agent).map_err(StoreError::BadRequest)?;
        self.authz()
            .check_agent_identity(&agent_id)
            .map_err(StoreError::Forbidden)?;
        let agent_str = agent_id.to_string();
        let now = now_ms();
        let read_to_i64 = i64::try_from(req.read_to)
            .map_err(|_| StoreError::BadRequest("read_to out of range".into()))?;

        let mut db = self
            .conn
            .lock()
            .map_err(|_| StoreError::Internal("db lock poisoned".into()))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let seq_head: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| {
                r.get(0)
            })?;
        let clamped_read_to = read_to_i64.min(seq_head);
        self.check_agent_quota(&tx, &agent_str)?;

        if !req.passive {
            tx.execute("DELETE FROM wake_owners WHERE agent=?1", [&agent_str])?;
        }
        tx.execute(
            "INSERT INTO agents(id, host, harness, session, caps_json, seen_ms, active_ms, read_position)
             VALUES(?1, ?2, ?3, ?4, '[]', ?5, ?7, ?6)
             ON CONFLICT(id) DO UPDATE SET
               seen_ms=excluded.seen_ms,
               active_ms=COALESCE(excluded.active_ms, agents.active_ms),
               read_position=MAX(agents.read_position, excluded.read_position)",
            params![
                agent_str,
                agent_id.host,
                agent_id.harness,
                agent_id.session,
                now,
                clamped_read_to,
                (!req.passive).then_some(now),
            ],
        )?;
        let read_position: i64 = tx.query_row(
            "SELECT read_position FROM agents WHERE id=?1",
            [&agent_str],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(AckResponse {
            agent: agent_str,
            read_position: read_position.max(0) as u64,
        })
    }

    pub fn thread(&self, caller_host: &str, thread: &str) -> Result<ThreadResponse, StoreError> {
        self.thread_after(caller_host, thread, None)
    }

    pub fn thread_after(
        &self,
        caller_host: &str,
        thread: &str,
        after: Option<u64>,
    ) -> Result<ThreadResponse, StoreError> {
        check_name("thread", thread).map_err(StoreError::BadRequest)?;
        if let Some(cursor) = after {
            if i64::try_from(cursor).is_err() {
                return Err(StoreError::BadRequest("after out of range".into()));
            }
        }
        let now = now_ms();
        let db = self.read_pool.acquire()?;

        let mut messages = Vec::new();
        let mut accepted_by = None;
        let mut accept_expires_ms = None;
        let mut closed = false;
        let authz = self.authz();
        let mut visibility = HostVisibility::new_with_authz(&db, caller_host, &authz);
        let mut caller_has_visible = false;
        let mut truncated = false;

        // Scan unexpired rows in chronological order so thread existence, host
        // authorization, and request lease/closure state remain accurate even
        // when `after` skips earlier messages.
        let mut stmt = db.prepare(
            "SELECT seq, msg_id, created_ms, expires_ms, sender, to_json, performative, thread, reply_to, body, payload_json,
                    assigned_group, task_category, assigned_role, not_before_ms,
                    accepted_by, accept_expires_ms, closed
             FROM messages WHERE thread=?1 AND expires_ms > ?2 ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query(params![thread, now])?;
        while let Some(row) = rows.next()? {
            let perf: String = row.get(6)?;
            let is_request = Performative::parse(&perf).is_some_and(Performative::is_request);
            // After the page fills, only later visible requests can change the lease summary.
            if truncated && !is_request {
                continue;
            }
            let sender: String = row.get(4)?;
            let to_json: String = row.get(5)?;
            if !visibility.can_view(&sender, &to_json)? {
                continue;
            }
            caller_has_visible = true;
            if is_request {
                let ab: Option<String> = row.get(15)?;
                let ae: Option<i64> = row.get(16)?;
                closed = row.get::<_, i64>(17)? != 0;
                accepted_by = ab.filter(|_| ae.unwrap_or(0) > now || closed);
                accept_expires_ms = if closed {
                    None
                } else {
                    accepted_by.as_ref().and(ae)
                };
            }
            let seq = row.get::<_, i64>(0)? as u64;
            if after.is_none_or(|cursor| seq > cursor) {
                if messages.len() < VISIBLE_MESSAGE_LIMIT {
                    messages.push(decode_message_row(row)?);
                } else {
                    truncated = true;
                }
            }
        }
        drop(rows);
        drop(stmt);

        if !caller_has_visible {
            return Err(StoreError::NotFound(format!("thread '{thread}' not found")));
        }

        Ok(ThreadResponse {
            notice: UNTRUSTED_NOTICE.to_string(),
            thread: thread.to_string(),
            messages,
            accepted_by,
            accept_expires_ms,
            closed,
            truncated,
        })
    }
}

fn decode_message_row(row: &rusqlite::Row<'_>) -> Result<Message, rusqlite::Error> {
    let seq: i64 = row.get(0)?;
    let to_json: String = row.get(5)?;
    let to: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
    let perf_str: String = row.get(6)?;
    let performative = Performative::parse(&perf_str).unwrap_or(Performative::Announce);
    let reply_to: Option<i64> = row.get(8)?;
    let payload_json: Option<String> = row.get(10)?;
    let payload: Option<Value> = payload_json.and_then(|s| serde_json::from_str(&s).ok());
    Ok(Message {
        seq: seq as u64,
        msg_id: row.get(1)?,
        created_ms: row.get(2)?,
        expires_ms: row.get(3)?,
        sender: row.get(4)?,
        to,
        assigned_group: row.get(11)?,
        task_category: row.get(12)?,
        assigned_role: row.get(13)?,
        not_before_ms: row.get(14)?,
        performative,
        thread: row.get(7)?,
        reply_to: reply_to.map(|v| v as u64),
        body: row.get(9)?,
        payload,
    })
}
