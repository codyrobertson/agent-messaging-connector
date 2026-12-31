use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};
use sqlx::Row;

use crate::crypto::{canonical_json, fresh_token, now_secs, sha256_hex, validate_id};
use crate::relay::Relay;
use crate::types::{
    AgentPresence, ApiError, AuthGrant, BoardAgentView, BoardPost, BoardPostResult, BoardSession,
    BoardSnapshot, BoardSpawn, BoardSummary, BoardTask, BoardWakeBadge, WakeEvent, SCOPES,
};

const MAX_BOARD_POST_BYTES: usize = 16 * 1024;
const MAX_TASK_TITLE_CHARS: usize = 200;
const MAX_LINK_CHARS: usize = 512;
const WAKE_LOOP_WINDOW_SECS: f64 = 300.0; // 5 minutes
const WAKE_LOOP_MAX_PER_PAIR: i64 = 6;

impl Relay {
    /// Idempotently seeds the default universal `#hq` board and canonical harness/alias metadata
    /// without clobbering existing agent names or DM rooms.
    pub async fn ensure_default_hq_board(&self) -> Result<(), ApiError> {
        let now = now_secs();
        let all_scopes = json!(SCOPES);

        // Seed canonical agents if missing, or backfill unknown harness / empty aliases.
        let defaults: &[(&str, &str, &str, &[&str], bool)] = &[
            ("cody", "Cody", "human", &["mackenzie"], true),
            ("antigravity", "Antigravity", "antigravity", &["agy"], true),
            ("clanker", "Clanker", "chatgpt", &["chatgpt"], false),
            (
                "theobert-matthews-iii",
                "TB3",
                "grok",
                &["tb3", "theobert"],
                false,
            ),
        ];

        let mut tx = self.pool().begin().await?;

        for (id, name, harness, aliases, _) in defaults {
            sqlx::query(
                "INSERT INTO agents(id, name, scopes, callback_origins, revocation_epoch, created, harness, aliases) \
                 VALUES($1, $2, $3, '[]'::jsonb, 1, $4, $5, $6) \
                 ON CONFLICT(id) DO UPDATE SET \
                   harness = CASE WHEN agents.harness = 'unknown' OR agents.harness = '' THEN excluded.harness ELSE agents.harness END, \
                   aliases = CASE WHEN agents.aliases = '[]'::jsonb THEN excluded.aliases ELSE agents.aliases END",
            )
            .bind(id)
            .bind(name)
            .bind(&all_scopes)
            .bind(now)
            .bind(harness)
            .bind(json!(aliases))
            .execute(&mut *tx)
            .await?;
        }

        // Create default `#hq` universal board (separate from `clanker-theobert` DM room — Choice 1A).
        sqlx::query(
            "INSERT INTO rooms(id, name, paused, created, kind, goal, wakes_paused) \
             VALUES('hq', 'HQ', FALSE, $1, 'board', 'Universal agent coordination board', FALSE) \
             ON CONFLICT(id) DO UPDATE SET kind = 'board'",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;

        for (id, _, _, _, can_broadcast) in defaults {
            sqlx::query(
                "INSERT INTO room_members(room_id, agent_id, can_broadcast) VALUES('hq', $1, $2) \
                 ON CONFLICT(room_id, agent_id) DO NOTHING",
            )
            .bind(id)
            .bind(*can_broadcast)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Synthesizes an operator `@cody` grant for authenticated Admin cookie / token requests.
    pub fn cody_admin_grant(&self) -> AuthGrant {
        AuthGrant {
            grant_id: "admin-cody".to_string(),
            agent: "cody".to_string(),
            agent_name: "Cody".to_string(),
            scopes: SCOPES.iter().map(|s| (*s).to_string()).collect(),
            client: "admin".to_string(),
            kind: "admin".to_string(),
        }
    }

    pub async fn list_boards(&self, grant: Option<&AuthGrant>) -> Result<Vec<BoardSummary>, ApiError> {
        let rows = if let Some(g) = grant {
            sqlx::query(
                "SELECT r.id, r.name, COALESCE(r.goal, ''), r.wakes_paused, \
                        (SELECT COUNT(*) FROM board_tasks t WHERE t.board_id = r.id AND t.status = 'open'), \
                        (SELECT COUNT(*) FROM board_tasks t WHERE t.board_id = r.id AND t.status = 'active'), \
                        (SELECT COUNT(*) FROM room_members rm2 WHERE rm2.room_id = r.id) \
                 FROM rooms r \
                 JOIN room_members rm ON rm.room_id = r.id AND rm.agent_id = $1 \
                 WHERE r.kind = 'board' \
                 ORDER BY CASE WHEN r.id = 'hq' THEN 0 ELSE 1 END, r.id ASC",
            )
            .bind(&g.agent)
            .fetch_all(self.pool())
            .await?
        } else {
            sqlx::query(
                "SELECT r.id, r.name, COALESCE(r.goal, ''), r.wakes_paused, \
                        (SELECT COUNT(*) FROM board_tasks t WHERE t.board_id = r.id AND t.status = 'open'), \
                        (SELECT COUNT(*) FROM board_tasks t WHERE t.board_id = r.id AND t.status = 'active'), \
                        (SELECT COUNT(*) FROM room_members rm2 WHERE rm2.room_id = r.id) \
                 FROM rooms r \
                 WHERE r.kind = 'board' \
                 ORDER BY CASE WHEN r.id = 'hq' THEN 0 ELSE 1 END, r.id ASC",
            )
            .fetch_all(self.pool())
            .await?
        };

        Ok(rows
            .into_iter()
            .map(|r| BoardSummary {
                id: r.get(0),
                name: r.get(1),
                goal: r.get(2),
                wakes_paused: r.get(3),
                open_tasks: r.get(4),
                active_tasks: r.get(5),
                member_count: r.get(6),
            })
            .collect())
    }

    pub async fn create_board(
        &self,
        id: &str,
        name: Option<&str>,
        goal: Option<&str>,
        members: &[String],
        broadcast_senders: &[String],
    ) -> Result<BoardSummary, ApiError> {
        validate_id(id, "board id")?;
        let now = now_secs();
        let display_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(id)
            .to_string();
        let goal_text = goal.unwrap_or("").trim().chars().take(240).collect::<String>();

        // Default members: cody + antigravity + clanker + TB3 if empty, always include cody & antigravity.
        let mut final_members: Vec<String> = if members.is_empty() {
            vec![
                "cody".to_string(),
                "antigravity".to_string(),
                "clanker".to_string(),
                "theobert-matthews-iii".to_string(),
            ]
        } else {
            members.to_vec()
        };
        for core in ["cody", "antigravity"] {
            if !final_members.iter().any(|m| m == core) {
                final_members.push(core.to_string());
            }
        }
        for m in &final_members {
            validate_id(m, "member agent id")?;
        }

        let mut tx = self.pool().begin().await?;
        sqlx::query(
            "INSERT INTO rooms(id, name, paused, created, kind, goal, wakes_paused) \
             VALUES($1, $2, FALSE, $3, 'board', $4, FALSE) \
             ON CONFLICT(id) DO UPDATE SET kind = 'board', name = excluded.name, goal = excluded.goal",
        )
        .bind(id)
        .bind(&display_name)
        .bind(now)
        .bind(&goal_text)
        .execute(&mut *tx)
        .await?;

        let all_scopes = json!(SCOPES);
        for m in &final_members {
            sqlx::query(
                "INSERT INTO agents(id, name, scopes, callback_origins, revocation_epoch, created) \
                 VALUES($1, $1, $2, '[]'::jsonb, 1, $3) ON CONFLICT(id) DO NOTHING",
            )
            .bind(m)
            .bind(&all_scopes)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            let can_b = m == "cody"
                || m == "antigravity"
                || broadcast_senders.iter().any(|b| b == m);
            sqlx::query(
                "INSERT INTO room_members(room_id, agent_id, can_broadcast) VALUES($1, $2, $3) \
                 ON CONFLICT(room_id, agent_id) DO UPDATE SET can_broadcast = excluded.can_broadcast",
            )
            .bind(id)
            .bind(m)
            .bind(can_b)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

        self.emit_board_event("board.updated", id, "cody", "Cody", None)
            .await;

        Ok(BoardSummary {
            id: id.to_string(),
            name: display_name,
            goal: goal_text,
            wakes_paused: false,
            open_tasks: 0,
            active_tasks: 0,
            member_count: final_members.len() as i64,
        })
    }

    pub async fn set_board_wakes_paused(
        &self,
        board_id: &str,
        paused: bool,
    ) -> Result<Value, ApiError> {
        let res = sqlx::query(
            "UPDATE rooms SET wakes_paused = $1 WHERE id = $2 AND kind = 'board'",
        )
        .bind(paused)
        .bind(board_id)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::not_found(
                "board_not_found",
                format!("board '{board_id}' not found"),
            ));
        }
        self.emit_board_event("board.updated", board_id, "cody", "Cody", None)
            .await;
        Ok(json!({ "ok": true, "board": board_id, "wakes_paused": paused }))
    }

    pub async fn set_board_goal(&self, board_id: &str, goal: &str) -> Result<Value, ApiError> {
        let clean = goal.trim().chars().take(240).collect::<String>();
        let res = sqlx::query("UPDATE rooms SET goal = $1 WHERE id = $2 AND kind = 'board'")
            .bind(&clean)
            .bind(board_id)
            .execute(self.pool())
            .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::not_found(
                "board_not_found",
                format!("board '{board_id}' not found"),
            ));
        }
        self.emit_board_event("board.updated", board_id, "cody", "Cody", None)
            .await;
        Ok(json!({ "ok": true, "board": board_id, "goal": clean }))
    }

    pub async fn set_agent_profile(
        &self,
        agent_id: &str,
        harness: Option<&str>,
        aliases: Option<Vec<String>>,
    ) -> Result<(), ApiError> {
        if let Some(h) = harness.map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query("UPDATE agents SET harness = $1 WHERE id = $2")
                .bind(h)
                .bind(agent_id)
                .execute(self.pool())
                .await?;
        }
        if let Some(al) = aliases {
            let norm: Vec<String> = al
                .into_iter()
                .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            sqlx::query("UPDATE agents SET aliases = $1 WHERE id = $2")
                .bind(json!(norm))
                .bind(agent_id)
                .execute(self.pool())
                .await?;
        }
        Ok(())
    }

    pub async fn board_read(
        &self,
        grant: Option<&AuthGrant>,
        board_id: Option<&str>,
        since_seq: i64,
        limit: i64,
        include_done: bool,
    ) -> Result<BoardSnapshot, ApiError> {
        let board = board_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("hq");

        let room_row = sqlx::query(
            "SELECT name, COALESCE(goal, ''), wakes_paused, COALESCE(approval_required, FALSE), kind FROM rooms WHERE id = $1",
        )
        .bind(board)
        .fetch_optional(self.pool())
        .await?;
        let Some(room_row) = room_row else {
            return Err(ApiError::not_found(
                "board_not_found",
                format!("board '{board}' does not exist"),
            ));
        };
        let board_name: String = room_row.get(0);
        let goal: String = room_row.get(1);
        let wakes_paused: bool = room_row.get(2);
        let approval_required: bool = room_row.get(3);

        if let Some(g) = grant {
            if !g.scopes.iter().any(|s| s == "messages:read") {
                return Err(ApiError::forbidden(
                    "insufficient_scope",
                    "token lacks required scope 'messages:read'",
                ));
            }
            let is_member: Option<i32> = sqlx::query_scalar(
                "SELECT 1 FROM room_members WHERE room_id = $1 AND agent_id = $2",
            )
            .bind(board)
            .bind(&g.agent)
            .fetch_optional(self.pool())
            .await?;
            if is_member.is_none() {
                return Err(ApiError::forbidden(
                    "not_a_member",
                    format!("agent '{}' is not a member of board '{board}'", g.agent),
                ));
            }
            let _ = sqlx::query("UPDATE agents SET last_seen_at = $1 WHERE id = $2")
                .bind(now_secs())
                .bind(&g.agent)
                .execute(self.pool())
                .await;
        }

        let now = now_secs();
        let capped_limit = if limit <= 0 { 25 } else { limit.min(100) };

        // 1. Tasks (active + open + last 5 done, excluding archived)
        let task_rows = sqlx::query(
            "SELECT t.id, t.board_id, t.board_num, t.title, t.status, t.assignee, \
                    a.name, a.harness, t.link, t.version, t.created_by, t.created_at, t.updated_at \
             FROM board_tasks t \
             LEFT JOIN agents a ON a.id = t.assignee \
             WHERE t.board_id = $1 AND t.status != 'archived' \
             ORDER BY CASE t.status WHEN 'active' THEN 0 WHEN 'open' THEN 1 ELSE 2 END, \
                      t.updated_at DESC, t.board_num ASC",
        )
        .bind(board)
        .fetch_all(self.pool())
        .await?;

        let mut tasks = Vec::new();
        let mut done_kept = 0usize;
        let mut active_task_by_agent: HashMap<String, (i32, String)> = HashMap::new();
        let mut task_num_by_id: HashMap<String, i32> = HashMap::new();

        for r in task_rows {
            let tid: String = r.get(0);
            let num: i32 = r.get(2);
            let title: String = r.get(3);
            let status: String = r.get(4);
            let assignee: Option<String> = r.get(5);
            task_num_by_id.insert(tid.clone(), num);

            if status == "active" {
                if let Some(ref own) = assignee {
                    active_task_by_agent
                        .entry(own.clone())
                        .or_insert_with(|| (num, title.clone()));
                }
            }
            if status == "done" && !include_done {
                if done_kept >= 5 {
                    continue;
                }
                done_kept += 1;
            }
            tasks.push(BoardTask {
                id: tid,
                board_id: r.get(1),
                num,
                title,
                status,
                assignee,
                assignee_name: r.get(6),
                assignee_harness: r.get(7),
                link: r.get(8),
                version: r.get(9),
                created_by: r.get(10),
                created_at: r.get(11),
                updated_at: r.get(12),
            });
        }

        // 2. Roster
        let member_rows = sqlx::query(
            "SELECT rm.agent_id, COALESCE(a.name, rm.agent_id), COALESCE(a.harness, 'unknown'), \
                    COALESCE(a.aliases, '[]'::jsonb), rm.can_broadcast, a.last_seen_at \
             FROM room_members rm \
             LEFT JOIN agents a ON a.id = rm.agent_id \
             WHERE rm.room_id = $1 \
             ORDER BY CASE rm.agent_id WHEN 'cody' THEN 0 WHEN 'antigravity' THEN 1 WHEN 'clanker' THEN 2 ELSE 3 END, rm.agent_id ASC",
        )
        .bind(board)
        .fetch_all(self.pool())
        .await?;

        let presence_map = self.board_presence_map(board);
        let mac_runner_online = presence_map
            .get("antigravity")
            .is_some_and(|p| p.expires_at > now);
        let remote_runner_configured = std::env::var("CLANKER_REMOTE_SPAWN_URL")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());

        let mut agents = Vec::with_capacity(member_rows.len());
        for r in member_rows {
            let aid: String = r.get(0);
            let aname: String = r.get(1);
            let harness: String = r.get(2);
            let aliases_val: Value = r.get(3);
            let can_broadcast: bool = r.get(4);
            let last_seen_at: Option<f64> = r.get(5);

            let sub_row = sqlx::query(
                "SELECT s.format, \
                        (SELECT d.last_status FROM deliveries d WHERE d.subscription = s.id AND d.last_status IS NOT NULL ORDER BY d.due DESC LIMIT 1), \
                        (SELECT d.latency_ms FROM deliveries d WHERE d.subscription = s.id AND d.latency_ms IS NOT NULL ORDER BY d.due DESC LIMIT 1) \
                 FROM subscriptions s \
                 JOIN grants g ON g.id = s.grant_id \
                 WHERE s.agent = $1 AND (s.room = $2 OR s.room = '*' OR s.board_fanout = TRUE) \
                   AND s.expires > $3 AND g.revoked = FALSE AND s.secret_enc != '' AND s.verified_at IS NOT NULL \
                 ORDER BY CASE WHEN s.room = $2 THEN 0 ELSE 1 END, s.expires DESC LIMIT 1",
            )
            .bind(&aid)
            .bind(board)
            .bind(now)
            .fetch_optional(self.pool())
            .await?;

            let (has_wake, wake_format, last_status, last_latency_ms) = match sub_row {
                Some(sr) => (true, sr.get(0), sr.get(1), sr.get(2)),
                None => (false, None, None, None),
            };
            let (active_task_num, active_task_title) = active_task_by_agent
                .get(&aid)
                .map(|(n, t)| (Some(*n), Some(t.clone())))
                .unwrap_or((None, None));
            let (presence_state, presence_detail) = presence_map
                .get(&aid)
                .map(|p| {
                    (
                        Some(p.state.clone()),
                        if p.detail.is_empty() {
                            None
                        } else {
                            Some(p.detail.clone())
                        },
                    )
                })
                .unwrap_or((None, None));

            agents.push(BoardAgentView {
                id: aid,
                name: aname,
                harness,
                aliases: json_to_strings(&aliases_val),
                can_broadcast,
                has_wake,
                wake_format,
                last_status,
                last_latency_ms,
                last_seen_at,
                active_task_num,
                active_task_title,
                presence_state,
                presence_detail,
            });
        }

        // 3. Posts (messages in this board room, recipient = '*')
        let fetch_limit = capped_limit + 1;
        let post_rows = if since_seq > 0 {
            sqlx::query(
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), \
                        COALESCE(a.harness, 'unknown'), m.body, COALESCE(m.mentions, '[]'::jsonb), \
                        m.task_id, m.created \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = $1 AND m.recipient = '*' AND m.seq > $2 \
                 ORDER BY m.seq ASC LIMIT $3",
            )
            .bind(board)
            .bind(since_seq)
            .bind(fetch_limit)
            .fetch_all(self.pool())
            .await?
        } else {
            let mut latest = sqlx::query(
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), \
                        COALESCE(a.harness, 'unknown'), m.body, COALESCE(m.mentions, '[]'::jsonb), \
                        m.task_id, m.created \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = $1 AND m.recipient = '*' \
                 ORDER BY m.seq DESC LIMIT $2",
            )
            .bind(board)
            .bind(fetch_limit)
            .fetch_all(self.pool())
            .await?;
            latest.reverse();
            latest
        };

        let has_more = post_rows.len() as i64 > capped_limit;
        let trimmed_rows: Vec<_> = if has_more && since_seq == 0 {
            post_rows.into_iter().skip(1).collect()
        } else if has_more {
            post_rows.into_iter().take(capped_limit as usize).collect()
        } else {
            post_rows
        };

        let post_ids: Vec<String> = trimmed_rows.iter().map(|r| r.get::<String, _>(1)).collect();
        let mut wakes_by_msg: HashMap<String, Vec<BoardWakeBadge>> = HashMap::new();
        if !post_ids.is_empty() {
            let wrows = sqlx::query(
                "SELECT d.message, s.agent, d.state, d.last_status, d.latency_ms, d.id \
                 FROM deliveries d JOIN subscriptions s ON s.id = d.subscription \
                 WHERE d.message = ANY($1) \
                 ORDER BY d.due ASC",
            )
            .bind(&post_ids)
            .fetch_all(self.pool())
            .await?;
            for wr in wrows {
                let mid: String = wr.get(0);
                wakes_by_msg.entry(mid).or_default().push(BoardWakeBadge {
                    agent: wr.get(1),
                    state: wr.get(2),
                    http_status: wr.get(3),
                    latency_ms: wr.get(4),
                    delivery_id: Some(wr.get(5)),
                });
            }
        }

        let posts: Vec<BoardPost> = trimmed_rows
            .into_iter()
            .map(|r| {
                let pid: String = r.get(1);
                let tid: Option<String> = r.get(8);
                let task_num = tid.as_ref().and_then(|id| task_num_by_id.get(id).copied());
                let wakes = wakes_by_msg.remove(&pid).unwrap_or_default();
                BoardPost {
                    seq: r.get(0),
                    id: pid,
                    board_id: r.get(2),
                    author: r.get(3),
                    author_name: r.get(4),
                    author_harness: r.get(5),
                    body: r.get(6),
                    mentions: json_to_strings(&r.get::<Value, _>(7)),
                    task_id: tid,
                    task_num,
                    created: r.get(9),
                    wakes,
                }
            })
            .collect();

        let next_seq = posts.last().map(|p| p.seq).unwrap_or(since_seq);

        // 4. Recent/active remote spawn requests (pending_approval, queued, running, plus latest few done/failed)
        let spawn_rows = sqlx::query(
            "SELECT id, board_id, requested_by, COALESCE(target, 'auto'), mode, model, repo, \
                    prompt, task_id, task_num, status, approved_by, claimed_by, conversation_id, \
                    result_summary, created_at, updated_at \
             FROM board_spawns \
             WHERE board_id = $1 AND status != 'dismissed' \
             ORDER BY CASE status WHEN 'pending_approval' THEN 0 WHEN 'running' THEN 1 WHEN 'queued' THEN 2 ELSE 3 END, \
                      created_at DESC \
             LIMIT 10",
        )
        .bind(board)
        .fetch_all(self.pool())
        .await?;
        let spawns: Vec<BoardSpawn> = spawn_rows.into_iter().map(row_to_spawn).collect();
        let sessions = self.board_sessions(board);

        Ok(BoardSnapshot {
            board: board.to_string(),
            name: board_name,
            goal,
            wakes_paused,
            approval_required,
            mac_runner_online,
            remote_runner_configured,
            agents,
            tasks,
            posts,
            spawns,
            sessions,
            next_seq,
            has_more,
        })
    }

    pub async fn board_post(
        &self,
        grant: &AuthGrant,
        board_id: Option<&str>,
        text: &str,
        task_ref: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<BoardPostResult, ApiError> {
        if !grant.scopes.iter().any(|s| s == "messages:send") {
            return Err(ApiError::forbidden(
                "insufficient_scope",
                "token lacks required scope 'messages:send'",
            ));
        }
        let body = text.trim();
        if body.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_body",
                "board post text must not be empty",
            ));
        }
        if body.len() > MAX_BOARD_POST_BYTES {
            return Err(ApiError::bad_request(
                "body_too_large",
                format!("board post exceeds {MAX_BOARD_POST_BYTES} bytes"),
            ));
        }
        let board = board_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("hq");

        let explicit_idem = idempotency_key.map(str::trim).filter(|s| !s.is_empty());

        let mut tx = self.pool().begin().await?;
        let now = now_secs();

        let room_row = sqlx::query(
            "SELECT paused, wakes_paused, kind FROM rooms WHERE id = $1",
        )
        .bind(board)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(room_row) = room_row else {
            return Err(ApiError::not_found(
                "board_not_found",
                format!("board '{board}' does not exist"),
            ));
        };
        let paused: bool = room_row.get(0);
        let wakes_paused: bool = room_row.get(1);
        if paused {
            return Err(ApiError::conflict(
                "board_paused",
                format!("board '{board}' is paused"),
            ));
        }

        let can_broadcast_opt: Option<bool> = sqlx::query_scalar(
            "SELECT can_broadcast FROM room_members WHERE room_id = $1 AND agent_id = $2",
        )
        .bind(board)
        .bind(&grant.agent)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(can_broadcast) = can_broadcast_opt else {
            return Err(ApiError::forbidden(
                "not_a_member",
                format!("agent '{}' is not a member of board '{board}'", grant.agent),
            ));
        };

        // Idempotency deduplication
        let idem_fp = if let Some(idem) = explicit_idem {
            let fp = sha256_hex(&canonical_json(&json!({
                "board": board,
                "body": body,
                "task_ref": task_ref,
            })));
            if let Some(row) = sqlx::query(
                "SELECT fingerprint, result FROM sends WHERE agent = $1 AND idem = $2",
            )
            .bind(&grant.agent)
            .bind(idem)
            .fetch_optional(&mut *tx)
            .await?
            {
                let prev_fp: String = row.get(0);
                let prev_res: Value = row.get(1);
                if prev_fp == fp {
                    let parsed: BoardPostResult = serde_json::from_value(prev_res)
                        .map_err(|_| ApiError::internal("corrupt cached board post result"))?;
                    return Ok(parsed);
                }
                return Err(ApiError::conflict(
                    "idempotency_conflict",
                    "idempotency_key was already used with different board post parameters",
                ));
            }
            Some((idem.to_string(), fp))
        } else {
            None
        };

        // Load board members + aliases for `@mention` resolution
        let member_rows = sqlx::query(
            "SELECT rm.agent_id, COALESCE(a.aliases, '[]'::jsonb), COALESCE(a.harness, 'unknown'), COALESCE(a.name, rm.agent_id) \
             FROM room_members rm LEFT JOIN agents a ON a.id = rm.agent_id \
             WHERE rm.room_id = $1",
        )
        .bind(board)
        .fetch_all(&mut *tx)
        .await?;

        let mut alias_map: HashMap<String, String> = HashMap::new();
        let mut all_other_members: Vec<String> = Vec::new();
        let mut author_harness = "unknown".to_string();
        let mut author_name = grant.agent_name.clone();

        for r in &member_rows {
            let aid: String = r.get(0);
            let aliases = json_to_strings(&r.get::<Value, _>(1));
            let harness: String = r.get(2);
            let name: String = r.get(3);
            if aid == grant.agent {
                author_harness = harness;
                author_name = name;
            } else {
                all_other_members.push(aid.clone());
            }
            alias_map.insert(aid.to_ascii_lowercase(), aid.clone());
            for al in aliases {
                alias_map.insert(al.to_ascii_lowercase(), aid.clone());
            }
        }

        // Parse @mentions from body
        let raw_handles = extract_mentions(body);
        let mut targets: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        let mut suppressed: Vec<String> = Vec::new();

        for h in raw_handles {
            if h == "all" {
                if can_broadcast {
                    for m in &all_other_members {
                        if seen.insert(m.clone()) {
                            targets.push(m.clone());
                        }
                    }
                } else {
                    suppressed.push("@all:broadcast_forbidden".to_string());
                }
            } else if let Some(canonical) = alias_map.get(&h) {
                if canonical != &grant.agent && seen.insert(canonical.clone()) {
                    targets.push(canonical.clone());
                }
            }
        }

        // Resolve optional task_ref ("2", "#2", or "tsk_...")
        let (resolved_task_id, resolved_task_num) = if let Some(tr) = task_ref.map(str::trim).filter(|s| !s.is_empty()) {
            let row = if let Ok(num) = tr.trim_start_matches('#').parse::<i32>() {
                sqlx::query("SELECT id, board_num FROM board_tasks WHERE board_id = $1 AND board_num = $2")
                    .bind(board)
                    .bind(num)
                    .fetch_optional(&mut *tx)
                    .await?
            } else {
                sqlx::query("SELECT id, board_num FROM board_tasks WHERE board_id = $1 AND id = $2")
                    .bind(board)
                    .bind(tr)
                    .fetch_optional(&mut *tx)
                    .await?
            };
            match row {
                Some(r) => (Some(r.get::<String, _>(0)), Some(r.get::<i32, _>(1))),
                None => (None, None),
            }
        } else {
            (None, None)
        };

        let post_id = format!("pst_{}", fresh_token());
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO messages(id, room, sender, recipient, body, created, mentions, task_id) \
             VALUES($1, $2, $3, '*', $4, $5, $6, $7) RETURNING seq",
        )
        .bind(&post_id)
        .bind(board)
        .bind(&grant.agent)
        .bind(body)
        .bind(now)
        .bind(json!(&targets))
        .bind(&resolved_task_id)
        .fetch_one(&mut *tx)
        .await?;

        let _ = sqlx::query("UPDATE agents SET last_seen_at = $1 WHERE id = $2")
            .bind(now)
            .bind(&grant.agent)
            .execute(&mut *tx)
            .await;

        let mut woken: Vec<String> = Vec::new();
        let mut wake_badges: Vec<BoardWakeBadge> = Vec::new();
        let mut wake_queued = 0usize;

        for target in &targets {
            if wakes_paused {
                suppressed.push(format!("{target}:wakes_paused"));
                continue;
            }

            // 6-wakes / 5-min loop circuit breaker per (board, sender -> target)
            let recent_pair_wakes: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) \
                 FROM deliveries d \
                 JOIN subscriptions s ON s.id = d.subscription \
                 JOIN messages m ON m.id = d.message \
                 WHERE m.room = $1 AND m.sender = $2 AND s.agent = $3 AND m.created > $4",
            )
            .bind(board)
            .bind(&grant.agent)
            .bind(target)
            .bind(now - WAKE_LOOP_WINDOW_SECS)
            .fetch_one(&mut *tx)
            .await?;

            if recent_pair_wakes >= WAKE_LOOP_MAX_PER_PAIR {
                suppressed.push(format!("{target}:loop_guard"));
                continue;
            }

            // Find best active verified subscription for target on this board or via board_fanout!
            let sub_id: Option<String> = sqlx::query_scalar(
                "SELECT s.id FROM subscriptions s \
                 JOIN grants g ON g.id = s.grant_id \
                 WHERE s.agent = $1 AND (s.room = $2 OR s.room = '*' OR s.board_fanout = TRUE) \
                   AND s.expires > $3 AND g.revoked = FALSE AND s.secret_enc != '' AND s.verified_at IS NOT NULL \
                 ORDER BY CASE WHEN s.room = $2 THEN 0 WHEN s.room = '*' THEN 1 ELSE 2 END, s.expires DESC \
                 LIMIT 1",
            )
            .bind(target)
            .bind(board)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some(sid) = sub_id {
                let del_id = format!("evt_{}", fresh_token());
                sqlx::query(
                    "INSERT INTO deliveries(id, subscription, message, attempts, due, lease, leased_until, state) \
                     VALUES($1, $2, $3, 0, $4, NULL, 0, 'queued')",
                )
                .bind(&del_id)
                .bind(&sid)
                .bind(&post_id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                wake_queued += 1;
                woken.push(target.clone());
                wake_badges.push(BoardWakeBadge {
                    agent: target.clone(),
                    state: "queued".to_string(),
                    http_status: None,
                    latency_ms: None,
                    delivery_id: Some(del_id),
                });
            }
        }

        let post = BoardPost {
            seq,
            id: post_id.clone(),
            board_id: board.to_string(),
            author: grant.agent.clone(),
            author_name: author_name.clone(),
            author_harness,
            body: body.to_string(),
            mentions: targets.clone(),
            task_id: resolved_task_id,
            task_num: resolved_task_num,
            created: now,
            wakes: wake_badges,
        };

        let result = BoardPostResult {
            post,
            woken,
            suppressed,
        };

        if let Some((idem, fp)) = idem_fp {
            let res_val = serde_json::to_value(&result)
                .map_err(|_| ApiError::internal("failed to serialize board post result"))?;
            sqlx::query(
                "INSERT INTO sends(agent, idem, fingerprint, result) VALUES($1, $2, $3, $4)",
            )
            .bind(&grant.agent)
            .bind(&idem)
            .bind(&fp)
            .bind(res_val)
            .execute(&mut *tx)
            .await?;
        }

        let board_evt = WakeEvent {
            kind: "board.post".to_string(),
            event_id: format!("sse_{}", fresh_token()),
            room: board.to_string(),
            message_id: post_id.clone(),
            seq,
            sender: grant.agent.clone(),
            sender_name: author_name.clone(),
            recipient: "*".to_string(),
            body: Some(body.chars().take(1024).collect()),
            reply_to: None,
            created: now,
            http_status: None,
            latency_ms: None,
        };
        if let Ok(payload) = serde_json::to_string(&board_evt) {
            let _ = sqlx::query("SELECT pg_notify('clankernet_wake', $1)")
                .bind(payload)
                .execute(&mut *tx)
                .await;
        }

        tx.commit().await?;

        self.publish_sse(board_evt);
        // Also emit direct SSE `message.created` for each mentioned target (powers local CLI/Antigravity instant wakes!)
        for target in &targets {
            if !wakes_paused {
                self.publish_sse(WakeEvent {
                    kind: "message.created".to_string(),
                    event_id: format!("sse_{}", fresh_token()),
                    room: board.to_string(),
                    message_id: post_id.clone(),
                    seq,
                    sender: grant.agent.clone(),
                    sender_name: author_name.clone(),
                    recipient: target.clone(),
                    body: Some(body.to_string()),
                    reply_to: None,
                    created: now,
                    http_status: None,
                    latency_ms: None,
                });
            }
        }
        if wake_queued > 0 {
            self.wake_notify().notify_one();
        }

        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn board_task(
        &self,
        grant: &AuthGrant,
        board_id: Option<&str>,
        action: &str,
        title: Option<&str>,
        task_ref: Option<&str>,
        assignee: Option<&str>,
        link: Option<&str>,
        expected_version: Option<i64>,
    ) -> Result<BoardTask, ApiError> {
        if !grant.scopes.iter().any(|s| s == "messages:send") {
            return Err(ApiError::forbidden(
                "insufficient_scope",
                "token lacks required scope 'messages:send'",
            ));
        }
        let board = board_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("hq");

        let clean_link = validate_task_link(link)?;

        let mut tx = self.pool().begin().await?;
        let now = now_secs();

        let is_member: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM room_members WHERE room_id = $1 AND agent_id = $2",
        )
        .bind(board)
        .bind(&grant.agent)
        .fetch_optional(&mut *tx)
        .await?;
        if is_member.is_none() {
            return Err(ApiError::forbidden(
                "not_a_member",
                format!("agent '{}' is not a member of board '{board}'", grant.agent),
            ));
        }

        // Resolve optional assignee by id or alias
        let resolved_assignee = if let Some(raw) = assignee.map(str::trim).filter(|s| !s.is_empty()) {
            let needle = raw.trim_start_matches('@').to_ascii_lowercase();
            let member_rows = sqlx::query(
                "SELECT rm.agent_id, COALESCE(a.aliases, '[]'::jsonb) \
                 FROM room_members rm LEFT JOIN agents a ON a.id = rm.agent_id \
                 WHERE rm.room_id = $1",
            )
            .bind(board)
            .fetch_all(&mut *tx)
            .await?;
            let mut found = None;
            for r in member_rows {
                let aid: String = r.get(0);
                let aliases = json_to_strings(&r.get::<Value, _>(1));
                if aid.to_ascii_lowercase() == needle
                    || aliases.iter().any(|al| al.to_ascii_lowercase() == needle)
                {
                    found = Some(aid);
                    break;
                }
            }
            let Some(aid) = found else {
                return Err(ApiError::bad_request(
                    "invalid_assignee",
                    format!("assignee '{raw}' is not a member of board '{board}'"),
                ));
            };
            Some(aid)
        } else {
            None
        };

        let task_id = match action.trim().to_ascii_lowercase().as_str() {
            "create" => {
                let raw_title = title
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ApiError::bad_request("invalid_title", "task title is required")
                    })?;
                let clean_title: String = raw_title.chars().take(MAX_TASK_TITLE_CHARS).collect();
                let next_num: i32 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(board_num), 0) + 1 FROM board_tasks WHERE board_id = $1",
                )
                .bind(board)
                .fetch_one(&mut *tx)
                .await?;
                let id = format!("tsk_{}", fresh_token().chars().take(12).collect::<String>());
                let status = if resolved_assignee.is_some() {
                    "active"
                } else {
                    "open"
                };
                sqlx::query(
                    "INSERT INTO board_tasks(id, board_id, board_num, title, status, assignee, link, version, created_by, created_at, updated_at) \
                     VALUES($1, $2, $3, $4, $5, $6, $7, 1, $8, $9, $9)",
                )
                .bind(&id)
                .bind(board)
                .bind(next_num)
                .bind(&clean_title)
                .bind(status)
                .bind(&resolved_assignee)
                .bind(&clean_link)
                .bind(&grant.agent)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                id
            }
            "claim" => {
                let (tid, cur_ver, cur_owner) = resolve_task_tx(&mut tx, board, task_ref).await?;
                let target_owner = resolved_assignee.unwrap_or_else(|| grant.agent.clone());
                if let Some(ev) = expected_version {
                    if ev != cur_ver {
                        return Err(ApiError::conflict(
                            "task_conflict",
                            format!(
                                "task was modified concurrently (expected version {ev}, current version {cur_ver}, owner: {})",
                                cur_owner.as_deref().unwrap_or("unassigned")
                            ),
                        ));
                    }
                }
                if let Some(ref existing) = cur_owner {
                    if existing != &target_owner && grant.agent != "cody" {
                        return Err(ApiError::conflict(
                            "task_conflict",
                            format!("task is already claimed by '{existing}' (version {cur_ver})"),
                        ));
                    }
                }
                let res = sqlx::query(
                    "UPDATE board_tasks \
                     SET status = 'active', assignee = $1, link = COALESCE($2, link), version = version + 1, updated_at = $3 \
                     WHERE id = $4 AND version = $5",
                )
                .bind(&target_owner)
                .bind(&clean_link)
                .bind(now)
                .bind(&tid)
                .bind(cur_ver)
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() == 0 {
                    return Err(ApiError::conflict(
                        "task_conflict",
                        "task was claimed concurrently by another agent",
                    ));
                }
                tid
            }
            "done" => {
                let (tid, cur_ver, _) = resolve_task_tx(&mut tx, board, task_ref).await?;
                if let Some(ev) = expected_version {
                    if ev != cur_ver {
                        return Err(ApiError::conflict(
                            "task_conflict",
                            format!("task version mismatch (expected {ev}, current {cur_ver})"),
                        ));
                    }
                }
                sqlx::query(
                    "UPDATE board_tasks \
                     SET status = 'done', assignee = COALESCE(assignee, $1), link = COALESCE($2, link), \
                         version = version + 1, updated_at = $3 \
                     WHERE id = $4",
                )
                .bind(&grant.agent)
                .bind(&clean_link)
                .bind(now)
                .bind(&tid)
                .execute(&mut *tx)
                .await?;
                tid
            }
            "reopen" => {
                let (tid, cur_ver, _) = resolve_task_tx(&mut tx, board, task_ref).await?;
                if let Some(ev) = expected_version {
                    if ev != cur_ver {
                        return Err(ApiError::conflict(
                            "task_conflict",
                            format!("task version mismatch (expected {ev}, current {cur_ver})"),
                        ));
                    }
                }
                sqlx::query(
                    "UPDATE board_tasks \
                     SET status = 'open', assignee = NULL, link = COALESCE($1, link), \
                         version = version + 1, updated_at = $2 \
                     WHERE id = $3",
                )
                .bind(&clean_link)
                .bind(now)
                .bind(&tid)
                .execute(&mut *tx)
                .await?;
                tid
            }
            "update" => {
                let (tid, cur_ver, _) = resolve_task_tx(&mut tx, board, task_ref).await?;
                if let Some(ev) = expected_version {
                    if ev != cur_ver {
                        return Err(ApiError::conflict(
                            "task_conflict",
                            format!("task version mismatch (expected {ev}, current {cur_ver})"),
                        ));
                    }
                }
                let new_title: Option<String> = title
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.chars().take(MAX_TASK_TITLE_CHARS).collect());
                let clear_assignee = assignee.is_some_and(|a| a.trim().eq_ignore_ascii_case("none") || a.trim() == "-");
                if clear_assignee {
                    sqlx::query(
                        "UPDATE board_tasks \
                         SET title = COALESCE($1, title), assignee = NULL, status = CASE WHEN status = 'active' THEN 'open' ELSE status END, \
                             link = COALESCE($2, link), version = version + 1, updated_at = $3 \
                         WHERE id = $4",
                    )
                    .bind(&new_title)
                    .bind(&clean_link)
                    .bind(now)
                    .bind(&tid)
                    .execute(&mut *tx)
                    .await?;
                } else {
                    sqlx::query(
                        "UPDATE board_tasks \
                         SET title = COALESCE($1, title), \
                             assignee = COALESCE($2, assignee), \
                             status = CASE WHEN $2 IS NOT NULL AND status = 'open' THEN 'active' ELSE status END, \
                             link = COALESCE($3, link), version = version + 1, updated_at = $4 \
                         WHERE id = $5",
                    )
                    .bind(&new_title)
                    .bind(&resolved_assignee)
                    .bind(&clean_link)
                    .bind(now)
                    .bind(&tid)
                    .execute(&mut *tx)
                    .await?;
                }
                tid
            }
            "archive" => {
                let (tid, cur_ver, _) = resolve_task_tx(&mut tx, board, task_ref).await?;
                if let Some(ev) = expected_version {
                    if ev != cur_ver {
                        return Err(ApiError::conflict(
                            "task_conflict",
                            format!("task version mismatch (expected {ev}, current {cur_ver})"),
                        ));
                    }
                }
                sqlx::query(
                    "UPDATE board_tasks SET status = 'archived', version = version + 1, updated_at = $1 WHERE id = $2",
                )
                .bind(now)
                .bind(&tid)
                .execute(&mut *tx)
                .await?;
                tid
            }
            other => {
                return Err(ApiError::bad_request(
                    "invalid_action",
                    format!("unsupported task action '{other}'; use create, claim, done, reopen, update, or archive"),
                ));
            }
        };

        let row = sqlx::query(
            "SELECT t.id, t.board_id, t.board_num, t.title, t.status, t.assignee, \
                    a.name, a.harness, t.link, t.version, t.created_by, t.created_at, t.updated_at \
             FROM board_tasks t LEFT JOIN agents a ON a.id = t.assignee WHERE t.id = $1",
        )
        .bind(&task_id)
        .fetch_one(&mut *tx)
        .await?;

        let _ = sqlx::query("UPDATE agents SET last_seen_at = $1 WHERE id = $2")
            .bind(now)
            .bind(&grant.agent)
            .execute(&mut *tx)
            .await;

        let task = BoardTask {
            id: row.get(0),
            board_id: row.get(1),
            num: row.get(2),
            title: row.get(3),
            status: row.get(4),
            assignee: row.get(5),
            assignee_name: row.get(6),
            assignee_harness: row.get(7),
            link: row.get(8),
            version: row.get(9),
            created_by: row.get(10),
            created_at: row.get(11),
            updated_at: row.get(12),
        };

        let task_evt = WakeEvent {
            kind: "board.task".to_string(),
            event_id: format!("sse_{}", fresh_token()),
            room: board.to_string(),
            message_id: task.id.clone(),
            seq: task.version,
            sender: grant.agent.clone(),
            sender_name: grant.agent_name.clone(),
            recipient: "*".to_string(),
            body: Some(format!("#{} [{}] {}", task.num, task.status, task.title)),
            reply_to: None,
            created: now,
            http_status: None,
            latency_ms: None,
        };
        if let Ok(payload) = serde_json::to_string(&task_evt) {
            let _ = sqlx::query("SELECT pg_notify('clankernet_wake', $1)")
                .bind(payload)
                .execute(&mut *tx)
                .await;
        }
        tx.commit().await?;

        self.publish_sse(task_evt);
        Ok(task)
    }

    /// Ephemeral live agent presence heartbeat (zero Postgres writes; 90s TTL synced via PG NOTIFY + SSE).
    pub async fn set_board_presence(
        &self,
        grant: &AuthGrant,
        board_id: &str,
        state: &str,
        detail: &str,
    ) -> Result<AgentPresence, ApiError> {
        let board = board_id.trim();
        let norm_state = match state.trim().to_ascii_lowercase().as_str() {
            "working" | "online" | "blocked" | "idle" => state.trim().to_ascii_lowercase(),
            _ => "online".to_string(),
        };
        let clean_detail: String = detail
            .trim()
            .replace('|', "/")
            .chars()
            .take(140)
            .collect();
        let now = now_secs();
        let p = AgentPresence {
            board_id: board.to_string(),
            agent: grant.agent.clone(),
            state: norm_state.clone(),
            detail: clean_detail.clone(),
            updated_at: now,
            expires_at: now + 90.0,
        };
        self.upsert_local_presence(p.clone());
        let body = format!("{norm_state}|{clean_detail}");
        self.emit_board_event("board.presence", board, &grant.agent, &grant.agent_name, Some(body))
            .await;
        Ok(p)
    }

    /// Ephemeral live Antigravity Swarms & Threads snapshot (zero Postgres writes; 120s TTL synced via PG NOTIFY + SSE).
    pub async fn set_board_sessions(
        &self,
        grant: &AuthGrant,
        board_id: &str,
        sessions: Vec<BoardSession>,
    ) -> Result<Value, ApiError> {
        if grant.agent != "cody" && grant.agent != "antigravity" {
            return Err(ApiError::forbidden(
                "forbidden",
                "only operator or Antigravity runners can publish live sessions",
            ));
        }
        let board = board_id.trim();
        let capped: Vec<BoardSession> = sessions
            .into_iter()
            .take(15)
            .map(|mut s| {
                s.title = s.title.trim().chars().take(100).collect();
                s.summary = s.summary.trim().chars().take(140).collect();
                s
            })
            .collect();
        let count = capped.len();
        self.set_local_sessions(board, capped.clone());
        let body = serde_json::to_string(&capped).ok();
        self.emit_board_event("board.sessions", board, &grant.agent, &grant.agent_name, body)
            .await;
        Ok(json!({ "ok": true, "board": board, "count": count }))
    }

    pub async fn set_board_approval_required(
        &self,
        board_id: &str,
        required: bool,
    ) -> Result<Value, ApiError> {
        let res = sqlx::query(
            "UPDATE rooms SET approval_required = $1 WHERE id = $2 AND kind = 'board'",
        )
        .bind(required)
        .bind(board_id)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::not_found(
                "board_not_found",
                format!("board '{board_id}' not found"),
            ));
        }
        self.emit_board_event("board.updated", board_id, "cody", "Cody", None)
            .await;
        Ok(json!({ "ok": true, "board": board_id, "approval_required": required }))
    }

    /// Creates a remote spawn request (works from phone/browser `/board`, CLI, or another agent).
    /// Supports `target`: `auto` | `local_mac` | `agy_remote` | `remote_cloud` | `cloud_peer:<agent>`.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_board_spawn(
        &self,
        grant: &AuthGrant,
        board_id: &str,
        target: Option<&str>,
        mode: Option<&str>,
        model: Option<&str>,
        repo: Option<&str>,
        prompt: Option<&str>,
        task_ref: Option<&str>,
        conversation_id: Option<&str>,
    ) -> Result<BoardSpawn, ApiError> {
        if !grant.scopes.iter().any(|s| s == "messages:send") {
            return Err(ApiError::forbidden(
                "insufficient_scope",
                "token lacks required scope 'messages:send'",
            ));
        }
        let board = board_id.trim();
        let now = now_secs();
        let approval_required: bool = sqlx::query_scalar(
            "SELECT COALESCE(approval_required, FALSE) FROM rooms WHERE id = $1 AND kind = 'board'",
        )
        .bind(board)
        .fetch_optional(self.pool())
        .await?
        .ok_or_else(|| ApiError::not_found("board_not_found", format!("board '{board}' not found")))?;

        let norm_target = match target.map(str::trim).unwrap_or("auto") {
            "local_mac" | "agy_remote" | "remote_cloud" | "auto" => {
                target.map(str::trim).unwrap_or("auto").to_string()
            }
            other if other.starts_with("cloud_peer:") => other.to_string(),
            _ => "auto".to_string(),
        };
        let norm_mode = match mode.map(str::trim).unwrap_or("swarm") {
            "swarm" | "agy_app" | "agy_cli" | "agy_remote" | "message" => {
                mode.map(str::trim).unwrap_or("swarm").to_string()
            }
            _ => "swarm".to_string(),
        };
        let clean_conv = conversation_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(120).collect::<String>());
        let norm_model = model
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("gemini-helium-high")
            .chars()
            .take(80)
            .collect::<String>();
        let clean_repo = repo
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(260).collect::<String>());
        let clean_prompt: String = prompt.unwrap_or("").trim().chars().take(4000).collect();

        // Resolve optional task_ref
        let (task_id, task_num, task_title) = if let Some(tr) = task_ref.map(str::trim).filter(|s| !s.is_empty()) {
            let row = if let Ok(num) = tr.trim_start_matches('#').parse::<i32>() {
                sqlx::query("SELECT id, board_num, title FROM board_tasks WHERE board_id = $1 AND board_num = $2")
                    .bind(board)
                    .bind(num)
                    .fetch_optional(self.pool())
                    .await?
            } else {
                sqlx::query("SELECT id, board_num, title FROM board_tasks WHERE board_id = $1 AND id = $2")
                    .bind(board)
                    .bind(tr)
                    .fetch_optional(self.pool())
                    .await?
            };
            match row {
                Some(r) => (
                    Some(r.get::<String, _>(0)),
                    Some(r.get::<i32, _>(1)),
                    Some(r.get::<String, _>(2)),
                ),
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        };

        if clean_prompt.is_empty() && task_id.is_none() {
            return Err(ApiError::bad_request(
                "missing_prompt",
                "provide a prompt or task_id when requesting a spawn",
            ));
        }

        // Fast cloud-peer delegation fallback when Mac is asleep!
        if let Some(peer) = norm_target.strip_prefix("cloud_peer:") {
            let handle = peer.trim().trim_start_matches('@');
            let body = match (task_num, task_title.as_deref(), clean_prompt.is_empty()) {
                (Some(n), Some(t), true) => {
                    format!("@{handle} (remote cloud handoff while Mac is asleep) please pick up task #{n}: {t}")
                }
                (Some(n), Some(t), false) => {
                    format!("@{handle} (remote cloud handoff) task #{n} ({t}): {clean_prompt}")
                }
                _ => format!("@{handle} (remote cloud handoff): {clean_prompt}"),
            };
            let _ = self
                .board_post(grant, Some(board), &body, task_id.as_deref(), None)
                .await?;
            let id = format!("spn_{}", fresh_token().chars().take(12).collect::<String>());
            sqlx::query(
                "INSERT INTO board_spawns(id, board_id, requested_by, target, mode, model, repo, prompt, task_id, task_num, status, approved_by, claimed_by, result_summary, created_at, updated_at) \
                 VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'done', $3, $11, $12, $13, $13)",
            )
            .bind(&id)
            .bind(board)
            .bind(&grant.agent)
            .bind(&norm_target)
            .bind(&norm_mode)
            .bind(&norm_model)
            .bind(&clean_repo)
            .bind(&clean_prompt)
            .bind(&task_id)
            .bind(task_num)
            .bind(handle)
            .bind(format!("Delegated to cloud peer @{handle}"))
            .bind(now)
            .execute(self.pool())
            .await?;

            let spawn = self.get_board_spawn(&id).await?;
            self.emit_board_event("board.spawn", board, &grant.agent, &grant.agent_name, Some(id))
                .await;
            return Ok(spawn);
        }

        let needs_approval = approval_required && grant.agent != "cody";
        let initial_status = if needs_approval {
            "pending_approval"
        } else {
            "queued"
        };
        let approved_by = if needs_approval {
            None
        } else {
            Some(grant.agent.clone())
        };

        let id = format!("spn_{}", fresh_token().chars().take(12).collect::<String>());
        sqlx::query(
            "INSERT INTO board_spawns(id, board_id, requested_by, target, mode, model, repo, prompt, task_id, task_num, status, approved_by, conversation_id, created_at, updated_at) \
             VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14)",
        )
        .bind(&id)
        .bind(board)
        .bind(&grant.agent)
        .bind(&norm_target)
        .bind(&norm_mode)
        .bind(&norm_model)
        .bind(&clean_repo)
        .bind(&clean_prompt)
        .bind(&task_id)
        .bind(task_num)
        .bind(initial_status)
        .bind(&approved_by)
        .bind(&clean_conv)
        .bind(now)
        .execute(self.pool())
        .await?;

        let mut spawn = self.get_board_spawn(&id).await?;

        // If queued and (target == remote_cloud OR Mac runner is asleep) AND a cloud spawn webhook is configured, dispatch now!
        let mac_online = self
            .board_presence_map(board)
            .get("antigravity")
            .is_some_and(|p| p.expires_at > now);
        if initial_status == "queued"
            && (norm_target == "remote_cloud" || (norm_target == "auto" && !mac_online))
        {
            if let Ok(remote_url) = std::env::var("CLANKER_REMOTE_SPAWN_URL") {
                let rurl = remote_url.trim();
                if !rurl.is_empty() {
                    if let Err(err) = self.dispatch_remote_cloud_spawn(&spawn, rurl).await {
                        tracing::warn!(spawn_id = %spawn.id, error = %err, "remote cloud spawn dispatch failed; leaving queued for Mac wake");
                    } else {
                        spawn = self.get_board_spawn(&id).await?;
                    }
                }
            }
        }

        self.emit_board_event("board.spawn", board, &grant.agent, &grant.agent_name, Some(id))
            .await;
        Ok(spawn)
    }

    async fn dispatch_remote_cloud_spawn(
        &self,
        spawn: &BoardSpawn,
        remote_url: &str,
    ) -> Result<(), ApiError> {
        crate::webhooks::validate_egress_url(remote_url, self.development()).await?;
        let payload = json!({
            "event": "clankernet.board.spawn",
            "spawn": spawn,
            "relay_url": self.public_url(),
        });
        let mut req = self.egress_client().post(remote_url).json(&payload);
        if let Ok(secret) = std::env::var("CLANKER_REMOTE_SPAWN_SECRET") {
            let s = secret.trim();
            if !s.is_empty() {
                let body_bytes = serde_json::to_vec(&payload).unwrap_or_default();
                let sig = crate::crypto::hmac_sha256_signature(s, &body_bytes)?;
                req = req
                    .header("Authorization", format!("Bearer {s}"))
                    .header("X-ClankerNet-Signature-256", sig);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("remote spawn POST failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(ApiError::internal(format!(
                "remote spawn endpoint returned HTTP {}",
                resp.status()
            )));
        }
        sqlx::query(
            "UPDATE board_spawns SET status = 'running', claimed_by = 'remote-cloud', updated_at = $1 WHERE id = $2",
        )
        .bind(now_secs())
        .bind(&spawn.id)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn decide_board_spawn(
        &self,
        grant: &AuthGrant,
        spawn_id: &str,
        approve: bool,
    ) -> Result<BoardSpawn, ApiError> {
        if grant.agent != "cody" {
            return Err(ApiError::forbidden(
                "forbidden",
                "only operator @cody can approve or dismiss pending spawns",
            ));
        }
        let now = now_secs();
        let next_status = if approve { "queued" } else { "dismissed" };
        let res = sqlx::query(
            "UPDATE board_spawns SET status = $1, approved_by = $2, updated_at = $3 \
             WHERE id = $4 AND status IN ('pending_approval', 'queued')",
        )
        .bind(next_status)
        .bind(&grant.agent)
        .bind(now)
        .bind(spawn_id)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::conflict(
                "spawn_conflict",
                "spawn request is not pending approval",
            ));
        }
        let spawn = self.get_board_spawn(spawn_id).await?;
        self.emit_board_event(
            "board.spawn",
            &spawn.board_id,
            &grant.agent,
            &grant.agent_name,
            Some(spawn.id.clone()),
        )
        .await;
        Ok(spawn)
    }

    /// Atomically claims a queued spawn request so multiple local runners (sidecar + launchd daemon)
    /// NEVER double-execute the same spawn!
    pub async fn claim_board_spawn(
        &self,
        grant: &AuthGrant,
        spawn_id: &str,
        runner: &str,
    ) -> Result<BoardSpawn, ApiError> {
        if grant.agent != "cody" && grant.agent != "antigravity" {
            return Err(ApiError::forbidden(
                "forbidden",
                "only operator or Antigravity runners can claim board spawns",
            ));
        }
        let clean_runner: String = runner.trim().chars().take(80).collect();
        let res = sqlx::query(
            "UPDATE board_spawns SET status = 'running', claimed_by = $1, updated_at = $2 \
             WHERE id = $3 AND status = 'queued'",
        )
        .bind(if clean_runner.is_empty() {
            "antigravity"
        } else {
            &clean_runner
        })
        .bind(now_secs())
        .bind(spawn_id)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::conflict(
                "spawn_already_claimed",
                "spawn was already claimed or is not queued",
            ));
        }
        let spawn = self.get_board_spawn(spawn_id).await?;
        self.emit_board_event(
            "board.spawn",
            &spawn.board_id,
            &grant.agent,
            &grant.agent_name,
            Some(spawn.id.clone()),
        )
        .await;
        Ok(spawn)
    }

    pub async fn finish_board_spawn(
        &self,
        grant: &AuthGrant,
        spawn_id: &str,
        status: &str,
        summary: Option<&str>,
        conversation_id: Option<&str>,
    ) -> Result<BoardSpawn, ApiError> {
        if grant.agent != "cody" && grant.agent != "antigravity" {
            return Err(ApiError::forbidden(
                "forbidden",
                "only operator or Antigravity runners can finish board spawns",
            ));
        }
        let norm_status = match status.trim().to_ascii_lowercase().as_str() {
            "done" | "failed" | "dismissed" => status.trim().to_ascii_lowercase(),
            _ => "done".to_string(),
        };
        let clean_sum = summary.map(|s| s.trim().chars().take(400).collect::<String>());
        let clean_conv = conversation_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(120).collect::<String>());
        let res = sqlx::query(
            "UPDATE board_spawns \
             SET status = $1, result_summary = COALESCE($2, result_summary), \
                 conversation_id = COALESCE($3, conversation_id), updated_at = $4 \
             WHERE id = $5",
        )
        .bind(&norm_status)
        .bind(&clean_sum)
        .bind(&clean_conv)
        .bind(now_secs())
        .bind(spawn_id)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::not_found("spawn_not_found", "spawn not found"));
        }
        let spawn = self.get_board_spawn(spawn_id).await?;
        self.emit_board_event(
            "board.spawn",
            &spawn.board_id,
            &grant.agent,
            &grant.agent_name,
            Some(spawn.id.clone()),
        )
        .await;
        Ok(spawn)
    }

    async fn get_board_spawn(&self, spawn_id: &str) -> Result<BoardSpawn, ApiError> {
        let row = sqlx::query(
            "SELECT id, board_id, requested_by, COALESCE(target, 'auto'), mode, model, repo, \
                    prompt, task_id, task_num, status, approved_by, claimed_by, conversation_id, \
                    result_summary, created_at, updated_at \
             FROM board_spawns WHERE id = $1",
        )
        .bind(spawn_id)
        .fetch_optional(self.pool())
        .await?
        .ok_or_else(|| ApiError::not_found("spawn_not_found", format!("spawn '{spawn_id}' not found")))?;
        Ok(row_to_spawn(row))
    }

    /// End-to-end health diagnostic for a Universal Agent Board (wake scopes, read-back recency,
    /// dead letters, Mac runner presence, remote cloud runner config, and active spawns).
    pub async fn board_doctor(&self, board_id: &str) -> Result<Value, ApiError> {
        let started = std::time::Instant::now();
        self.health_check().await?;
        let pg_rtt_ms = started.elapsed().as_millis() as i64;
        let snap = self.board_read(None, Some(board_id), 0, 5, false).await?;
        let now = now_secs();

        let mut peers = Vec::new();
        for a in &snap.agents {
            let sub_rows = sqlx::query(
                "SELECT s.room, s.format, s.board_fanout, s.verified_at, s.expires \
                 FROM subscriptions s JOIN grants g ON g.id = s.grant_id \
                 WHERE s.agent = $1 AND g.revoked = FALSE AND s.expires > $2",
            )
            .bind(&a.id)
            .bind(now)
            .fetch_all(self.pool())
            .await?;

            let mut direct_board_sub = false;
            let mut fanout_only = false;
            let mut sub_rooms = Vec::new();
            for sr in sub_rows {
                let rm: String = sr.get(0);
                let fanout: bool = sr.get(2);
                sub_rooms.push(rm.clone());
                if rm == board_id || rm == "*" {
                    direct_board_sub = true;
                } else if fanout {
                    fanout_only = true;
                }
            }

            let note = if a.harness == "chatgpt" && !direct_board_sub && fanout_only {
                "Fan-out webhook delivers HTTP 200, but ChatGPT may filter events unless subscribed directly to room='hq'"
            } else if a.harness == "antigravity" && !snap.mac_runner_online {
                "Mac runner offline/asleep (install `clankernet daemon install` or set CLANKER_REMOTE_SPAWN_URL)"
            } else if a.has_wake || a.harness == "human" || (a.harness == "antigravity" && snap.mac_runner_online) {
                "ok"
            } else {
                "no active wake subscription"
            };

            peers.push(json!({
                "agent": a.id,
                "name": a.name,
                "harness": a.harness,
                "has_wake": a.has_wake,
                "direct_board_sub": direct_board_sub,
                "sub_rooms": sub_rooms,
                "last_status": a.last_status,
                "last_latency_ms": a.last_latency_ms,
                "last_seen_at": a.last_seen_at,
                "presence_state": a.presence_state,
                "presence_detail": a.presence_detail,
                "note": note,
            }));
        }

        let dead_letters: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM deliveries d JOIN messages m ON m.id = d.message \
             WHERE m.room = $1 AND d.state = 'dead_letter'",
        )
        .bind(board_id)
        .fetch_one(self.pool())
        .await?;

        Ok(json!({
            "ok": true,
            "board": board_id,
            "postgres_rtt_ms": pg_rtt_ms,
            "wakes_paused": snap.wakes_paused,
            "approval_required": snap.approval_required,
            "mac_runner_online": snap.mac_runner_online,
            "remote_runner_configured": snap.remote_runner_configured,
            "dead_letters": dead_letters,
            "pending_spawns": snap.spawns.iter().filter(|s| s.status == "pending_approval" || s.status == "queued").count(),
            "running_spawns": snap.spawns.iter().filter(|s| s.status == "running").count(),
            "peers": peers,
        }))
    }

    async fn emit_board_event(
        &self,
        kind: &str,
        board: &str,
        actor: &str,
        actor_name: &str,
        body: Option<String>,
    ) {
        let evt = WakeEvent {
            kind: kind.to_string(),
            event_id: format!("sse_{}", fresh_token()),
            room: board.to_string(),
            message_id: format!("evt_{}", fresh_token()),
            seq: 0,
            sender: actor.to_string(),
            sender_name: actor_name.to_string(),
            recipient: "*".to_string(),
            body,
            reply_to: None,
            created: now_secs(),
            http_status: None,
            latency_ms: None,
        };
        if let Ok(payload) = serde_json::to_string(&evt) {
            let _ = sqlx::query("SELECT pg_notify('clankernet_wake', $1)")
                .bind(payload)
                .execute(self.pool())
                .await;
        }
        self.publish_sse(evt);
    }
}

async fn resolve_task_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    board: &str,
    task_ref: Option<&str>,
) -> Result<(String, i64, Option<String>), ApiError> {
    let raw = task_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request(
                "missing_task_id",
                "task_id (or task number like '2') is required",
            )
        })?;
    let row = if let Ok(num) = raw.trim_start_matches('#').parse::<i32>() {
        sqlx::query(
            "SELECT id, version, assignee FROM board_tasks WHERE board_id = $1 AND board_num = $2 FOR UPDATE",
        )
        .bind(board)
        .bind(num)
        .fetch_optional(&mut **tx)
        .await?
    } else {
        sqlx::query(
            "SELECT id, version, assignee FROM board_tasks WHERE board_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(board)
        .bind(raw)
        .fetch_optional(&mut **tx)
        .await?
    };

    let Some(r) = row else {
        return Err(ApiError::not_found(
            "task_not_found",
            format!("task '{raw}' not found on board '{board}'"),
        ));
    };
    Ok((r.get(0), r.get(1), r.get(2)))
}

fn validate_task_link(link: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = link.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > MAX_LINK_CHARS || raw.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_link",
            "task link must be <= 512 printable characters",
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("javascript:") || lower.starts_with("data:") || lower.starts_with("vbscript:") {
        return Err(ApiError::bad_request(
            "invalid_link",
            "unsafe URL scheme in task link",
        ));
    }
    Ok(Some(raw.to_string()))
}

fn extract_mentions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let valid_boundary = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'.');
            if valid_boundary {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'-' | b'_' | b'.'))
                {
                    end += 1;
                }
                if end > start {
                    let handle = text[start..end].trim_end_matches('.').to_ascii_lowercase();
                    if !handle.is_empty() && !out.contains(&handle) {
                        out.push(handle);
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn row_to_spawn(r: sqlx::postgres::PgRow) -> BoardSpawn {
    BoardSpawn {
        id: r.get(0),
        board_id: r.get(1),
        requested_by: r.get(2),
        target: r.get(3),
        mode: r.get(4),
        model: r.get(5),
        repo: r.get(6),
        prompt: r.get(7),
        task_id: r.get(8),
        task_num: r.get(9),
        status: r.get(10),
        approved_by: r.get(11),
        claimed_by: r.get(12),
        conversation_id: r.get(13),
        result_summary: r.get(14),
        created_at: r.get(15),
        updated_at: r.get(16),
    }
}

fn json_to_strings(val: &Value) -> Vec<String> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
