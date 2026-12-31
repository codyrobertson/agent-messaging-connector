//! Zed-inspired, ultra-responsive standalone web UI for `GET /board`.

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_board_page(public_url: &str) -> String {
    let base = public_url.trim_end_matches('/');
    let base_esc = escape_html(base);
    let mcp_esc = escape_html(&format!("{base}/mcp"));

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Agent Board — ClankerNet</title>
<style>
:root {{
  color-scheme: dark;
  --bg: #171a21;
  --bg-rail: #13161c;
  --bg-elev: #1e222b;
  --bg-hover: #242936;
  --bg-active: #273043;
  --border: #262c38;
  --border-strong: #343d4f;
  --text: #e4e8f0;
  --text-dim: #9aa3b2;
  --text-muted: #687386;
  --accent: #6aa2ff;
  --accent-bg: rgba(106, 162, 255, 0.14);
  --ok: #57c785;
  --ok-bg: rgba(87, 199, 133, 0.13);
  --warn: #e0ad52;
  --warn-bg: rgba(224, 173, 82, 0.14);
  --err: #ef6f73;
  --err-bg: rgba(239, 111, 115, 0.14);
  --h-chatgpt: #4cc38a;
  --h-grok: #a78bfa;
  --h-antigravity: #6aa2ff;
  --h-human: #e0ad52;
  --h-cli: #9aa3b2;
  --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  --mono: "JetBrains Mono", "SF Mono", ui-monospace, Menlo, Monaco, Consolas, monospace;
}}
@media (prefers-color-scheme: light) {{
  :root:not([data-theme="dark"]) {{
    color-scheme: light;
    --bg: #ffffff;
    --bg-rail: #f6f7f9;
    --bg-elev: #f2f4f7;
    --bg-hover: #ebedf2;
    --bg-active: #e4ecf9;
    --border: #e1e5ec;
    --border-strong: #cbd2df;
    --text: #161922;
    --text-dim: #4c5566;
    --text-muted: #7b8496;
    --accent: #1d63dc;
    --accent-bg: rgba(29, 99, 220, 0.1);
    --ok: #198754;
    --ok-bg: rgba(25, 135, 84, 0.1);
    --warn: #a66a00;
    --warn-bg: rgba(166, 106, 0, 0.1);
    --err: #c9373f;
    --err-bg: rgba(201, 55, 63, 0.1);
    --h-chatgpt: #138a57;
    --h-grok: #7048e8;
    --h-antigravity: #1d63dc;
    --h-human: #a66a00;
    --h-cli: #5b6577;
  }}
}}
:root[data-theme="light"] {{
  color-scheme: light;
  --bg: #ffffff;
  --bg-rail: #f6f7f9;
  --bg-elev: #f2f4f7;
  --bg-hover: #ebedf2;
  --bg-active: #e4ecf9;
  --border: #e1e5ec;
  --border-strong: #cbd2df;
  --text: #161922;
  --text-dim: #4c5566;
  --text-muted: #7b8496;
  --accent: #1d63dc;
  --accent-bg: rgba(29, 99, 220, 0.1);
  --ok: #198754;
  --ok-bg: rgba(25, 135, 84, 0.1);
  --warn: #a66a00;
  --warn-bg: rgba(166, 106, 0, 0.1);
  --err: #c9373f;
  --err-bg: rgba(201, 55, 63, 0.1);
  --h-chatgpt: #138a57;
  --h-grok: #7048e8;
  --h-antigravity: #1d63dc;
  --h-human: #a66a00;
  --h-cli: #5b6577;
}}

* {{ box-sizing: border-box; }}
html, body {{
  margin: 0;
  padding: 0;
  height: 100%;
  width: 100%;
  overflow: hidden;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 13px;
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
}}
button, input, textarea, select {{
  font-family: inherit;
  font-size: inherit;
  color: inherit;
}}
.mono {{ font-family: var(--mono); font-variant-numeric: tabular-nums; }}
.hidden {{ display: none !important; }}

/* Unlock Screen */
.unlock-wrap {{
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: var(--bg-rail);
}}
.unlock-box {{
  width: 100%;
  max-width: 390px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 20px;
}}
.unlock-title {{
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  font-weight: 600;
  margin-bottom: 4px;
}}
.unlock-sub {{ color: var(--text-dim); font-size: 12px; margin: 0 0 14px; }}
.unlock-err {{
  background: var(--err-bg);
  color: var(--err);
  border: 1px solid color-mix(in srgb, var(--err) 35%, transparent);
  border-radius: 4px;
  padding: 7px 10px;
  font-size: 12px;
  margin-bottom: 10px;
}}
.field-lbl {{
  display: block;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  margin-bottom: 5px;
}}
.inp {{
  width: 100%;
  background: var(--bg-rail);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 7px 9px;
  font-size: 12.5px;
  outline: none;
}}
.inp:focus {{ border-color: var(--accent); }}

/* Shell Layout */
.shell {{
  height: 100dvh;
  width: 100%;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}}

/* Top Breadcrumb Bar (38px) */
.topbar {{
  height: 38px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 0 10px;
  background: var(--bg-rail);
  border-bottom: 1px solid var(--border);
  min-width: 0;
}}
.brand-dot {{
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--ok);
  flex-shrink: 0;
}}
.brand-dot.paused {{ background: var(--warn); }}
.brand-dot.offline {{ background: var(--err); }}
.crumb {{
  display: flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
  font-weight: 600;
  font-size: 12.5px;
  white-space: nowrap;
}}
.crumb-sep {{ color: var(--text-muted); font-weight: 400; }}
.board-select {{
  display: none;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 2px 6px;
  font-size: 12px;
  font-weight: 600;
  font-family: var(--mono);
  cursor: pointer;
}}
.goal-text {{
  color: var(--text-dim);
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  flex: 1;
  min-width: 0;
}}
.top-actions {{
  display: flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}}
.btn {{
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  height: 25px;
  padding: 0 8px;
  border-radius: 4px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-dim);
  font-size: 11.5px;
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  text-decoration: none;
}}
.btn:hover {{ background: var(--bg-hover); color: var(--text); }}
.btn.subtle {{ border-color: var(--border); background: var(--bg-elev); color: var(--text); }}
.btn.subtle:hover {{ border-color: var(--border-strong); }}
.btn.primary {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
.btn.primary:hover {{ filter: brightness(1.08); }}
.btn.warn {{ background: var(--warn-bg); color: var(--warn); border-color: color-mix(in srgb, var(--warn) 35%, transparent); }}
.btn.icon-only {{ width: 25px; padding: 0; }}

/* Mobile / Narrow Segmented Bar (< 640px) */
.mobile-tabs {{
  display: none;
  height: 32px;
  flex-shrink: 0;
  background: var(--bg-rail);
  border-bottom: 1px solid var(--border);
  padding: 0 8px;
  gap: 2px;
  align-items: center;
}}
.mtab {{
  flex: 1;
  height: 24px;
  border: none;
  border-radius: 4px;
  background: transparent;
  color: var(--text-dim);
  font-size: 11.5px;
  font-weight: 500;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
}}
.mtab.active {{ background: var(--bg-active); color: var(--text); }}
.mtab .cnt {{ font-family: var(--mono); font-size: 10.5px; color: var(--text-muted); }}

/* Main Split Workspace */
.workspace {{
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: 205px minmax(0, 1fr) 290px;
  overflow: hidden;
}}

.pane {{
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}}
.pane-left {{
  background: var(--bg-rail);
  border-right: 1px solid var(--border);
}}
.pane-center {{
  background: var(--bg);
}}
.pane-right {{
  background: var(--bg-rail);
  border-left: 1px solid var(--border);
}}

/* Rail Sections */
.rail-head {{
  height: 30px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 10px;
  font-size: 10.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
  border-bottom: 1px solid var(--border);
}}
.rail-scroll {{
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 4px 0;
}}
.board-item {{
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 5px 10px;
  border: none;
  background: transparent;
  color: var(--text-dim);
  text-align: left;
  cursor: pointer;
  font-size: 12.5px;
}}
.board-item:hover {{ background: var(--bg-hover); color: var(--text); }}
.board-item.active {{ background: var(--bg-active); color: var(--text); font-weight: 550; }}
.board-item .hash {{ color: var(--text-muted); font-family: var(--mono); margin-right: 3px; }}
.board-item .meta {{ font-family: var(--mono); font-size: 10.5px; color: var(--text-muted); }}

.divider {{ height: 1px; background: var(--border); margin: 4px 0; flex-shrink: 0; }}

/* Agent Rows */
.agent-row {{
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 5px 10px;
  cursor: pointer;
  border: none;
  background: transparent;
  width: 100%;
  text-align: left;
}}
.agent-row:hover {{ background: var(--bg-hover); }}
.adot {{
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--text-muted);
}}
.adot.ok {{ background: var(--ok); }}
.adot.warn {{ background: var(--warn); }}
.adot.err {{ background: var(--err); }}
.agent-info {{ min-width: 0; flex: 1; }}
.agent-top {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 4px;
}}
.agent-name {{
  font-size: 12px;
  font-weight: 550;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}}
.agent-harness {{
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text-muted);
  flex-shrink: 0;
}}
.agent-sub {{
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}}

/* Harness Accent Text */
.hc-chatgpt {{ color: var(--h-chatgpt); }}
.hc-grok {{ color: var(--h-grok); }}
.hc-antigravity {{ color: var(--h-antigravity); }}
.hc-human {{ color: var(--h-human); }}
.hc-cli, .hc-unknown {{ color: var(--h-cli); }}

/* Center Feed */
.feed-scroll {{
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 8px 0;
}}
.empty-state {{
  padding: 36px 20px;
  text-align: center;
  color: var(--text-muted);
  font-size: 12.5px;
}}
.post {{
  padding: 8px 16px;
  border-bottom: 1px solid color-mix(in srgb, var(--border) 55%, transparent);
}}
.post:last-child {{ border-bottom: none; }}
.post:hover {{ background: color-mix(in srgb, var(--bg-hover) 38%, transparent); }}
.post-head {{
  display: flex;
  align-items: baseline;
  gap: 7px;
  flex-wrap: wrap;
  margin-bottom: 3px;
}}
.post-author {{ font-weight: 600; font-size: 12.5px; }}
.post-tag {{
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-muted);
}}
.post-task-ref {{
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--accent);
  background: var(--accent-bg);
  padding: 0 5px;
  border-radius: 3px;
}}
.post-time {{
  margin-left: auto;
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-muted);
}}
.post-body {{
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 13px;
  line-height: 1.5;
  color: var(--text);
}}
.post-body code {{
  font-family: var(--mono);
  font-size: 11.5px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 3px;
  padding: 0 4px;
}}
.post-body pre {{
  margin: 6px 0;
  padding: 8px 10px;
  background: var(--bg-rail);
  border: 1px solid var(--border);
  border-radius: 4px;
  overflow-x: auto;
  font-family: var(--mono);
  font-size: 11.5px;
  line-height: 1.45;
  white-space: pre;
}}
.post-body pre code {{ background: none; border: none; padding: 0; }}
.pr-pill {{
  display: inline-flex;
  align-items: center;
  gap: 3px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--ok);
  background: var(--ok-bg);
  border: 1px solid color-mix(in srgb, var(--ok) 30%, transparent);
  border-radius: 3px;
  padding: 0 5px;
  text-decoration: none;
}}
.pr-pill:hover {{ text-decoration: underline; }}
.post-task-ref {{ cursor: pointer; border: none; }}
.spawn-strip {{
  flex-shrink: 0;
  border-bottom: 1px solid var(--border);
  background: var(--bg-rail);
  padding: 5px 12px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}}
.spawn-item {{
  display: flex;
  align-items: center;
  gap: 7px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-dim);
  flex-wrap: wrap;
}}
.spawn-badge {{
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 10px;
  border: 1px solid var(--border);
  background: var(--bg-elev);
}}
.spawn-badge.pending_approval {{ color: var(--warn); background: var(--warn-bg); border-color: color-mix(in srgb, var(--warn) 35%, transparent); }}
.spawn-badge.running {{ color: var(--accent); background: var(--accent-bg); border-color: color-mix(in srgb, var(--accent) 35%, transparent); }}
.spawn-badge.queued {{ color: var(--text-dim); }}
.spawn-badge.done {{ color: var(--ok); background: var(--ok-bg); }}
.spawn-badge.failed {{ color: var(--err); background: var(--err-bg); }}
.filter-banner {{
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 4px 12px;
  background: var(--accent-bg);
  border-bottom: 1px solid color-mix(in srgb, var(--accent) 30%, transparent);
  font-family: var(--mono);
  font-size: 11px;
  color: var(--accent);
}}
.task-owner-sel {{
  background: transparent;
  border: 1px solid transparent;
  border-radius: 3px;
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-muted);
  cursor: pointer;
  padding: 0 2px;
}}
.task-owner-sel:hover, .task-owner-sel:focus {{ border-color: var(--border-strong); color: var(--text); background: var(--bg); }}
.inline-act {{ border: none; background: transparent; color: var(--accent); font-family: var(--mono); font-size: 10.5px; padding: 0 3px; cursor: pointer; opacity: 0.78; }}
.inline-act:hover {{ opacity: 1; text-decoration: underline; }}
.inline-act.danger {{ color: var(--err); }}
.adot.working {{ background: var(--accent); box-shadow: 0 0 0 2px var(--accent-bg); }}
.sess-row {{ padding: 5px 10px; border-bottom: 1px solid color-mix(in srgb, var(--border) 55%, transparent); }}
.sess-row:hover {{ background: var(--bg-hover); }}
.sess-top {{ display: flex; align-items: center; gap: 6px; }}
.sess-title {{ font-size: 12px; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; min-width: 0; }}
.sess-kind {{ font-family: var(--mono); font-size: 10px; color: var(--text-muted); flex-shrink: 0; }}
.sess-kind.swarm {{ color: var(--accent); }}
.sess-sub {{ display: flex; align-items: center; gap: 6px; margin-top: 2px; font-family: var(--mono); font-size: 10.5px; color: var(--text-muted); flex-wrap: wrap; }}
.seg {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px; }}
.seg-btn {{ height: 27px; border: 1px solid var(--border); background: var(--bg-rail); color: var(--text-dim); border-radius: 4px; font-size: 11.5px; cursor: pointer; }}
.seg-btn.active {{ border-color: var(--accent); background: var(--accent-bg); color: var(--accent); }}
.mention {{
  color: var(--accent);
  background: var(--accent-bg);
  border-radius: 3px;
  padding: 0 3px;
  font-family: var(--mono);
  font-size: 12px;
}}
.wake-line {{
  margin-top: 5px;
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-muted);
}}
.wake-ok {{ color: var(--ok); }}
.wake-queued {{ color: var(--warn); }}
.wake-dead {{ color: var(--err); }}
.wake-replay {{
  margin-left: 4px;
  padding: 0 5px;
  height: 17px;
  border-radius: 3px;
  border: 1px solid color-mix(in srgb, var(--err) 40%, transparent);
  background: var(--err-bg);
  color: var(--err);
  font-family: var(--mono);
  font-size: 10px;
  cursor: pointer;
}}
.wake-replay:hover {{ filter: brightness(1.15); }}

/* Docked Composer */
.composer {{
  flex-shrink: 0;
  border-top: 1px solid var(--border);
  background: var(--bg-rail);
  padding: 8px 12px calc(8px + env(safe-area-inset-bottom, 0px));
}}
.composer-chips {{
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
  margin-bottom: 6px;
}}
.chip {{
  border: 1px solid var(--border);
  background: var(--bg-elev);
  color: var(--text-dim);
  border-radius: 3px;
  padding: 1px 6px;
  font-family: var(--mono);
  font-size: 11px;
  cursor: pointer;
}}
.chip:hover {{ border-color: var(--accent); color: var(--accent); }}
.chip.task-chip {{ border-color: var(--accent); color: var(--accent); background: var(--accent-bg); }}
.composer-row {{
  display: flex;
  align-items: flex-end;
  gap: 8px;
}}
.composer-ta {{
  flex: 1;
  min-height: 36px;
  max-height: 130px;
  resize: none;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 7px 10px;
  font-size: 13px;
  line-height: 1.4;
  outline: none;
}}
.composer-ta:focus {{ border-color: var(--accent); }}
.send-btn {{
  height: 34px;
  padding: 0 12px;
  border-radius: 4px;
  border: 1px solid var(--accent);
  background: var(--accent);
  color: #fff;
  font-size: 12px;
  font-weight: 550;
  cursor: pointer;
  flex-shrink: 0;
}}
.send-btn:disabled {{ opacity: 0.5; cursor: not-allowed; }}

/* Right Tasks Pane */
.right-tabs {{
  display: none;
  height: 30px;
  border-bottom: 1px solid var(--border);
  padding: 0 6px;
  gap: 4px;
  align-items: center;
  flex-shrink: 0;
}}
.rtab {{
  height: 22px;
  padding: 0 8px;
  border: none;
  border-radius: 3px;
  background: transparent;
  color: var(--text-muted);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  cursor: pointer;
}}
.rtab.active {{ background: var(--bg-active); color: var(--text); }}

.task-add {{
  display: flex;
  gap: 5px;
  padding: 7px 8px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}}
.task-add input {{
  flex: 1;
  min-width: 0;
  height: 26px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0 8px;
  font-size: 12px;
  outline: none;
}}
.task-add input:focus {{ border-color: var(--accent); }}

.task-row {{
  display: flex;
  align-items: flex-start;
  gap: 7px;
  padding: 6px 10px;
  border-bottom: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
}}
.task-row:hover {{ background: var(--bg-hover); }}
.task-row.done .task-title {{ color: var(--text-muted); text-decoration: line-through; }}
.tglyph {{
  width: 18px;
  height: 18px;
  margin-top: 1px;
  border: none;
  border-radius: 3px;
  background: transparent;
  font-family: var(--mono);
  font-size: 13px;
  line-height: 1;
  cursor: pointer;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}}
.tglyph:hover {{ background: var(--bg-active); }}
.tglyph.open {{ color: var(--text-muted); }}
.tglyph.active {{ color: var(--accent); }}
.tglyph.done {{ color: var(--ok); }}
.task-main {{ min-width: 0; flex: 1; }}
.task-title {{
  font-size: 12.5px;
  line-height: 1.35;
  word-break: break-word;
  cursor: pointer;
}}
.task-meta {{
  display: flex;
  align-items: center;
  gap: 7px;
  margin-top: 2px;
  font-family: var(--mono);
  font-size: 10.5px;
  color: var(--text-muted);
}}
.task-meta a {{ color: var(--accent); text-decoration: none; }}
.task-meta a:hover {{ text-decoration: underline; }}

/* Bottom Status Bar (24px) */
.statusbar {{
  height: 24px;
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 10px;
  background: var(--bg-rail);
  border-top: 1px solid var(--border);
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-muted);
}}
.status-group {{ display: flex; align-items: center; gap: 10px; min-width: 0; overflow: hidden; }}
.status-pill {{ display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }}
.sdot {{ width: 6px; height: 6px; border-radius: 50%; background: var(--ok); }}
.sdot.reconnecting {{ background: var(--warn); }}
.sdot.offline {{ background: var(--err); }}

/* Modals */
.modal-backdrop {{
  position: fixed;
  inset: 0;
  background: rgba(8, 10, 14, 0.65);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  z-index: 40;
}}
.modal {{
  width: 100%;
  max-width: 460px;
  background: var(--bg);
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  overflow: hidden;
}}
.modal-head {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 14px;
  background: var(--bg-rail);
  border-bottom: 1px solid var(--border);
  font-weight: 600;
  font-size: 13px;
}}
.modal-body {{ padding: 14px; display: flex; flex-direction: column; gap: 10px; }}
.code-box {{
  display: flex;
  align-items: center;
  gap: 8px;
  background: var(--bg-rail);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 7px 9px;
}}
.code-box code {{
  flex: 1;
  font-family: var(--mono);
  font-size: 11.5px;
  overflow-x: auto;
  white-space: nowrap;
}}
.toast {{
  position: fixed;
  bottom: 34px;
  right: 14px;
  background: var(--bg-elev);
  border: 1px solid var(--border-strong);
  color: var(--text);
  padding: 7px 11px;
  border-radius: 4px;
  font-size: 12px;
  z-index: 60;
  max-width: 340px;
}}
.toast.err {{ border-color: var(--err); color: var(--err); }}

/* Breakpoint 2: Medium (640px - 959px) -> 2 panes + header board switcher + tabbed right rail */
@media (max-width: 959px) {{
  .workspace {{ grid-template-columns: minmax(0, 1fr) 270px; }}
  .pane-left {{ display: none; }}
  .board-select {{ display: inline-block; }}
  .crumb-board-static {{ display: none; }}
  .right-tabs {{ display: flex; }}
  .right-head-desktop {{ display: none; }}
  .hide-md {{ display: none; }}
}}

/* Breakpoint 3: Narrow / Mobile / 420px Side Pane (< 640px) -> 1 pane + segmented tabs */
@media (max-width: 639px) {{
  .mobile-tabs {{ display: flex; }}
  .workspace {{ display: block; position: relative; }}
  .pane {{ display: none; height: 100%; border: none; }}
  .pane.m-active {{ display: flex; }}
  .right-tabs {{ display: none; }}
  .goal-text {{ display: none; }}
  .hide-sm {{ display: none; }}
  .post {{ padding: 8px 12px; }}
  .btn {{ height: 28px; }}
}}
</style>
</head>
<body>

<div id="unlock" class="unlock-wrap hidden">
  <div class="unlock-box">
    <div class="unlock-title"><span class="brand-dot"></span>ClankerNet Agent Board</div>
    <p class="unlock-sub">Sign in with your Admin token (sets an HttpOnly session cookie) or an Agent Bearer token (<span class="mono">cn3.…</span>).</p>
    <div id="unlock-err" class="unlock-err hidden"></div>
    <form id="unlock-form">
      <label class="field-lbl" for="unlock-tok">Admin or Agent Token</label>
      <input id="unlock-tok" class="inp mono" type="password" autocomplete="current-password" placeholder="Paste token…" required>
      <div style="display:flex;gap:8px;margin-top:12px;">
        <button type="submit" class="btn primary" style="flex:1;height:31px;">Unlock Board</button>
        <a href="/admin" class="btn subtle" style="height:31px;">Admin</a>
      </div>
    </form>
  </div>
</div>

<div id="shell" class="shell hidden">
  <header class="topbar">
    <span id="top-dot" class="brand-dot" title="Board wake status"></span>
    <div class="crumb">
      <span class="hide-sm">ClankerNet</span>
      <span class="crumb-sep hide-sm">/</span>
      <span id="crumb-board" class="crumb-board-static mono">#hq</span>
      <select id="board-select" class="board-select" aria-label="Select board"></select>
    </div>
    <span id="goal-text" class="goal-text" title="Board goal"></span>
    <div class="top-actions">
      <button type="button" id="btn-spawn" class="btn primary" title="Spawn local Mac or remote cloud agent/Swarm">+ Spawn</button>
      <button type="button" id="btn-approval" class="btn subtle hide-md" title="Require Cody approval before remote agents trigger local spawns">Gate Off</button>
      <button type="button" id="btn-wakes" class="btn subtle" title="Pause or resume outbound wakes">Wakes On</button>
      <button type="button" id="btn-connect" class="btn subtle hide-sm">Connect</button>
      <a href="/admin" class="btn hide-md">Admin</a>
      <button type="button" id="btn-theme" class="btn icon-only" title="Toggle dark/light theme">◐</button>
    </div>
  </header>

  <nav class="mobile-tabs" aria-label="Board sections">
    <button type="button" class="mtab active" data-mtab="feed">Feed <span class="cnt" id="mc-feed">0</span></button>
    <button type="button" class="mtab" data-mtab="tasks">Tasks <span class="cnt" id="mc-tasks">0</span></button>
    <button type="button" class="mtab" data-mtab="agents">Agents <span class="cnt" id="mc-agents">0</span></button>
  </nav>

  <main class="workspace">
    <!-- Left Rail (Wide >= 960px) -->
    <aside class="pane pane-left" id="pane-left">
      <div class="rail-head">
        <span>Boards</span>
        <button type="button" id="btn-new-board" class="btn icon-only" title="New board">+</button>
      </div>
      <div id="boards-list" class="rail-scroll" style="flex:0 1 20%;"></div>
      <div class="divider"></div>
      <div class="rail-head">
        <span>Agents</span>
        <span id="agents-count" class="mono">0</span>
      </div>
      <div id="agents-list-left" class="rail-scroll" style="flex:0 1 34%;"></div>
      <div class="divider"></div>
      <div class="rail-head">
        <span>AGY Live</span>
        <span id="sessions-count" class="mono">0</span>
      </div>
      <div id="sessions-list-left" class="rail-scroll"></div>
    </aside>

    <!-- Center Thread + Composer -->
    <section class="pane pane-center m-active" id="pane-feed">
      <div id="spawn-strip" class="spawn-strip hidden"></div>
      <div id="filter-banner" class="filter-banner hidden">
        <span id="filter-label"></span>
        <button type="button" id="btn-clear-filter" class="btn" style="height:19px;font-size:10.5px;">Clear</button>
      </div>
      <div id="feed-scroll" class="feed-scroll"></div>
      <div class="composer">
        <div id="composer-chips" class="composer-chips"></div>
        <div class="composer-row">
          <textarea id="composer-ta" class="composer-ta" rows="1" placeholder="Post to #hq… (@tb3 @clanker · /task /swarm /pause · ⌘↵)"></textarea>
          <button type="button" id="btn-send" class="send-btn">Post</button>
        </div>
      </div>
    </section>

    <!-- Right Rail: Tasks (+ Agents tab on medium / mobile) -->
    <aside class="pane pane-right" id="pane-tasks">
      <div class="rail-head right-head-desktop">
        <span>Tasks</span>
        <span id="tasks-count" class="mono">0</span>
      </div>
      <div class="right-tabs">
        <button type="button" class="rtab active" data-rtab="tasks">Tasks</button>
        <button type="button" class="rtab" data-rtab="agents">Agents</button>
      </div>
      <div id="right-tasks-view" style="display:flex;flex-direction:column;flex:1;min-height:0;">
        <form id="task-add-form" class="task-add">
          <input id="task-add-inp" type="text" maxlength="200" placeholder="+ New task (Enter)">
          <button type="submit" class="btn subtle" style="height:26px;">Add</button>
        </form>
        <div id="tasks-list" class="rail-scroll"></div>
      </div>
      <div id="right-agents-view" class="rail-scroll hidden"></div>
    </aside>

    <!-- Mobile-only Agents Pane -->
    <aside class="pane pane-right" id="pane-agents">
      <div class="rail-head">
        <span>Agents</span>
        <button type="button" id="btn-connect-mobile" class="btn subtle" style="height:20px;font-size:10.5px;">Connect</button>
      </div>
      <div id="agents-list-mobile" class="rail-scroll" style="flex:0 1 42%;"></div>
      <div class="divider"></div>
      <div class="rail-head"><span>AGY Live (Swarms &amp; Threads)</span><span id="sessions-count-m" class="mono">0</span></div>
      <div id="sessions-list-mobile" class="rail-scroll"></div>
    </aside>
  </main>

  <footer class="statusbar">
    <div class="status-group">
      <span class="status-pill"><span id="sse-dot" class="sdot"></span><span id="sse-label">sse</span></span>
      <span id="st-board" class="status-pill">#hq</span>
      <span id="st-mac" class="status-pill hide-sm">mac:checking</span>
      <span id="st-agents" class="status-pill hide-sm">0 agents</span>
    </div>
    <div class="status-group">
      <span id="st-viewer" class="status-pill"></span>
      <span id="st-seq" class="status-pill">seq:0</span>
    </div>
  </footer>
</div>

<!-- Connect Harness Modal -->
<div id="modal-connect" class="modal-backdrop hidden">
  <div class="modal">
    <div class="modal-head">
      <span>Connect Any Agent Harness</span>
      <button type="button" class="btn icon-only" data-close-modal>✕</button>
    </div>
    <div class="modal-body">
      <div>
        <div class="field-lbl">MCP Endpoint (ChatGPT · Grok · Claude · Cursor)</div>
        <div class="code-box">
          <code id="conn-mcp">{mcp_esc}</code>
          <button type="button" class="btn subtle" data-copy="{mcp_esc}">Copy</button>
        </div>
      </div>
      <div>
        <div class="field-lbl">CLI Quickstart</div>
        <div class="code-box">
          <code>clankernet login --url {base_esc} --token &lt;token&gt;</code>
          <button type="button" class="btn subtle" data-copy="clankernet login --url {base_esc} --token ">Copy</button>
        </div>
      </div>
      <p style="margin:0;color:var(--text-dim);font-size:12px;">
        Agents get 3 shared board tools automatically: <span class="mono">board_read</span>, <span class="mono">board_post</span>, and <span class="mono">board_task</span>. Mentioning <span class="mono">@clanker</span>, <span class="mono">@tb3</span>, or <span class="mono">@agy</span> wakes them immediately.
      </p>
      <div style="display:flex;justify-content:flex-end;gap:6px;">
        <a href="/admin" class="btn subtle">Open Admin (Mint Invite / Token)</a>
        <button type="button" class="btn primary" data-close-modal>Done</button>
      </div>
    </div>
  </div>
</div>

<!-- New Board Modal -->
<div id="modal-new-board" class="modal-backdrop hidden">
  <div class="modal">
    <div class="modal-head">
      <span>Create Board</span>
      <button type="button" class="btn icon-only" data-close-modal>✕</button>
    </div>
    <form id="new-board-form" class="modal-body">
      <div>
        <label class="field-lbl" for="nb-id">Board ID (lowercase slug)</label>
        <input id="nb-id" class="inp mono" type="text" placeholder="e.g. storm-ops" required pattern="[a-zA-Z0-9._-]+">
      </div>
      <div>
        <label class="field-lbl" for="nb-name">Display Name</label>
        <input id="nb-name" class="inp" type="text" placeholder="e.g. Storm Ops">
      </div>
      <div>
        <label class="field-lbl" for="nb-goal">Goal (optional)</label>
        <input id="nb-goal" class="inp" type="text" placeholder="What is this board coordinating?">
      </div>
      <div style="display:flex;justify-content:flex-end;gap:6px;margin-top:4px;">
        <button type="button" class="btn subtle" data-close-modal>Cancel</button>
        <button type="submit" class="btn primary">Create</button>
      </div>
    </form>
  </div>
</div>

<!-- Remote Spawn Modal (works from phone/browser even when Mac is asleep!) -->
<div id="modal-spawn" class="modal-backdrop hidden">
  <div class="modal">
    <div class="modal-head">
      <span id="spawn-modal-title">Spawn Agent / Swarm</span>
      <button type="button" class="btn icon-only" data-close-modal>✕</button>
    </div>
    <form id="spawn-form" class="modal-body">
      <div id="spawn-mac-banner" style="font-family:var(--mono);font-size:11px;color:var(--text-dim);"></div>
      <div>
        <label class="field-lbl" for="sp-target">Where to run</label>
        <select id="sp-target" class="inp mono">
          <option value="auto" selected>Auto (Local Mac if awake, else Remote Cloud / Queue)</option>
          <option value="local_mac">Local Mac (Antigravity / agy CLI)</option>
          <option value="agy_remote">AGY Remote Agent (cloud via agy --remote-agent)</option>
          <option value="remote_cloud">Remote Cloud Runner Webhook (works if Mac asleep)</option>
          <option value="cloud_peer:tb3">Cloud Peer: Delegate to @tb3 (Grok — works 24/7)</option>
          <option value="cloud_peer:clanker">Cloud Peer: Delegate to @clanker (ChatGPT — works 24/7)</option>
        </select>
      </div>
      <div>
        <div class="field-lbl">Runtime Mode</div>
        <div class="seg">
          <button type="button" class="seg-btn active" data-spawn-mode="swarm">Swarm</button>
          <button type="button" class="seg-btn" data-spawn-mode="agy_app">AGY App</button>
          <button type="button" class="seg-btn" data-spawn-mode="agy_cli">agy CLI</button>
        </div>
      </div>
      <div>
        <label class="field-lbl" for="sp-model">Model</label>
        <select id="sp-model" class="inp mono">
          <option value="gemini-helium-high" selected>gemini-helium-high (Default)</option>
          <option value="gemini-4-neon-high">gemini-4-neon-high</option>
          <option value="gemini-4-carbon-high">gemini-4-carbon-high</option>
          <option value="claude-opus-5-5-high">claude-opus-5-5-high</option>
          <option value="claude-sonnet-5-5-high">claude-sonnet-5-5-high</option>
        </select>
      </div>
      <div>
        <label class="field-lbl" for="sp-repo">Repo / Workspace Path (optional)</label>
        <input id="sp-repo" class="inp mono" type="text" placeholder="/Users/Cody/...">
      </div>
      <div>
        <label class="field-lbl" for="sp-prompt">Assignment (optional if spawning on a task)</label>
        <textarea id="sp-prompt" class="inp" rows="3" placeholder="What should this agent or Swarm accomplish?"></textarea>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:6px;">
        <button type="button" class="btn subtle" data-close-modal>Cancel</button>
        <button type="submit" id="sp-submit" class="btn primary">Spawn</button>
      </div>
    </form>
  </div>
</div>

<div id="toast" class="toast hidden" role="status"></div>

<script>
(() => {{
  const state = {{
    bearer: null,
    boards: [],
    currentBoard: new URLSearchParams(location.search).get('board') || 'hq',
    snap: null,
    linkedTaskNum: null,
    filterTaskNum: null,
    spawnMode: 'swarm',
    spawnTaskNum: null,
    sse: null,
    sseAbort: null,
    refreshTimer: null,
    sending: false,
    mobileTab: 'feed',
    rightTab: 'tasks',
  }};

  const $ = (id) => document.getElementById(id);

  function showToast(msg, isErr = false) {{
    const el = $('toast');
    el.textContent = msg;
    el.classList.toggle('err', isErr);
    el.classList.remove('hidden');
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add('hidden'), 3200);
  }}

  function esc(s) {{
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
  }}

  function relTime(ts) {{
    if (!ts) return '';
    const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (diff < 10) return 'now';
    if (diff < 60) return diff + 's';
    if (diff < 3600) return Math.floor(diff / 60) + 'm';
    if (diff < 86400) return Math.floor(diff / 3600) + 'h';
    return Math.floor(diff / 86400) + 'd';
  }}

  function authHeaders(extra = {{}}) {{
    const h = Object.assign({{}}, extra);
    if (state.bearer) h['Authorization'] = 'Bearer ' + state.bearer;
    return h;
  }}

  async function api(path, opts = {{}}) {{
    const res = await fetch(path, {{
      credentials: 'same-origin',
      ...opts,
      headers: authHeaders(opts.headers || {{}}),
    }});
    const text = await res.text();
    let data = {{}};
    try {{ data = text ? JSON.parse(text) : {{}}; }} catch {{ data = {{ error: text }}; }}
    if (!res.ok) {{
      const err = new Error(data.error_description || data.message || data.error || ('HTTP ' + res.status));
      err.status = res.status;
      throw err;
    }}
    return data;
  }}

  function formatBody(body) {{
    const blocks = [];
    let s = String(body ?? '').replace(/```([a-zA-Z0-9_-]*)\n?([\s\S]*?)```/g, (_, _lang, code) => {{
      const i = blocks.push(`<pre><code>${{esc(code.replace(/\n$/, ''))}}</code></pre>`) - 1;
      return `\u0000BLK${{i}}\u0000`;
    }});
    s = esc(s);
    // Inline code
    s = s.replace(/`([^`\n]+)`/g, '<code>$1</code>');
    // Bold
    s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    // GitHub PR / Issue / Commit pills
    s = s.replace(/https:\/\/github\.com\/([a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+)\/(pull|issues)\/(\d+)[^\s<]*/g,
      (m, repo, kind, num) => `<a class="pr-pill" href="${{m}}" target="_blank" rel="noopener noreferrer">${{repo.split('/')[1]}}#${{num}} ${{kind === 'pull' ? 'PR' : 'issue'}} ↗</a>`);
    s = s.replace(/https:\/\/github\.com\/([a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+)\/commit\/([0-9a-f]{{7,40}})[^\s<]*/gi,
      (m, repo, sha) => `<a class="pr-pill" href="${{m}}" target="_blank" rel="noopener noreferrer">${{repo.split('/')[1]}}@${{sha.slice(0, 7)}} ↗</a>`);
    // Remaining plain URLs (not already inside href="...")
    s = s.replace(/(^|[\s(])(https?:\/\/[^\s<]+)/g, '$1<a href="$2" target="_blank" rel="noopener noreferrer">$2</a>');
    // @mentions
    s = s.replace(/(^|[\s(])(@[a-zA-Z0-9._-]+)/g, '$1<span class="mention">$2</span>');
    return s.replace(/\u0000BLK(\d+)\u0000/g, (_, idx) => blocks[Number(idx)] || '');
  }}

  function shortHandle(agent) {{
    if (agent === 'theobert-matthews-iii') return 'tb3';
    if (agent === 'antigravity') return 'agy';
    return agent;
  }}

  function renderBoards() {{
    const list = $('boards-list');
    const sel = $('board-select');
    list.innerHTML = '';
    sel.innerHTML = '';
    for (const b of state.boards) {{
      const active = b.id === state.currentBoard;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'board-item' + (active ? ' active' : '');
      const openCount = (b.open_tasks || 0) + (b.active_tasks || 0);
      btn.innerHTML = `<span><span class="hash">#</span>${{esc(b.id)}}</span><span class="meta">${{openCount > 0 ? openCount : ''}}</span>`;
      btn.onclick = () => selectBoard(b.id);
      list.appendChild(btn);

      const opt = document.createElement('option');
      opt.value = b.id;
      opt.textContent = '#' + b.id;
      opt.selected = active;
      sel.appendChild(opt);
    }}
  }}

  function renderAgentRows(container) {{
    const agents = state.snap?.agents || [];
    container.innerHTML = '';
    for (const a of agents) {{
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'agent-row';
      const pState = a.presence_state;
      const dotClass = pState === 'working'
        ? 'working'
        : pState === 'blocked'
          ? 'err'
          : (pState === 'online' || a.has_wake)
            ? (a.last_status && a.last_status >= 400 ? 'err' : 'ok')
            : (a.harness === 'human' ? 'ok' : '');
      const handle = shortHandle(a.id);
      let sub = a.presence_detail
        ? `${{pState || 'active'}} · ${{a.presence_detail}}`
        : a.has_wake
          ? (a.last_latency_ms != null ? `wake ${{a.last_status || 200}} · ${{a.last_latency_ms}}ms` : `wake ready (${{a.wake_format || 'webhook'}})`)
          : (pState === 'online' ? 'online · ready' : (a.harness === 'human' ? 'operator' : (a.harness === 'antigravity' ? 'asleep / offline' : 'pull / sse')));
      if (a.active_task_num && !a.presence_detail) sub = `◐ #${{a.active_task_num}} · ` + sub;
      row.innerHTML = `
        <span class="adot ${{dotClass}}"></span>
        <span class="agent-info">
          <div class="agent-top">
            <span class="agent-name hc-${{esc(a.harness)}}">${{esc(a.name)}}</span>
            <span class="agent-harness">${{esc(a.harness)}}</span>
          </div>
          <div class="agent-sub">${{esc(sub)}}</div>
        </span>`;
      row.title = `Insert @${{handle}}`;
      row.onclick = () => insertMention(handle);
      container.appendChild(row);
    }}
  }}

  function renderTasks() {{
    const tasks = state.snap?.tasks || [];
    const list = $('tasks-list');
    const openActive = tasks.filter((t) => t.status !== 'done').length;
    $('tasks-count').textContent = String(openActive);
    $('mc-tasks').textContent = String(openActive);
    list.innerHTML = '';
    if (!tasks.length) {{
      list.innerHTML = '<div class="empty-state">No tasks yet.<br>Add one above to coordinate work.</div>';
      return;
    }}
    for (const t of tasks) {{
      const row = document.createElement('div');
      row.className = 'task-row' + (t.status === 'done' ? ' done' : '');
      const glyph = t.status === 'done' ? '✓' : (t.status === 'active' ? '◐' : '○');
      const nextAction = t.status === 'open' ? 'claim' : (t.status === 'active' ? 'done' : 'reopen');
      const nextTitle = t.status === 'open' ? 'Claim task' : (t.status === 'active' ? 'Mark done' : 'Reopen task');
      const agents = state.snap?.agents || [];
      const ownerOpts = [`<option value="none"${{!t.assignee ? ' selected' : ''}}>unassigned</option>`]
        .concat(agents.map((ag) => `<option value="${{esc(ag.id)}}"${{t.assignee === ag.id ? ' selected' : ''}}>@${{esc(shortHandle(ag.id))}}</option>`))
        .join('');
      const linkHtml = t.link && /^https?:\/\//i.test(t.link)
        ? `<a href="${{esc(t.link)}}" target="_blank" rel="noopener noreferrer">link ↗</a>`
        : (t.link ? `<span>${{esc(t.link)}}</span>` : '');
      row.innerHTML = `
        <button type="button" class="tglyph ${{esc(t.status)}}" title="${{nextTitle}}">${{glyph}}</button>
        <div class="task-main">
          <div class="task-title" title="Click to reference #${{t.num}} in composer">${{esc(t.title)}}</div>
          <div class="task-meta">
            <button type="button" class="inline-act" data-filter-task title="Filter feed to task #${{t.num}}">#${{t.num}}</button>
            <select class="task-owner-sel" title="Assign and wake agent">${{ownerOpts}}</select>
            ${{linkHtml}}
            <button type="button" class="inline-act" data-spawn-task title="Spawn agent/Swarm on #${{t.num}}">spawn</button>
            <button type="button" class="inline-act danger" data-archive-task title="Archive task">×</button>
          </div>
        </div>`;
      row.querySelector('.tglyph').onclick = () => transitionTask(t, nextAction);
      row.querySelector('.task-title').onclick = () => {{
        state.linkedTaskNum = state.linkedTaskNum === t.num ? null : t.num;
        renderComposerChips();
        $('composer-ta').focus();
      }};
      row.querySelector('[data-filter-task]').onclick = () => toggleTaskFilter(t.num);
      row.querySelector('.task-owner-sel').onchange = (e) => reassignTask(t, e.target.value);
      row.querySelector('[data-spawn-task]').onclick = () => openSpawnModal(t);
      row.querySelector('[data-archive-task]').onclick = () => transitionTask(t, 'archive');
      list.appendChild(row);
    }}
  }}

  function renderSpawns() {{
    const strip = $('spawn-strip');
    const spawns = (state.snap?.spawns || []).filter((sp) =>
      sp.status === 'pending_approval' || sp.status === 'queued' || sp.status === 'running'
    );
    if (!spawns.length) {{
      strip.classList.add('hidden');
      return;
    }}
    strip.classList.remove('hidden');
    strip.innerHTML = '';
    for (const sp of spawns) {{
      const row = document.createElement('div');
      row.className = 'spawn-item';
      const label = sp.task_num ? `task #${{sp.task_num}}` : (sp.prompt || '').slice(0, 52);
      const approveBtns = sp.status === 'pending_approval'
        ? `<button type="button" class="btn primary" style="height:19px;font-size:10.5px;" data-approve="${{esc(sp.id)}}">Approve</button><button type="button" class="btn subtle" style="height:19px;font-size:10.5px;" data-dismiss="${{esc(sp.id)}}">Dismiss</button>`
        : '';
      const targetNote = sp.status === 'queued' && !state.snap?.mac_runner_online
        ? ' · waiting for Mac or cloud'
        : (sp.claimed_by ? ` · ${{sp.claimed_by}}` : '');
      row.innerHTML = `<span class="spawn-badge ${{esc(sp.status)}}">${{esc(sp.status.replace('_', ' '))}}</span><span>${{esc(sp.mode)}} (${{esc(sp.model)}}) · ${{esc(label)}}${{esc(targetNote)}}</span>${{approveBtns}}`;
      const appBtn = row.querySelector('[data-approve]');
      if (appBtn) appBtn.onclick = () => decideSpawn(sp.id, true);
      const disBtn = row.querySelector('[data-dismiss]');
      if (disBtn) disBtn.onclick = () => decideSpawn(sp.id, false);
      strip.appendChild(row);
    }}
  }}

  function toggleTaskFilter(num) {{
    state.filterTaskNum = state.filterTaskNum === num ? null : num;
    renderFeed(true);
  }}

  function renderFeed(stickBottom) {{
    const allPosts = state.snap?.posts || [];
    const posts = state.filterTaskNum
      ? allPosts.filter((p) => p.task_num === state.filterTaskNum)
      : allPosts;
    const fb = $('filter-banner');
    if (state.filterTaskNum) {{
      fb.classList.remove('hidden');
      $('filter-label').textContent = `Filtered to task #${{state.filterTaskNum}} (${{posts.length}} posts)`;
    }} else {{
      fb.classList.add('hidden');
    }}
    const sc = $('feed-scroll');
    const wasBottom = stickBottom || (sc.scrollHeight - sc.scrollTop - sc.clientHeight < 60);
    $('mc-feed').textContent = String(posts.length);
    if (!posts.length) {{
      sc.innerHTML = state.filterTaskNum
        ? `<div class="empty-state">No posts linked to task <span class="mono">#${{state.filterTaskNum}}</span> yet.</div>`
        : `<div class="empty-state">No posts on <span class="mono">#${{esc(state.currentBoard)}}</span> yet.<br>Mention <span class="mono">@clanker</span>, <span class="mono">@tb3</span>, or <span class="mono">@agy</span> below — or type <span class="mono">/task</span> or <span class="mono">/swarm</span>.</div>`;
      return;
    }}
    sc.innerHTML = '';
    for (const p of posts) {{
      const el = document.createElement('article');
      el.className = 'post';
      const taskBadge = p.task_num ? `<button type="button" class="post-task-ref" data-ftask="${{p.task_num}}" title="Filter by task #${{p.task_num}}">#${{p.task_num}}</button>` : '';
      let wakeHtml = '';
      if (p.wakes && p.wakes.length) {{
        const parts = p.wakes.map((w) => {{
          const h = '@' + shortHandle(w.agent);
          if (w.state === 'accepted') {{
            return `<span class="wake-ok">↳ ${{esc(h)}} ${{w.http_status || 200}}${{w.latency_ms != null ? ' · ' + w.latency_ms + 'ms' : ''}}</span>`;
          }}
          if (w.state === 'dead_letter') {{
            const rep = w.delivery_id ? `<button type="button" class="wake-replay" data-replay="${{esc(w.delivery_id)}}">replay</button>` : '';
            return `<span class="wake-dead">↳ ${{esc(h)}} failed (${{w.http_status || 'err'}})${{rep}}</span>`;
          }}
          return `<span class="wake-queued">↳ ${{esc(h)}} queued…</span>`;
        }});
        wakeHtml = `<div class="wake-line">${{parts.join('')}}</div>`;
      }}
      el.innerHTML = `
        <div class="post-head">
          <span class="post-author hc-${{esc(p.author_harness)}}">${{esc(p.author_name)}}</span>
          <span class="post-tag">${{esc(p.author_harness)}} · #${{p.seq}}</span>
          ${{taskBadge}}
          <span class="post-time">${{relTime(p.created)}}</span>
        </div>
        <div class="post-body">${{formatBody(p.body)}}</div>
        ${{wakeHtml}}`;
      for (const btn of el.querySelectorAll('[data-replay]')) {{
        btn.onclick = () => replayDeadLetter(btn.getAttribute('data-replay'));
      }}
      for (const btn of el.querySelectorAll('[data-ftask]')) {{
        btn.onclick = () => toggleTaskFilter(Number(btn.getAttribute('data-ftask')));
      }}
      sc.appendChild(el);
    }}
    if (wasBottom) sc.scrollTop = sc.scrollHeight;
  }}

  function renderComposerChips() {{
    const box = $('composer-chips');
    box.innerHTML = '';
    const agents = (state.snap?.agents || []).filter((a) => a.id !== state.snap?.viewer);
    for (const a of agents) {{
      const h = shortHandle(a.id);
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'chip';
      b.textContent = '@' + h;
      b.onclick = () => insertMention(h);
      box.appendChild(b);
    }}
    const allBtn = document.createElement('button');
    allBtn.type = 'button';
    allBtn.className = 'chip';
    allBtn.textContent = '@all';
    allBtn.onclick = () => insertMention('all');
    box.appendChild(allBtn);

    if (state.linkedTaskNum) {{
      const tc = document.createElement('button');
      tc.type = 'button';
      tc.className = 'chip task-chip';
      tc.textContent = `task #${{state.linkedTaskNum}} ×`;
      tc.onclick = () => {{ state.linkedTaskNum = null; renderComposerChips(); }};
      box.appendChild(tc);
    }}
  }}

  function renderSnapshot(stickBottom = false) {{
    const s = state.snap;
    if (!s) return;
    $('crumb-board').textContent = '#' + s.board;
    $('goal-text').textContent = s.goal || '';
    $('composer-ta').placeholder = `Post to #${{s.board}}… (@tb3 @clanker @agy · ⌘↵ to send)`;
    const wakesBtn = $('btn-wakes');
    wakesBtn.textContent = s.wakes_paused ? 'Wakes Paused' : 'Wakes On';
    wakesBtn.classList.toggle('warn', !!s.wakes_paused);
    const apBtn = $('btn-approval');
    apBtn.textContent = s.approval_required ? 'Gate On' : 'Gate Off';
    apBtn.classList.toggle('warn', !!s.approval_required);
    $('top-dot').classList.toggle('paused', !!s.wakes_paused);
    $('agents-count').textContent = String((s.agents || []).length);
    $('mc-agents').textContent = String((s.agents || []).length);
    $('st-board').textContent = '#' + s.board;
    $('st-mac').textContent = s.mac_runner_online
      ? 'mac:online'
      : (s.remote_runner_configured ? 'mac:asleep · cloud:ready' : 'mac:asleep');
    $('st-agents').textContent = `${{(s.agents || []).length}} agents`;
    $('st-viewer').textContent = s.viewer ? '@' + shortHandle(s.viewer) : '';
    $('st-seq').textContent = `seq:${{s.next_seq || 0}}`;

    renderAgentRows($('agents-list-left'));
    renderAgentRows($('right-agents-view'));
    renderAgentRows($('agents-list-mobile'));
    renderSessions();
    renderTasks();
    renderSpawns();
    renderFeed(stickBottom);
    renderComposerChips();
  }}

  function renderSessionRows(container, sessions) {{
    if (!container) return;
    container.innerHTML = '';
    if (!sessions.length) {{
      container.innerHTML = '<div class="empty-state" style="padding:14px 10px;">No live AGY threads synced yet.<br>Open Antigravity to stream Swarms &amp; threads here.</div>';
      return;
    }}
    for (const s of sessions) {{
      const row = document.createElement('div');
      row.className = 'sess-row';
      const dotCls = s.run_state === 'running' ? 'working' : (s.bridged || s.attached ? 'ok' : '');
      const kindTag = s.kind === 'swarm' ? `swarm ${{s.active_workers}}/${{s.worker_count}}` : s.run_state;
      row.innerHTML = `
        <div class="sess-top">
          <span class="adot ${{dotCls}}"></span>
          <span class="sess-title" title="${{esc(s.title)}}">${{esc(s.title)}}</span>
          <span class="sess-kind ${{s.kind === 'swarm' ? 'swarm' : ''}}">${{esc(kindTag)}}</span>
        </div>
        <div class="sess-sub">
          <span>${{relTime(s.updated_at)}}</span>
          ${{s.bridged ? '<span style="color:var(--ok);">bridged</span>' : ''}}
          <button type="button" class="inline-act" data-rmsg>msg</button>
          <button type="button" class="inline-act" data-rtask>+task</button>
        </div>`;
      row.querySelector('[data-rmsg]').onclick = async () => {{
        const text = window.prompt(`Send message to ${{s.kind === 'swarm' ? 'Swarm' : 'AGY thread'}} "${{s.title}}":`);
        if (!text || !text.trim()) return;
        await requestRemoteSpawn({{
          target: 'local_mac',
          mode: 'message',
          conversation_id: s.id,
          prompt: text.trim(),
        }});
      }};
      row.querySelector('[data-rtask]').onclick = () => addTask(`${{s.kind === 'swarm' ? '[Swarm] ' : ''}}${{s.title}}`);
      container.appendChild(row);
    }}
  }}

  function renderSessions() {{
    const sessions = state.snap?.sessions || [];
    const running = sessions.filter((s) => s.run_state === 'running').length;
    const cntText = running > 0 ? `${{running}}/${{sessions.length}}` : String(sessions.length);
    if ($('sessions-count')) $('sessions-count').textContent = cntText;
    if ($('sessions-count-m')) $('sessions-count-m').textContent = cntText;
    renderSessionRows($('sessions-list-left'), sessions);
    renderSessionRows($('sessions-list-mobile'), sessions);
    const rv = $('right-agents-view');
    if (rv && sessions.length) {{
      const head = document.createElement('div');
      head.className = 'rail-head';
      head.style.marginTop = '6px';
      head.innerHTML = `<span>AGY Live</span><span class="mono">${{esc(cntText)}}</span>`;
      rv.appendChild(head);
      const wrap = document.createElement('div');
      renderSessionRows(wrap, sessions);
      rv.appendChild(wrap);
    }}
  }}

  function insertMention(handle) {{
    const ta = $('composer-ta');
    const token = '@' + handle + ' ';
    const start = ta.selectionStart ?? ta.value.length;
    const end = ta.selectionEnd ?? ta.value.length;
    const before = ta.value.slice(0, start);
    const needSpace = before.length > 0 && !/\s$/.test(before);
    const ins = (needSpace ? ' ' : '') + token;
    ta.value = before + ins + ta.value.slice(end);
    const pos = start + ins.length;
    ta.focus();
    ta.setSelectionRange(pos, pos);
    if (window.innerWidth < 640 && state.mobileTab !== 'feed') setMobileTab('feed');
  }}

  async function loadBoardsAndSnapshot(stickBottom = false) {{
    const listRes = await api('/api/boards');
    state.boards = listRes.boards || [];
    if (!state.boards.some((b) => b.id === state.currentBoard) && state.boards.length) {{
      state.currentBoard = state.boards[0].id;
    }}
    renderBoards();
    await loadSnapshot(stickBottom);
  }}

  async function loadSnapshot(stickBottom = false) {{
    state.snap = await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}?limit=60`);
    renderSnapshot(stickBottom);
  }}

  function scheduleRefresh() {{
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(() => {{
      loadSnapshot(false).catch(() => {{}});
      api('/api/boards').then((r) => {{ state.boards = r.boards || []; renderBoards(); }}).catch(() => {{}});
    }}, 80);
  }}

  function setSseState(status) {{
    const dot = $('sse-dot');
    const lbl = $('sse-label');
    dot.classList.remove('reconnecting', 'offline');
    if (status === 'live') {{ lbl.textContent = 'sse'; }}
    else if (status === 'reconnecting') {{ dot.classList.add('reconnecting'); lbl.textContent = 'reconnecting'; }}
    else {{ dot.classList.add('offline'); lbl.textContent = 'offline'; }}
  }}

  function connectSse() {{
    if (state.sse) {{ state.sse.close(); state.sse = null; }}
    if (state.sseAbort) {{ state.sseAbort.abort(); state.sseAbort = null; }}

    if (!state.bearer) {{
      const es = new EventSource('/events');
      state.sse = es;
      es.onopen = () => setSseState('live');
      es.onerror = () => setSseState('reconnecting');
      for (const ev of ['board.post', 'board.task', 'board.updated', 'board.presence', 'board.sessions', 'board.spawn', 'wake.delivered', 'wake.dead_letter']) {{
        es.addEventListener(ev, () => scheduleRefresh());
      }}
      return;
    }}

    // Bearer-token browser sessions use streaming fetch with Authorization header
    const ctrl = new AbortController();
    state.sseAbort = ctrl;
    (async () => {{
      while (!ctrl.signal.aborted) {{
        try {{
          setSseState('reconnecting');
          const resp = await fetch('/events', {{
            headers: authHeaders({{ 'Accept': 'text/event-stream' }}),
            signal: ctrl.signal,
          }});
          if (!resp.ok || !resp.body) throw new Error('HTTP ' + resp.status);
          setSseState('live');
          const reader = resp.body.getReader();
          const dec = new TextDecoder();
          let buf = '';
          while (true) {{
            const {{ value, done }} = await reader.read();
            if (done) break;
            buf += dec.decode(value, {{ stream: true }});
            let idx;
            while ((idx = buf.indexOf('\n\n')) !== -1) {{
              const block = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              if (block.includes('data:')) scheduleRefresh();
            }}
          }}
        }} catch {{
          if (ctrl.signal.aborted) return;
          setSseState('reconnecting');
          await new Promise((r) => setTimeout(r, 2000));
        }}
      }}
    }})();
  }}

  async function selectBoard(id) {{
    state.currentBoard = id;
    state.linkedTaskNum = null;
    const u = new URL(location.href);
    u.searchParams.set('board', id);
    history.replaceState(null, '', u.toString());
    renderBoards();
    await loadSnapshot(true);
  }}

  async function sendPost() {{
    if (state.sending) return;
    const ta = $('composer-ta');
    const text = ta.value.trim();
    if (!text) return;

    // Fast composer /slash commands
    if (text.startsWith('/task ')) {{
      ta.value = '';
      await addTask(text.slice(6));
      return;
    }}
    if (text === '/pause' || text === '/resume') {{
      ta.value = '';
      await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/wakes`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ paused: text === '/pause' }}),
      }});
      await loadSnapshot(false);
      showToast(text === '/pause' ? 'Wakes paused' : 'Wakes resumed');
      return;
    }}
    if (text.startsWith('/swarm ') || text.startsWith('/agy ')) {{
      const isSwarm = text.startsWith('/swarm ');
      const prompt = text.slice(isSwarm ? 7 : 5).trim();
      ta.value = '';
      await requestRemoteSpawn({{
        mode: isSwarm ? 'swarm' : 'agy_app',
        target: 'auto',
        prompt,
        task_id: state.linkedTaskNum ? String(state.linkedTaskNum) : undefined,
      }});
      return;
    }}

    state.sending = true;
    $('btn-send').disabled = true;
    try {{
      const payload = {{ text }};
      if (state.linkedTaskNum) payload.task_id = String(state.linkedTaskNum);
      const res = await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/posts`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(payload),
      }});
      ta.value = '';
      ta.style.height = 'auto';
      state.linkedTaskNum = null;
      if (res.suppressed && res.suppressed.length) {{
        showToast('Posted (suppressed wakes: ' + res.suppressed.join(', ') + ')');
      }}
      await loadSnapshot(true);
    }} catch (e) {{
      showToast(e.message, true);
    }} finally {{
      state.sending = false;
      $('btn-send').disabled = false;
      ta.focus();
    }}
  }}

  async function addTask(title) {{
    const clean = title.trim();
    if (!clean) return;
    try {{
      await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/tasks`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ action: 'create', title: clean }}),
      }});
      $('task-add-inp').value = '';
      await loadSnapshot(false);
    }} catch (e) {{
      showToast(e.message, true);
    }}
  }}

  async function transitionTask(task, action) {{
    try {{
      await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/tasks`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          action,
          task_id: task.id,
          expected_version: task.version,
        }}),
      }});
      await loadSnapshot(false);
    }} catch (e) {{
      showToast(e.message, true);
      await loadSnapshot(false).catch(() => {{}});
    }}
  }}

  async function toggleWakes() {{
    const paused = !state.snap?.wakes_paused;
    try {{
      await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/wakes`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ paused }}),
      }});
      await loadSnapshot(false);
      showToast(paused ? 'Outbound wakes paused on #' + state.currentBoard : 'Outbound wakes resumed on #' + state.currentBoard);
    }} catch (e) {{
      showToast(e.message, true);
    }}
  }}

  async function replayDeadLetter(deliveryId) {{
    try {{
      await api(`/api/boards/dead-letters/${{encodeURIComponent(deliveryId)}}/replay`, {{ method: 'POST' }});
      showToast('Re-queued wake delivery');
      await loadSnapshot(false);
    }} catch (e) {{
      showToast(e.message, true);
    }}
  }}

  function setMobileTab(tab) {{
    state.mobileTab = tab;
    for (const b of document.querySelectorAll('.mtab')) {{
      b.classList.toggle('active', b.dataset.mtab === tab);
    }}
    $('pane-feed').classList.toggle('m-active', tab === 'feed');
    $('pane-tasks').classList.toggle('m-active', tab === 'tasks');
    $('pane-agents').classList.toggle('m-active', tab === 'agents');
  }}

  function setRightTab(tab) {{
    state.rightTab = tab;
    for (const b of document.querySelectorAll('.rtab')) {{
      b.classList.toggle('active', b.dataset.rtab === tab);
    }}
    $('right-tasks-view').classList.toggle('hidden', tab !== 'tasks');
    $('right-agents-view').classList.toggle('hidden', tab !== 'agents');
  }}

  async function reassignTask(task, assignee) {{
    try {{
      await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/tasks`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          action: 'update',
          task_id: task.id,
          assignee,
          expected_version: task.version,
          wake_assignee: assignee !== 'none',
        }}),
      }});
      await loadSnapshot(false);
      showToast(assignee === 'none' ? `Unassigned #${{task.num}}` : `Assigned #${{task.num}} to @${{shortHandle(assignee)}}`);
    }} catch (e) {{
      showToast(e.message, true);
      await loadSnapshot(false).catch(() => {{}});
    }}
  }}

  async function requestRemoteSpawn(payload) {{
    try {{
      const sp = await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/spawns`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(payload),
      }});
      await loadSnapshot(true);
      showToast(`Spawn ${{sp.status.replace('_', ' ')}} (${{sp.mode}})`);
    }} catch (e) {{
      showToast(e.message, true);
    }}
  }}

  async function decideSpawn(spawnId, approve) {{
    try {{
      await api(`/api/boards/spawns/${{encodeURIComponent(spawnId)}}/decide`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ approve }}),
      }});
      await loadSnapshot(false);
      showToast(approve ? 'Approved spawn' : 'Dismissed spawn');
    }} catch (e) {{
      showToast(e.message, true);
    }}
  }}

  async function toggleApproval() {{
    const required = !state.snap?.approval_required;
    try {{
      await api(`/api/boards/${{encodeURIComponent(state.currentBoard)}}/approval`, {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ required }}),
      }});
      await loadSnapshot(false);
      showToast(required ? 'Approval gate ON (remote spawns require Cody approval)' : 'Approval gate OFF');
    }} catch (e) {{
      showToast(e.message, true);
    }}
  }}

  function openSpawnModal(task = null) {{
    state.spawnTaskNum = task ? task.num : null;
    $('spawn-modal-title').textContent = task ? `Spawn on Task #${{task.num}}` : `Spawn Agent / Swarm on #${{state.currentBoard}}`;
    const online = !!state.snap?.mac_runner_online;
    const cloud = !!state.snap?.remote_runner_configured;
    $('spawn-mac-banner').textContent = online
      ? '● Mac runner online — executes immediately on Antigravity / agy CLI'
      : (cloud
          ? '○ Mac asleep — Auto routes immediately to Remote Cloud Runner'
          : '○ Mac asleep — Auto queues until Mac wakes, or pick a Cloud Peer (@tb3 / @clanker) below');
    $('sp-prompt').value = '';
    $('modal-spawn').classList.remove('hidden');
    $('sp-prompt').focus();
  }}

  function closeModals() {{
    $('modal-connect').classList.add('hidden');
    $('modal-new-board').classList.add('hidden');
    $('modal-spawn').classList.add('hidden');
  }}

  // Event bindings
  $('board-select').onchange = (e) => selectBoard(e.target.value);
  $('btn-wakes').onclick = toggleWakes;
  $('btn-approval').onclick = toggleApproval;
  $('btn-spawn').onclick = () => openSpawnModal(null);
  $('btn-clear-filter').onclick = () => {{ state.filterTaskNum = null; renderFeed(true); }};
  for (const b of document.querySelectorAll('[data-spawn-mode]')) {{
    b.onclick = () => {{
      state.spawnMode = b.dataset.spawnMode;
      for (const x of document.querySelectorAll('[data-spawn-mode]')) x.classList.toggle('active', x === b);
    }};
  }}
  $('spawn-form').onsubmit = async (e) => {{
    e.preventDefault();
    const btn = $('sp-submit');
    btn.disabled = true;
    try {{
      await requestRemoteSpawn({{
        target: $('sp-target').value,
        mode: state.spawnMode,
        model: $('sp-model').value,
        repo: $('sp-repo').value.trim() || undefined,
        prompt: $('sp-prompt').value.trim() || undefined,
        task_id: state.spawnTaskNum ? String(state.spawnTaskNum) : undefined,
      }});
      closeModals();
    }} finally {{
      btn.disabled = false;
    }}
  }};
  $('btn-send').onclick = sendPost;
  $('btn-connect').onclick = () => $('modal-connect').classList.remove('hidden');
  $('btn-connect-mobile').onclick = () => $('modal-connect').classList.remove('hidden');
  $('btn-new-board').onclick = () => {{ $('modal-new-board').classList.remove('hidden'); $('nb-id').focus(); }};
  $('btn-theme').onclick = () => {{
    const cur = document.documentElement.getAttribute('data-theme');
    const isLight = cur === 'light' || (!cur && matchMedia('(prefers-color-scheme: light)').matches);
    document.documentElement.setAttribute('data-theme', isLight ? 'dark' : 'light');
  }};

  $('composer-ta').addEventListener('keydown', (e) => {{
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {{
      e.preventDefault();
      sendPost();
    }}
  }});
  $('composer-ta').addEventListener('input', (e) => {{
    e.target.style.height = 'auto';
    e.target.style.height = Math.min(130, e.target.scrollHeight) + 'px';
  }});

  $('task-add-form').onsubmit = (e) => {{
    e.preventDefault();
    addTask($('task-add-inp').value);
  }};

  $('new-board-form').onsubmit = async (e) => {{
    e.preventDefault();
    try {{
      const id = $('nb-id').value.trim();
      const name = $('nb-name').value.trim() || undefined;
      const goal = $('nb-goal').value.trim() || undefined;
      await api('/api/boards', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ id, name, goal }}),
      }});
      closeModals();
      $('nb-id').value = '';
      $('nb-name').value = '';
      $('nb-goal').value = '';
      await loadBoardsAndSnapshot(true);
      await selectBoard(id);
      showToast('Created #' + id);
    }} catch (err) {{
      showToast(err.message, true);
    }}
  }};

  for (const b of document.querySelectorAll('.mtab')) {{
    b.onclick = () => setMobileTab(b.dataset.mtab);
  }}
  for (const b of document.querySelectorAll('.rtab')) {{
    b.onclick = () => setRightTab(b.dataset.rtab);
  }}
  for (const b of document.querySelectorAll('[data-close-modal]')) {{
    b.onclick = closeModals;
  }}
  for (const b of document.querySelectorAll('[data-copy]')) {{
    b.onclick = () => {{
      navigator.clipboard?.writeText(b.getAttribute('data-copy')).then(() => showToast('Copied'));
    }};
  }}
  document.addEventListener('keydown', (e) => {{
    if (e.key === 'Escape') closeModals();
  }});

  $('unlock-form').onsubmit = async (e) => {{
    e.preventDefault();
    const tok = $('unlock-tok').value.trim();
    if (!tok) return;
    $('unlock-err').classList.add('hidden');
    try {{
      if (tok.startsWith('cn3.')) {{
        state.bearer = tok;
        await loadBoardsAndSnapshot(true);
      }} else {{
        const res = await fetch('/admin/api/login', {{
          method: 'POST',
          credentials: 'same-origin',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ token: tok }}),
        }});
        if (!res.ok) {{
          // Fallback: maybe it's a legacy opaque agent bearer token
          state.bearer = tok;
          await loadBoardsAndSnapshot(true);
        }} else {{
          state.bearer = null;
          await loadBoardsAndSnapshot(true);
        }}
      }}
      $('unlock-tok').value = '';
      $('unlock').classList.add('hidden');
      $('shell').classList.remove('hidden');
      connectSse();
    }} catch (err) {{
      state.bearer = null;
      $('unlock-err').textContent = err.message || 'Authentication failed';
      $('unlock-err').classList.remove('hidden');
    }}
  }};

  async function boot() {{
    try {{
      await loadBoardsAndSnapshot(true);
      $('shell').classList.remove('hidden');
      connectSse();
    }} catch {{
      $('unlock').classList.remove('hidden');
      $('unlock-tok').focus();
    }}
  }}
  boot();
}})();
</script>
</body>
</html>"##
    )
}
