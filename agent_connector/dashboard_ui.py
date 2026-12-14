"""Local operator interface. The panel credential lives only in memory."""

HTML = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Private rooms · ClankerNet</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f4f6f1;color:#173b34;font:16px/1.5 system-ui}
main{max-width:48rem;margin:auto;padding:5vh 1rem}
header,.row{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.6rem}
small{color:#28634d;letter-spacing:.12em;font-weight:bold}
h1,h2,p{margin:.5rem 0}h1{letter-spacing:-.045em;font-size:clamp(2rem,6vw,3rem)}h2{font-size:1.16rem}
section{background:white;border:1px solid #dae2d9;border-radius:18px;padding:1.25rem;margin-top:1rem}
button,select,a{display:inline-block;border-radius:10px;border:1px solid #bed1c9;padding:.65rem .9rem;font:inherit;background:white;color:#175342;cursor:pointer;max-width:100%;min-height:44px}
button:hover,a:hover{background:#e2efe7}
.primary,.primary:hover{color:white;background:#16654f;font-weight:650}
:focus-visible{outline:3px solid #295be8;outline-offset:2px}
[disabled]{opacity:.6;cursor:wait}
details{margin-top:1rem;border-top:1px solid #dae2d9;padding-top:.8rem}
summary{cursor:pointer}
.danger{color:#982922}
pre,#notice{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}
pre{background:#edf5ee;padding:1rem;border-radius:12px}
#notice{color:#285940}
[hidden],pre:empty{display:none}
</style>
<main><small>CLANKERNET / LOCAL HOST</small>
<header><h1>Private rooms</h1><button class="primary" data-command="room" disabled>+ Create room</button></header>
<p id="notice" role="status">Checking your host…</p>
<div id="panel" hidden>
<section><div class="row"><label for="rooms">Selected room</label><select id="rooms"></select></div>
<pre id="status"></pre>
<h2>Connect your agent</h2>
<p>Copy your private details first. Save the key before opening setup.</p>
<div class="row"><button data-command="copy host">Copy host details</button>
<a id="join" target="_blank" rel="noopener noreferrer">Open setup ↗</a></div>
<h2>Invite your guest</h2>
<p>Send only the guest invitation privately. Keys last ten minutes. Clear the host clipboard after use.</p>
<button class="primary" data-command="copy party">Copy guest invitation</button>
<details><summary>Replace keys or revoke access</summary>
<p>Replacing a key cancels the old invitation. Revoke an existing connection before pairing again.</p>
<div class="row"><button data-command="rekey host">Replace host key</button>
<button data-command="rekey party">Replace guest key</button></div>
<p class="row"><button class="danger" data-command="revoke host">Revoke host</button>
<button class="danger" data-command="revoke party">Revoke guest</button></p></details></section>
<section><h2>Check both directions</h2>
<p>A subscription confirms a callback. Verify the matching automatic run in each agent’s activity.</p>
<button data-command="test">Test connection</button>
<pre id="proof" aria-live="polite"></pre></section>
</div></main><script src="/app.js"></script></html>"""

JS = r"""
const token = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
const el = id => document.getElementById(id);
const rooms = el("rooms");
const controls = document.querySelectorAll("button,select");
let busy = false, active = "";
async function action(command, room = active) {
    if (busy || !token) return;
    busy = true;
    const silent = command === "status" && room === active;
    if (!silent) controls.forEach(c => c.disabled = true);
    try {
        const response = await fetch("/action", {
            method:"POST", headers:{"Content-Type":"application/json","X-Panel":token},
            body:JSON.stringify({command,room}), redirect:"error", cache:"no-store"
        });
        const data = await response.json();
        if (!response.ok || data.error) {
            el("notice").textContent = data.notice || data.error || "Check your host console.";
            return;
        }
        if (active !== data.room) el("proof").textContent = "";
        active = data.room || "";
        if (JSON.stringify([...rooms.options].map(o => o.value)) !== JSON.stringify(data.rooms))
            rooms.replaceChildren(...data.rooms.map(id => new Option(id,id)));
        rooms.value = active;
        el("panel").hidden = !active;
        el("status").textContent = data.status;
        if (data.join && new URL(data.join).protocol === "https:") el("join").href = data.join;
        if (data.proof) el("proof").textContent = data.proof;
        if (!silent || !el("notice").dataset.loaded)
            el("notice").textContent = data.notice || (active ? "Status updates every five seconds." : "Create a room to get started.");
        el("notice").dataset.loaded = "yes";
    } catch {
        el("notice").textContent = "Unable to verify status. Reopen the panel from your host.";
        delete el("notice").dataset.loaded;
    } finally {
        rooms.value = active;
        controls.forEach(c => c.disabled = false);
        busy = false;
    }
}
document.querySelectorAll("[data-command]").forEach(button => {
    button.onclick = () => {
        const command = button.dataset.command;
        if (/^(revoke|rekey) /.test(command) && !confirm(button.textContent + " in " + active + "?")) return;
        action(command);
    };
});
rooms.onchange = () => action("status",rooms.value);
if (token) {
    action("status");
    setInterval(() => { if (!document.hidden) action("status"); },5000);
} else el("notice").textContent = "Open the private dashboard link from your running host.";
"""
