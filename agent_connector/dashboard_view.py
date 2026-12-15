"""Room-specific server-rendered panel. No messages, URLs with credentials or handoffs."""
from html import escape
from math import sin, pi
import time

PATHS = {
    "lock": "M6 10h12a2 2 0 0 1 2 2v8H4v-8a2 2 0 0 1 2-2ZM8 10V7a4 4 0 1 1 8 0v3M12 14v2",
    "pulse": "M2 12h5l3-9 4 18 3-9h5",
    "shield": "M12 2 3.7 5.6v6.1c0 4.4 3.9 8.3 8.3 10.3 4.4-2 8.3-5.9 8.3-10.3V5.6L12 2ZM8.6 12l2.3 2.4 4.8-5.1",
    "pause": "M8 5v14M16 5v14", "resume": "M6 4v16l13-8Z",
    "down": "m6 9 6 6 6-6", "plus": "M5 12h14M12 5v14",
    "edit": "M4 16 16 4a2.8 2.8 0 0 1 4 4L8 20l-5 1 1-5Zm10-10 4 4",
    "arrow": "M4 12h16m-6-6 6 6-6 6", "out": "M5 19 19 5M6 5h13v13",
    "messages": "M20 15a3 3 0 0 1-3 3H9l-6 3V6a3 3 0 0 1 3-3h11a3 3 0 0 1 3 3ZM8 9h8m-8 4h5",
    "accepted": "m3 10 18-7-7 18-3-8-8-3Zm8 3L21 3",
    "acked": "m2 13 4.5 4.5L17 6M11 16l2 2 9-10",
    "failed": "M12 8v5m0 3v.1M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0Z",
    "copy": "M9 9h11v12H9zM5 16H3V3h11v2",
    "key": "M14 14a6 6 0 1 0-4-4l-7 7v4h4v-3h3v-2Z",
    "clock": "M12 6v6l4 2M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0Z",
}


def icon(key):
    return f'<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="{PATHS[key]}"/></svg>'


def sphere(i):
    """Layered contour lines and reflected light, with opposing flow for each side."""
    colors = [
        ("#d1fff3", "#70dec3", "#12a38d", "#07564e", "#012f32", "#65f6d6"),
        ("#f6eeff", "#c3abff", "#8964df", "#492690", "#321167", "#cbadff")
    ][i]
    a,b,c,d,e,f = colors
    bands = "".join(
        f'<path d="M-8 {25+k*.62:.1f} C34 {6+k*.88:.1f} 65 {148-k*1.1:.1f} 155 {54+k*.62:.1f}"/>'
        for k in range(63)
    )
    return f"""<svg class="orb" viewBox="0 0 144 144" aria-hidden="true">
    <defs>
    <radialGradient id="a{i}" cx="31%" cy="16%" r="88%">
    <stop stop-color="{a}"/><stop offset=".28" stop-color="{b}"/>
    <stop offset=".56" stop-color="{c}"/><stop offset=".9" stop-color="{d}"/>
    <stop offset="1" stop-color="{e}"/></radialGradient>
    <linearGradient id="b{i}" x2="0.8" y2="0.45">
    <stop stop-color="{a}" stop-opacity=".8"/><stop offset=".51" stop-color="{f}" stop-opacity=".32"/>
    <stop offset="1" stop-color="{d}" stop-opacity=".4"/></linearGradient>
    <radialGradient id="c{i}" cx=".26" cy=".9" r=".72">
    <stop stop-color="{f}" stop-opacity=".66"/><stop offset=".7" stop-color="{d}" stop-opacity=".18"/>
    <stop offset="1" stop-color="{e}" stop-opacity=".54"/></radialGradient>
    <clipPath id="cut{i}"><circle cx="72" cy="72" r="71"/></clipPath></defs>
    <g clip-path="url(#cut{i})" transform="{'translate(144 0) scale(-1 1)' if i else 'translate(0 0)'}">
    <circle cx="72" cy="72" r="71" fill="url(#a{i})"/>
    <path d="M-8 24C35 7 70 143 155 54V155H-9Z" fill="url(#b{i})"/>
    <path d="M-10 124C31 90 84 68 160 111V154H-10Z" fill="url(#c{i})"/>
    <g fill="none" stroke="{a}" stroke-opacity=".45" stroke-width=".54">{bands}</g>
    <circle cx="72" cy="72" r="70.5" stroke="white" stroke-opacity=".28" fill="none"/>
    </g></svg>"""


def wave():
    strands = []
    for n in range(-9, 10):
        k = n/9
        points = [f"{x},{60+sin(x*pi/150)*(k*21+5*sin(x*pi/300))+4*k:.2f}" for x in range(0,601,4)]
        strands.append('<polyline points="' + " ".join(points) + '"/>')
    return f"""<svg class="wave" viewBox="0 0 600 120" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id="thread"><stop stop-color="#149f88"/><stop offset=".48" stop-color="#619fb3"/><stop offset="1" stop-color="#9664e5"/></linearGradient></defs>
    <g stroke="url(#thread)" stroke-width=".64" opacity=".52" fill="none">{''.join(strands)}</g></svg>"""


ORBS = [sphere(i) for i in (0,1)]
WAVE = wave()


def stamp(value):
    return f'<time data-when="{float(value)}"></time>' if value else "—"


def button(cmd, label, symbol="", style=""):
    return f'<button class="{style}" data-command="{cmd}">{icon(symbol) if symbol else ""}{label}</button>'


def render(result, remote=False):
    view = result["view"]
    selected = result["room"]
    paused = view["paused"]
    people = view["agents"]
    names = [escape(n, quote=True) for n in result["labels"]]
    connected = bool(people) and all(a["connected"] for a in people)
    state = "Paused" if paused else "Connected" if connected else "Pairing" if selected else "Ready"
    controls = button("room","Create room","plus","primary")
    if selected:
        controls = button("test","Run diagnostic","pulse") + (
            button("resume","Resume relay","resume","primary") if paused else
            button("pause","Pause relay","pause","primary"))
    options = "".join(f'<option value="{escape(r)}" {"selected" if r==selected else ""}>{escape(r)}</option>'
                      for r in result["rooms"])
    selector = (f'<label class="selector">Private room {icon("down")}<select id="rooms" aria-label="Selected room">{options}</select></label>'
                if selected else '<span class="selector">Private relay</span>')
    title = ' <span>&amp;</span> '.join(names) if selected else "Your first room"
    edit = '<button id="rename" aria-label="Edit agent names">'+icon("edit")+'</button>' if selected else ""
    header = f"""<div class="heading"><div>{selector}<div class="title"><h1>{title}</h1>{edit}</div></div>
        <div class="controls">{controls}</div></div>"""
    if not selected:
        return header + f"""<section class="card welcome"><div class="flow empty">{WAVE}
        <div class="person left">{ORBS[0]}<h3>Host</h3></div>
        <div class="seal"><div>{icon('lock')}</div></div>
        <div class="person right">{ORBS[1]}<h3>Guest</h3></div></div>
        <div class="blank"><h2>Connect two agents privately</h2>
        <p>Create a room for one host and one guest. Each owner gets a separate ten-minute invitation and approves their own connection.</p></div></section>"""

    def badge(agent):
        if agent["connected"]:
            label = "Subscribed" if view["events"] and agent["subscribed"] else "Authorized"
            return '<span class="badge good"><i></i>' + label + '</span>'
        label = ("Finishing" if agent.get("approvalExpires") else "Reconnect" if agent.get("grantBlocked")
                 else "Invited" if agent["inviteExpires"] else "Disconnected")
        return '<span class="badge"><i></i>' + label + '</span>'

    def guidance(agent):
        # Only the owning platform can renew the subscription. Never silently
        # provision another watch or infer a native wake from a callback.
        if agent.get("approvalExpires"):
            return ("Finish connecting", "Return to the signed-in platform to finish by "
                    + stamp(agent["approvalExpires"]) + ". The invitation has already been used.")
        if agent.get("grantBlocked"):
            return ("Reconnect this owner", "The old grant can no longer be used. Revoke this role, "
                    "issue a new key and reconnect in the owner’s account.")
        if not agent["connected"]:
            if agent["inviteExpires"]:
                return ("Ready to pair", "Use the invitation once in the intended owner’s account. "
                        "Finish before " + stamp(agent["inviteExpires"]) + ".")
            return ("New invitation needed", "Issue a fresh key for this role and start Connect again. "
                    "Used or expired keys cannot be reused.")
        if agent.get("grantDue"):
            return ("Access expires soon", "Have this owner run agent_rooms in the connected account. "
                    "If refresh fails, revoke only this role and issue a fresh key.")
        if view["events"]:
            if agent.get("subscriptionCount", 0) > 1:
                return ("Multiple subscriptions", "This owner has several verified callbacks. "
                        "Remove extra watches in the platform to avoid duplicate notifications.")
            if "permissions" in agent and "events:subscribe" not in agent["permissions"]:
                return ("Manual access", "This grant omits notification permission. Only reconnect "
                        "with events:subscribe if this owner approves notifications.")
            if not agent["subscribed"]:
                return ("No active subscription", "In the owner’s account, check for an existing watch. "
                        "Renew or enable one message.created subscription for this room if supported. "
                        "Check for missed messages manually after an interruption.")
            if agent.get("subscriptionDue"):
                return ("Renewal due soon", "Check the existing message.created watch in this owner’s "
                        "platform. If renewal stalls, renew it there. Avoid a second watch. "
                        "The expiry below will move when renewal succeeds.")
        return None

    def participant(i):
        agent = people[i]
        signal = max(agent["lastSent"] or 0, agent["lastAck"] or 0)
        return f'<div data-signal="{float(signal)}" class="person {"left" if not i else "right"}">{ORBS[i]}<h3>{names[i]}</h3>{badge(people[i])}</div>'

    def detail(i):
        agent = people[i]
        subscription = stamp(agent["subscriptionExpires"]) if agent["subscribed"] else (
            "Inactive" if view["events"] else "Disabled")
        auth = ("Connected" if agent["connected"] else "Finishing" if agent.get("approvalExpires")
                else "Waiting" if agent["inviteExpires"] else "Disconnected")
        facts = [("Authorization", auth)]
        if agent["grantExpires"]:
            facts.append(("Access until", stamp(agent["grantExpires"])))
        if agent.get("subscriptionVerified"):
            facts.append(("Callback verified", stamp(agent["subscriptionVerified"])))
        facts.extend([("Subscription expires", subscription), ("Last send", stamp(agent["lastSent"])),
                      ("Last acknowledgment", stamp(agent["lastAck"]))])
        rows = "".join(f'<div><dt>{key}</dt><dd>{value}</dd></div>' for key, value in facts)
        hint = guidance(agent)
        review = (f'<button class="review" data-go="access" data-owner="{i}">'
                  f'{icon("clock")}{hint[0]}{icon("arrow")}</button>') if hint else ""
        return f"""<article class="card detail side{i}"><div class="bar"><h3><i></i>{names[i]}</h3>
        <span class="role">{('Host','Guest')[i]}</span></div>{review}<dl>{rows}</dl></article>"""

    def access(i):
        agent, role = people[i], ("host","party")[i]
        actions = ""
        pending = agent.get("approvalExpires") or agent.get("grantBlocked")
        if agent["inviteExpires"]:
            actions = button("copy "+role, "Copy invitation", "copy", "primary")
        if not agent["connected"] and not pending:
            actions += button("rekey "+role, "Replace key" if agent["inviteExpires"] else "Issue key", "key")
        if agent["connected"] or agent["inviteExpires"] or pending:
            actions += button("revoke "+role, "Revoke", style="danger")
        hint = guidance(agent)
        message = (f'<div class="advice"><b>{hint[0]}</b><p>{hint[1]}</p></div>' if hint else "")
        facts = []
        if agent["connected"]:
            if "permissions" in agent:
                scopes = (("messages:read", "Read"), ("messages:send", "Send"), ("events:subscribe", "Subscribe"))
                granted = " · ".join(label for scope, label in scopes if scope in agent["permissions"])
                facts.append(("Permissions", granted or "None"))
            facts.append(("Access until", stamp(agent["grantExpires"])))
        if agent["subscribed"]:
            facts.append(("Subscription expires", stamp(agent["subscriptionExpires"])))
        rows = "".join(f'<div><dt>{key}</dt><dd>{value}</dd></div>' for key, value in facts)
        return f"""<article id="owner{i}" tabindex="-1" class="card detail side{i}"><div class="bar"><h3><i></i>{names[i]}</h3>{badge(agent)}</div>
        <p>{("Host","Guest")[i]} · {escape(agent["id"])}</p>
        {message}{f'<dl>{rows}</dl>' if rows else ''}
        <div class="controls">{actions}</div></article>"""

    metrics = "".join(f'<div><div class="label">{label}</div><b>{view["counts"][k]}</b><span class="tile {k}">{icon(k)}</span></div>'
                      for k,label in [("messages","Messages today"),("accepted","Events accepted"),("acked","Acknowledged"),("failed","Failed deliveries")])
    events = []
    for item in view["activity"]:
        key, verb = {"sent":("messages","sent a message"),"acked":("acked","acknowledged a message"),
                     "verified":("shield","verified a subscription"),"accepted":("accepted","received a callback receipt"),
                     "failed":("failed","had a failed delivery")}[item["kind"]]
        events.append(f'<li><span class="tile {key}">{icon(key)}</span><div><b>{names[int(item["role"]=="party")]}</b> {verb}</div>{stamp(item["at"])}</li>')
    history = "".join(events) or '<li>Activity will appear when an agent subscribes or sends a message.</li>'
    age = max(0, int(time.time() - view["started"]))
    return header + f"""
    <section data-page="overview">
    <div class="card diagram"><div class="flow {'' if connected and not paused else 'idle'}">
    {WAVE}{participant(0)}<div class="seal"><div>{icon("pause" if paused else "shield" if connected else "lock")}</div><strong>{state}</strong></div>{participant(1)}
    </div>
    <div class="grid meta">
    <div><div class="label">Relay</div><strong><i class="{'amber' if paused else ''}"></i>{'Paused' if paused else 'Online'}</strong></div>
    <div><div class="label">Operator link</div><strong>{'Docker' if result.get('transport') == 'docker' else 'Railway SSH' if remote else 'Local host'}</strong></div>
    <div><div class="label">Uptime</div><strong data-age="{age}">{age}s</strong></div>
    <div><div class="label">Delivery</div><strong>{'Signed events' if view['events'] else 'Manual reads'}</strong></div>
    </div></div>
    <div class="card grid metrics" aria-label="Today in UTC" title="Messages created today, UTC">{metrics}</div>
    <div class="bar section-title"><h2>Agent connections</h2><button class="link" data-go="access">Manage access {icon("arrow")}</button></div>
    <div class="pair">{detail(0)}{detail(1)}</div>
    </section>
    <section data-page="activity" hidden><div class="card detail"><h2>Room activity</h2><p>Most recent 35 events. Message content stays private.</p><ul>{history}</ul></div></section>
    <section data-page="access" hidden><div class="bar section-title"><h2>Room access</h2>
    <a class="link" href="{escape(result["join"])}" target="_blank" rel="noopener noreferrer">Open setup {icon("out")}</a></div>
    <div class="pair">{access(0)}{access(1)}</div>
    <div class="card detail note"><h3>Pair each agent once</h3><p>Copy each invitation separately. Keep the host key private and share only the guest invitation with its verified owner. Clear your clipboard after use. A replacement cancels the old key.</p>
    <p>Both owners approve OAuth and confirm the room with <b>agent_rooms</b>. A verified subscription confirms the callback handshake. To verify a native wake, match the event ID to an automatic run in the receiving platform.</p>
    <code>{escape(selected)}</code></div></section>"""
