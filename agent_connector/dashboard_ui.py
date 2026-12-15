"""Private dashboard shell. The authenticated Python renderer owns the room views."""
from .dashboard_view import icon

HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ClankerNet · Private relay</title>
<style>
:root{--ink:#132e2a;--muted:#57716b;--green:#104d40;--line:#dce6e2;--wash:#f4f8f6;--mint:#e5f3ed;--accent:#178f79;--purple:#8863d3;font:15px/1.48 -apple-system,BlinkMacSystemFont,"Inter","Segoe UI",Arial,sans-serif;color:var(--ink);background:var(--wash)}
*{box-sizing:border-box}body,h1,h2,h3,dl,dd,p,ul{margin:0}body{min-height:100vh}::selection{background:#bdeade}button,select,input,a{font:inherit;color:inherit}button,a,.selector{cursor:pointer;-webkit-tap-highlight-color:transparent}button,a{border:0;text-decoration:none;display:inline-flex;justify-content:center;align-items:center;gap:9px;font-weight:600;background:none;border-radius:11px;padding:0;transition:background .16s,box-shadow .16s,transform .16s;color:var(--green)}
button:active{transform:translateY(1px)}button:hover,a:hover{background:#eff6f3}button:disabled{opacity:.5;cursor:default}button:focus-visible,a:focus-visible,input:focus-visible,.selector:focus-within{outline:3px solid #318572;outline-offset:3px}[hidden]{display:none!important}
.ico{display:inline-block;width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round;flex:none;vertical-align:middle}
header{background:#fff;border-bottom:1px solid var(--line)}.wrap,main{width:min(1216px,91%);margin:auto}.wrap{height:78px;display:grid;grid-template-columns:1fr auto 1fr;align-items:center}
.brand,.tools,nav,.bar,.controls,.heading,.title,.badge,.role,.label,.meta strong,h3,.live{display:flex;align-items:center}
.brand{gap:12px;letter-spacing:-1px;font-weight:740;font-size:21px}.brand svg{width:38px;height:38px;flex-shrink:0}
nav{gap:5px}nav button,.tools button{padding:11px 17px;color:var(--muted);font-size:14px}nav button[aria-current]{color:var(--green);background:var(--mint)}.tools{justify-content:flex-end;gap:12px}.tools button{padding:10px}.tools .ico{width:17px}
.live{font-size:13px;font-weight:600;color:#496962;gap:9px;border-right:1px solid var(--line);padding-right:19px}
i{display:inline-block;border-radius:50%;width:8px;height:8px;background:#1c9a6c;flex:none}.live i{box-shadow:0 0 0 4px #ebf8f2}.offline i,i.amber{background:#cf8a27;box-shadow:none}
main{padding:34px 0 46px}.heading,.bar{justify-content:space-between;gap:16px}.heading{margin:0 0 25px}.heading>div:first-child,.title,h1,h3,.pair>*{min-width:0;overflow-wrap:anywhere}
.selector{position:relative;text-transform:uppercase;display:inline-flex;align-items:center;gap:6px;font-size:11px;color:#4b7065;font-weight:750;letter-spacing:2px}.selector select{position:absolute;inset:0;width:100%;height:100%;cursor:pointer;opacity:0}.selector .ico{width:14px;height:15px;stroke-width:2.2}
h1{font-size:clamp(31px,3.6vw,45px);line-height:1.16;letter-spacing:-.055em;margin:6px 0 0;font-weight:700}h1 span{color:#68817a;font-weight:500}.title{gap:12px}#rename{color:#6a827b;padding:8px;margin-top:8px}#rename:hover{background:#e4eee8}
.controls{gap:10px;flex-wrap:wrap}.heading .controls{flex-shrink:0}
.controls button,dialog button{padding:11px 16px;min-height:44px;font-size:14px;background:white;border:1px solid #ceddd7;box-shadow:0 2px 3px #193c2e06}
.controls button:hover,dialog button:hover{background:#f1faf6;border-color:#90b9ac}
button.primary{background:var(--green);color:white;border-color:var(--green);box-shadow:inset 0 1px 0 #ffffff20,0 2px 4px #062e2212}
button.primary:hover{background:#17604f;border-color:#17604f}button.danger{color:#a13931}.primary .ico{stroke-width:2.5;width:17px}
.stale .diagram{opacity:.62}.stale .meta strong{visibility:hidden}
.card{background:#fff;border:1px solid #d7e3dd;border-radius:21px;box-shadow:0 2px 4px #183f3003,0 6px 14px #183f3003;overflow:hidden}
.flow{position:relative;isolation:isolate;height:257px;background:radial-gradient(ellipse 34% 105% at 19% 39%,#d5f6ec99,transparent),radial-gradient(ellipse 36% 115% at 82% 39%,#e9e1ffba,transparent),linear-gradient(110deg,#f4fcf9,#fff 46%,#faf8ff);border-bottom:1px solid var(--line)}
.flow:before{content:"";position:absolute;inset:0;background:radial-gradient(#47666124 .9px,transparent 1.2px) 50% 50% / 17px 17px;mask-image:linear-gradient(#000a,#000b,transparent 105%)}
.person,.seal{position:absolute;top:calc(40% - 56px);display:flex;align-items:center;flex-direction:column;transform:translateX(-50%);width:33%;--hue:#13b799}.left{left:19%}.right{left:81%;--hue:#9063df}
.person{--size:126px;top:calc(40% - var(--size)/2)}
.person canvas{position:absolute;top:0;z-index:1;pointer-events:none}
.person:has(canvas:not([hidden])) .orb{visibility:hidden}
.orb,.person canvas{display:block;width:var(--size);height:var(--size);filter:drop-shadow(0 8px 12px color-mix(in srgb,var(--hue) 20%,transparent));transition:transform .45s}.person:hover :is(.orb,canvas){transform:translateY(-3px) scale(1.025)}
.person h3{font-size:23px;letter-spacing:-.045em;max-width:95%;margin:10px 0 6px;display:block;white-space:nowrap;text-overflow:ellipsis;overflow:hidden}
.badge,.role{display:inline-flex;gap:7px;line-height:1.35;background:#edf1ef;font-weight:600;font-size:13px;color:#4e665e;padding:6px 12px;border-radius:20px;white-space:nowrap}.badge i{width:7px;height:7px;background:#899e98}.badge.good{background:#dcf5e9;color:#096346}.badge.good i{background:#15966a}
.wave{position:absolute;left:19%;width:62%;top:40%;transform:translateY(-50%);height:126px}.seal{left:50%;top:calc(40% - 34px);width:auto}.seal>div{border-radius:50%;width:68px;height:68px;display:grid;place-items:center;background:white;box-shadow:0 4px 12px #305d5010,0 0 0 7px #ffffff85;border:1px solid #c8dfd7;color:#176d5a}
.seal .ico{width:31px;height:31px;stroke-width:1.5}.seal strong{margin-top:21px;font-size:14px;font-weight:600;color:#527269}
.idle .wave{opacity:.47}.idle .seal>div{color:var(--muted)}.idle :is(.orb,canvas){filter:saturate(.68)}.flow:not(.idle):after{content:"";position:absolute;inset:0;z-index:-1;background:linear-gradient(100deg,transparent 39%,#ffffffa8,transparent 61%);background-size:280% 100%;animation:glow 8s ease-in-out infinite}
@keyframes glow{from{background-position:100% 0}to{background-position:0 0}}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));padding:20px 0}
.grid>div{position:relative;padding:0 clamp(17px,2.25vw,32px);border-left:1px solid var(--line)}.grid>div:first-child{border:0}.label{font-size:14px;font-weight:500;color:var(--muted);line-height:1.4}
.meta strong{font-size:16px;letter-spacing:-.3px;font-weight:600;margin-top:5px;gap:9px;font-variant-numeric:tabular-nums}.metrics{margin-top:19px;padding:23px 0}
.metrics b{display:block;margin-top:7px;line-height:1;font-size:34px;letter-spacing:-.05em;font-weight:650;font-variant-numeric:tabular-nums}
.tile{display:inline-flex;align-items:center;justify-content:center;border-radius:12px;width:39px;height:39px;background:#ebf7f1;color:#1b866b;flex-shrink:0}.metrics .tile{position:absolute;right:10%;top:50%;transform:translateY(-50%)}.tile.accepted{background:#f1edfe;color:#8062c1}.tile.acked{background:#edf4fc;color:#4374b5}.tile.failed{background:#f4f5f4;color:#697b76}
.section-title{margin:29px 1px 15px}h2,h3{letter-spacing:-.04em;line-height:1.25;font-size:21px}h3{gap:11px;font-size:19px}.link{padding:8px 1px;font-size:14px;gap:6px;color:#176956}.link:hover{text-decoration:underline;background:none}.link .ico{width:17px}
.pair{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}.detail{padding:24px 26px}.detail h3 i{width:12px;height:12px;background:#2dac92}.side1 h3 i{background:#9675dc}.role{font-size:12px;padding:5px 11px}dl{margin-top:15px;font-size:14px}dl>div{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid #ecf0ee}dl>div:last-child{border:0;padding-bottom:0}dt,p,li{color:var(--muted)}dd{font-weight:600;text-align:right}
p{margin-top:12px;overflow-wrap:anywhere}.detail .controls,.note,ul{margin-top:21px}code{display:block;font-size:13px;overflow-wrap:anywhere;margin-top:16px;color:var(--muted)}ul{padding:0}li{border-top:1px solid var(--line);display:flex;gap:13px;align-items:center;padding:15px 0}li div{overflow-wrap:anywhere}li b{color:var(--ink)}li time{margin-left:auto;white-space:nowrap;font-size:13px}.blank{text-align:center;margin:34px auto 42px;max-width:510px;padding:0 22px}
.review,.advice{display:flex;align-items:center;gap:8px;background:#fff7e8;color:#835017;border-radius:12px;padding:11px 14px;font-size:14px;line-height:1.42;margin-top:17px;width:100%;text-align:left}
.review:hover{background:#ffefd4}.review .ico{width:17px;height:17px}.review .ico:last-child{margin-left:auto}
.advice{display:block;padding:15px 16px}.advice p{margin-top:4px;color:#704b22}
[data-page="access"] article{scroll-margin-block:20px}
[data-page="access"] article:focus{outline:3px solid #318572;outline-offset:3px}
dialog{border:1px solid var(--line);max-width:min(520px,94vw);padding:26px;border-radius:22px;color:var(--ink);box-shadow:0 18px 110px #102f2940}dialog::backdrop{background:#13393153;backdrop-filter:blur(5px)}dialog .controls{justify-content:flex-end;margin-top:24px}dialog label{display:block;font-size:14px;margin:16px 0 6px}input{width:100%;border:1px solid #c8dad2;border-radius:10px;padding:11px}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:50vh;overflow:auto;font:14px/1.55 system-ui;margin-top:18px;background:var(--wash);padding:15px;border-radius:12px}
#toast{position:fixed;bottom:22px;left:50%;transform:translateX(-50%);border-radius:13px;background:#143e35;color:white;max-width:94vw;width:max-content;font-size:14px;padding:13px 20px;box-shadow:0 8px 36px #0f332631;z-index:3}#toast:empty{display:none}
@media(max-width:1000px){.metrics .tile{height:28px;width:28px;border-radius:9px;top:74%;right:15px}.metrics .ico{width:16px}.wrap,main{width:94%}.pair{gap:12px}.detail{padding:20px}.controls button{padding:10px 12px}.live{font-size:0;gap:0}.brand{font-size:19px}nav button{padding:10px 13px}}
@media(max-width:760px){.wrap{height:auto;grid-template-columns:1fr auto;gap:10px;padding:14px 0 10px}.tools{grid-area:1/2}.tools button{padding:6px}.live{font-size:12px;gap:8px;padding-right:13px}nav{grid-column:1/-1}nav button{flex:1;padding:9px 0}
main,.wrap{width:92%}main{padding-top:21px}.heading{align-items:start;flex-direction:column;margin-bottom:15px;gap:14px}.heading .controls{width:100%;flex-wrap:nowrap}.heading button[data-command]{flex:1;padding:10px 4px;font-size:13px;gap:6px}.grid{grid-template-columns:1fr 1fr;padding:0}.grid>div{padding:14px 16px}.grid>div:nth-child(odd){border-left:0}.grid>div:nth-child(n+3){border-top:1px solid var(--line)}.metrics{margin-top:14px}.metrics .tile{top:65%;width:27px;height:27px}.metrics b{font-size:27px}.label{font-size:13px}.meta strong{font-size:14px}.flow{height:208px}.person{--size:clamp(78px,23vw,104px);top:calc(39% - var(--size)/2);width:38%}.person h3{font-size:18px;margin-top:7px}.left{left:20%}.right{left:80%}.seal{top:calc(39% - 22px)}.seal>div{width:44px;height:44px;box-shadow:0 0 0 4px #ffffffa0}.seal .ico{width:22px}.seal strong{font-size:12px;margin-top:12px}.badge{font-size:11px;gap:5px;padding:5px 8px}.wave{height:76px;top:39%}.pair{grid-template-columns:1fr}.card{border-radius:17px}.section-title{margin:22px 0 12px;gap:6px}.section-title h2{font-size:17px}.link{font-size:12px}.detail{padding:18px}.detail .bar{gap:8px}.detail h3{font-size:17px}li{display:grid;grid-template-columns:auto 1fr;gap:5px 12px}li time{grid-column:2;margin:0}.role{font-size:11px}dl{font-size:13px}}
@media(max-width:375px){.tools{gap:4px}.brand svg{width:31px;height:31px}.brand{font-size:17px;gap:7px}.grid>div{padding:12px}.heading .controls{gap:5px}.heading .ico{display:none}.badge{font-size:10px}.section-title h2{font-size:16px}.link{gap:3px}.metrics .tile{right:10px}.live{font-size:0;gap:0}.person h3{font-size:16px}.meta strong{font-size:13px}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
</style></head>
<body><header><div class="wrap">
<div class="brand"><svg viewBox="0 0 40 40" aria-hidden="true"><rect width="40" height="40" rx="12" fill="#104d40"/><g transform="rotate(-38 20 20)" fill="none" stroke-width="2.5"><rect x="5.5" y="13.5" width="18" height="13" rx="6.5" stroke="#8bdfc3"/><rect x="16.5" y="13.5" width="18" height="13" rx="6.5" stroke="white"/></g></svg>ClankerNet</div>
<nav aria-label="Room"><button data-go="overview" aria-current="page">Overview</button><button data-go="activity">Activity</button><button data-go="access">Access</button></nav>
<div class="tools"><span class="live offline"><i></i><span id="state">Connecting</span></span><button id="new" title="Create room" aria-label="Create room">""" + icon('plus') + """</button><button id="lock">""" + icon('lock') + """ Lock</button></div>
</div></header>
<main id="content"><div class="card blank"><h2>Opening your relay…</h2></div></main>
<dialog aria-labelledby="heading"><h2 id="heading"></h2><p id="hint"></p><pre hidden></pre><div id="fields" hidden><label for="a">Host name</label><input maxlength="26" id="a" autocomplete="off"><label for="b">Guest name</label><input maxlength="26" id="b" autocomplete="off"></div><div class="controls"><button id="cancel">Cancel</button><button class="primary" id="confirm">Confirm</button></div></dialog>
<div role="status" id="toast"></div><script src="/app.js"></script></body></html>"""

JS = r"""
"use strict";
const $=s=>document.querySelector(s), all=s=>document.querySelectorAll(s);
let token=location.hash.slice(1), room="", page="overview", closing=false, busy=false,
    pending=false, started=0, expiry, toastTimer, currentDialog, ready=false;
history.replaceState(null,"",location.pathname);
const headers=()=>({"Content-Type":"application/json","X-Panel":token});
let mountOrbs;
const view=$("#content"), dialog=$("dialog");
const timeFormat=new Intl.DateTimeFormat(undefined,{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"});
function notice(msg){
    clearTimeout(toastTimer); $("#toast").textContent=msg;
    toastTimer=setTimeout(()=>$("#toast").textContent="",4400);
}
function show(name){
    page=room?name:"overview";
    all("[data-page]").forEach(n=>n.hidden=n.dataset.page!==page);
    all("nav button").forEach(n=>{
        if(n.dataset.go===page)n.setAttribute("aria-current","page");
        else n.removeAttribute("aria-current");
        n.disabled=!room;
    });
}
function modal(cmd,title,hint,label,proof=""){
    currentDialog=cmd;
    $("#heading").textContent=title;
    $("#hint").textContent=hint;
    $("pre").hidden=!proof; $("pre").textContent=proof;
    $("#fields").hidden=cmd!=="rename";
    if(cmd==="rename"){
        $("#a").value=$(".left h3").textContent;
        $("#b").value=$(".right h3").textContent;
    }
    $("#confirm").textContent=label;
    $("#cancel").textContent=proof?"Close":"Cancel";
    if(!dialog.open)dialog.showModal();
}
function tick(){
    const clock=$("[data-age]");
    if(clock){
        const age=Math.floor((Date.now()-started)/1000),days=Math.floor(age/86400);
        clock.textContent=days?days+"d "+Math.floor(age/3600)%24+"h":
          age>=3600?Math.floor(age/3600)+"h "+Math.floor(age/60)%60+"m":
          age>=60?Math.floor(age/60)+"m "+age%60+"s":age+"s";
    }
    if(!closing)setTimeout(tick,1000);
}
function seal(){
    if(closing)return;
    closing=true; token=""; clearTimeout(expiry);
    dialog.close(); dialog.remove(); $("header").remove(); $("#toast").remove();
    view.innerHTML='<section class="card detail"><h2>Dashboard locked</h2><p>Reopen the dashboard from the host console or restart the private launcher. Your relay continues running.</p></section>';
    mountOrbs?.("");
}
function live(value){
    if(closing)return;
    view.classList.toggle("stale",value!=="Live");
    $("#state").textContent=value;
    $(".live").classList.toggle("offline",value!=="Live");
}
async function action(command="status",target=room,names=null){
    if(closing)return;
    if(busy){
        if(command==="status" && target===room) pending=true;
        else notice("Wait for the current action to finish.");
        return;
    }
    busy=true;
    try{
        const response=await fetch("/action",{method:"POST",headers:headers(),redirect:"error",cache:"no-store",
            body:JSON.stringify({command,room:target,names})});
        if(closing)return;
        if(response.status===403){seal();return;}
        const data=await response.json();
        if(closing)return;
        if(!response.ok){
            if(command==="status")live("Offline");
            notice(data.notice||"Check the relay connection.");
            return;
        }
        if(data.locked){seal();return;}
        if(!data.html)throw Error();
        const old=room; room=data.room;
        const focus=document.activeElement;
        const cmd=focus.dataset.command;
        const id=focus.id;
        // Only markup produced by the local renderer is accepted, never MCP content.
        view.innerHTML=data.html;
        mountOrbs?.(room);
        view.querySelectorAll("time").forEach(t=>{
            const when=new Date(1000*Number(t.dataset.when));
            t.textContent=timeFormat.format(when); t.dateTime=when.toISOString(); t.title=when.toLocaleString();
        });
        const clock=$("[data-age]");
        if(clock)started=Date.now()-Number(clock.dataset.age)*1000;
        show(command==="room"?"access":old===room?page:"overview");
        if(!dialog.open&&command==="status"&&old===room&&focus!==document.body){
            if(focus.dataset.owner)view.querySelector('[data-owner="'+CSS.escape(focus.dataset.owner)+'"]')?.focus({preventScroll:true});
            else if(cmd)view.querySelector('[data-command="'+CSS.escape(cmd)+'"]')?.focus({preventScroll:true});
            else if(id)document.getElementById(id)?.focus({preventScroll:true});
        }
        if(command==="test")modal("test","Connection diagnostic","No message was sent. Check each recipient’s platform history for automatic activation.","Check again",data.proof);
        if(command==="room")notice("Room created. Copy each invitation separately.");
        else if(data.notice)notice(data.notice);
        clearTimeout(expiry);
        if(data.next)expiry=setTimeout(()=>action(),Math.ceil(data.next*1000)+100);
        ready=true;
    }catch{
        if(!closing){
            live("Offline");
            notice("Connection interrupted. Check status before repeating an action.");
            if(!ready)view.innerHTML='<div class="card detail"><h2>Cannot reach the relay</h2><p>Reopen the panel with the current host launcher.</p></div>';
        }
    }finally{
        busy=false;
        if(pending&&!closing){pending=false;action();}
    }
}
document.addEventListener("click",e=>{
    const b=e.target.closest("button");
    if(!b||closing)return;
    if(b.dataset.go){
        show(b.dataset.go);
        if(b.dataset.owner){
            const card=document.getElementById("owner"+b.dataset.owner);
            card.focus({preventScroll:true});
            card.scrollIntoView({block:"nearest"});
        }else window.scrollTo(0,0);
        return;
    }
    if(b.id==="cancel"){dialog.close();return;}
    if(b.id==="confirm"){
        const pair=currentDialog==="rename"?[$("#a").value.trim(),$("#b").value.trim()]:null;
        dialog.close(); action(currentDialog,room,pair); return;
    }
    const cmd=b.dataset.command||(b.id==="new"?"room":b.id);
    if(cmd==="lock"){
        const request=fetch("/action",{method:"POST",headers:headers(),redirect:"error",
            body:JSON.stringify({command:"lock"}),keepalive:true});
        seal();
        request.then(r=>{if(!r.ok)throw Error();}).catch(()=>{
            view.querySelector("p").textContent="Local view cleared. Close the launcher to invalidate the disconnected session.";
        });
        return;
    }
    if(!ready)return;
    if(cmd==="rename"){modal(cmd,"Name your agents","These private labels do not change identities or permissions.","Save names");return;}
    if(cmd==="room"&&room){modal(cmd,"Create a separate room?","Two new identities and one-use invitations will be issued. Existing rooms stay connected.","Create room");return;}
    if(cmd==="pause"){modal(cmd,"Pause this room?","New sends will be rejected. Queued events will wait. In-flight deliveries may finish. Reading and acknowledgment stay available.","Pause relay");return;}
    if(cmd==="resume"){modal(cmd,"Resume this room?","New sends will be allowed and queued deliveries can resume.","Resume relay");return;}
    if(cmd.startsWith("rekey ") && b.textContent.trim()==="Issue key"){
        const who=cmd.endsWith("host")?"host":"guest";
        modal(cmd,"Issue a "+who+" key?","Copy the one-use invitation within ten minutes. Only the intended owner should see it.","Issue key");
        return;
    }
    if(/^(revoke|rekey) /.test(cmd)){
        const revoke=cmd.startsWith("revoke");
        const who=cmd.endsWith("host")?"host":"guest";
        modal(cmd,revoke?"Revoke "+who+" access?":"Replace the "+who+" key?",
              revoke?"This cancels pending sign-in and invalidates all access and subscriptions for this role. Stored messages remain.":"This cancels the previous invitation. Copy the new one within ten minutes.",
              revoke?"Revoke access":"Replace key");return;
    }
    if(cmd)action(cmd);
});
document.addEventListener("change",e=>{
    if(e.target.id!=="rooms")return;
    const target=e.target.value;
    // The current controls still belong to the old room until status succeeds.
    e.target.value=room;
    action("status",target);
});
async function listen(){
    let backoff=800;
    while(!closing){
        try{
            const response=await fetch("/events",{method:"POST",headers:headers(),cache:"no-store",redirect:"error"});
            if(response.status===403){seal();return;}
            if(!response.ok)throw Error();
            const reader=response.body.pipeThrough(new TextDecoderStream()).getReader();
            let buffer="";
            while(!closing){
                const {done,value}=await reader.read();
                if(done)break;
                buffer+=value;
                const frames=buffer.split("\n\n"); buffer=frames.pop();
                for(const frame of frames){
                    if(/^data: \d+$/.test(frame)){live("Live"); backoff=800;action();}
                }
            }
        }catch{}
        if(closing)return;
        live("Reconnecting");
        await new Promise(resolve=>setTimeout(resolve,backoff));
        backoff=Math.min(15000,backoff*2);
    }
}
if(token){
    tick();listen();
    import("/orbs.js").then(module=>{
        mountOrbs=module.mount;
        if(!closing&&ready)mountOrbs(room);
    }).catch(()=>{}); // A static SVG is always available.
}else seal();
"""
