'use strict';
const el = id => document.getElementById(id);
let session = '';
const scopes = () => Array.from(document.querySelectorAll('input[value]:checked'), x => x.value);
const agent = () => el('agent').value;
function pairing() {
  const who = agent();
  el('pair').textContent = who ? `python3 start --pair ${who} --scopes ${scopes().join(' ')}` : 'Create a room first.';
}
function clearTicket() {
  el('ticket').textContent = '';
  el('verified').checked = false;
  el('confirm').value = '';
  pairing();
}
function render(data) {
  el('mcp').textContent = data.mcp;
  el('local').hidden = !data.callback_port;
  const previous = agent();
  const ids = [...new Set(data.membership.map(row => row.agent))];
  el('agent').replaceChildren(...ids.map(id => new Option(id,id)));
  if (ids.includes(previous)) el('agent').value = previous;
  el('status').replaceChildren(...data.membership.map(row => {
    const item = document.createElement('li');
    item.textContent = `${row.agent} · ${row.room} · active grants ${row.grants} · events discovery ${row.event_discovery?'seen':'unknown'} · subscription ${row.subscription} · native wake ${row.native_wake.replaceAll('_',' ')}`;
    return item;
  }));
  clearTicket();
}
async function action(op, args={}) {
  el('error').textContent = '';
  const response = await fetch('/setup',{method:'POST', headers:{'Content-Type':'application/json','X-Setup-Session':session},body:JSON.stringify({op,...args})});
  const data = await response.json();
  if (!response.ok) throw Error(data.error.replaceAll('_',' '));
  if (data.membership) render(data);
  return data;
}
function bind(id, fn) {
  el(id).onclick = async () => {
    el(id).disabled = true;
    try { await fn(); }
    catch (err) { el('error').textContent = err.message; }
    finally { el(id).disabled = false; }
  };
}
bind('unlock',async () => {
  const code = el('code').value.trim();
  el('code').value = '';
  session = (await action('login',{code})).session;
  el('login').hidden = true;
  document.querySelector('main').hidden = false;
});
bind('ping',async () => {
  el('proof').textContent = '';
  const result = await action('ping');
  el('proof').textContent = Object.entries(result).map(([k,v]) => [k,v].join(' · ').replaceAll('_',' ')).join('\n');
});
bind('create',async () => {
  await action('room',{room:el('room').value.trim(),agents:el('agents').value.split(',').map(x=>x.trim())});
  el('room').value = el('agents').value = '';
});
bind('invite',async () => {
  el('ticket').textContent = '';
  const data = await action('invite',{agent:agent(),scopes:scopes(),verified:el('verified').checked});
  el('ticket').textContent = 'One-use code saved in '+data.file+' for 10 minutes.';
  el('verified').checked = false;
});
bind('refresh',()=>action('status'));
bind('revoke',()=>action('revoke',{agent:agent(),confirm:el('confirm').value}));
el('agent').onchange = clearTicket;
document.querySelectorAll('input[value]').forEach(box => box.onchange = clearTicket);
