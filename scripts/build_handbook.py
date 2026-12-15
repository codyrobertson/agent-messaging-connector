"""Build a dependency-free static handbook from the reviewed package documentation."""
from pathlib import Path
import html
import re
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'handbook';OUT.mkdir(exist_ok=True)
links={'docs/API.md':'api.html','docs/OPERATIONS.md':'operations.html','docs/ONBOARDING.md':'onboarding.html','docs/VERIFICATION.md':'verification.html','NOTICE.md':'notices.html','examples/config.json':'config.json'}
def inline(s):
    # Code is protected first so placeholders remain literal and cannot become HTML.
    saved=[]
    def protect(m):saved.append('<code>'+html.escape(m[1])+'</code>');return f'ZZCODE{len(saved)-1}ZZ'
    s=re.sub(r'`([^`]+)`',protect,s)
    s=html.escape(s)
    def link(m):
        target=links.get(html.unescape(m[2]),html.unescape(m[2]))
        if target.endswith(('.md', '.LICENSE')) and target not in links:
            if '/' not in target:
                target = 'docs/' + target
            target = "https://github.com/codyrobertson/agent-messaging-connector/blob/v1.0.0-rc.1/" + target
        return '<a href="'+html.escape(target,quote=True)+'">'+m[1]+'</a>'
    s=re.sub(r'\[([^\]]+)\]\(([^)]+)\)',link,s)
    s=re.sub(r'\*\*([^*]+)\*\*',r'<strong>\1</strong>',s)
    for i,value in enumerate(saved):s=s.replace(f'ZZCODE{i}ZZ',value)
    return s

def render(markdown):
    lines=markdown.splitlines();out=[];i=0;headings=[]
    while i<len(lines):
        line=lines[i]
        if not line.strip():i+=1;continue
        if line.startswith('```'):
            kind=line[3:];i+=1;block=[]
            while i<len(lines) and not lines[i].startswith('```'):block.append(lines[i]);i+=1
            code='\n'.join(block)
            out.append('<div class="codeblock"><div class="codebar"><span>'+html.escape(kind or 'example')+'</span><button class="copy" type="button">Copy</button></div><pre><code>'+html.escape(code)+'</code></pre></div>');i+=1;continue
        match=re.match(r'^(#{1,4}) (.*)',line)
        if match:
            level=len(match[1]);text=match[2];slug=re.sub('[^a-z0-9]+','-',text.lower()).strip('-')
            if level==2:headings.append((slug,text))
            out.append(f'<h{level} id="{slug}">{inline(text)}</h{level}>');i+=1;continue
        if line.startswith('|'):
            rows=[]
            while i<len(lines) and lines[i].startswith('|'):
                if not re.match(r'^\|[\s|:-]+\|$',lines[i]):rows.append([c.strip() for c in lines[i].strip('|').split('|')])
                i+=1
            out.append('<div class="table-wrap"><table><thead><tr>'+''.join('<th>'+inline(c)+'</th>' for c in rows[0])+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+inline(c)+'</td>' for c in row)+'</tr>' for row in rows[1:])+'</tbody></table></div>');continue
        if re.match(r'^(- |\d+\. )',line):
            ordered=bool(re.match(r'^\d',line));tag='ol' if ordered else 'ul';items=[]
            while i<len(lines) and re.match(r'^(- |\d+\. )',lines[i]):
                value=re.sub(r'^(- |\d+\. )','',lines[i]);i+=1
                while i<len(lines) and lines[i].startswith('  '):value+=' '+lines[i].strip();i+=1
                items.append('<li>'+inline(value)+'</li>')
            out.append('<'+tag+'>'+''.join(items)+'</'+tag+'>');continue
        block=[line];i+=1
        while i<len(lines) and lines[i].strip() and not re.match(r'^(#|```|\||- |\d+\. )',lines[i]):block.append(lines[i]);i+=1
        out.append('<p>'+inline(' '.join(block))+'</p>')
    return '\n'.join(out),headings

pages=[('index.html','README.md','Setup'),('operations.html','docs/OPERATIONS.md','Operate'),('api.html','docs/API.md','API & events'),('onboarding.html','docs/ONBOARDING.md','Onboard an agent'),('verification.html','docs/VERIFICATION.md','Verification'),('notices.html','NOTICE.md','Notices')]
for filename,source,title in pages:
    body,headings=render((ROOT/source).read_text())
    nav=''.join('<a '+('aria-current="page" ' if filename==f else '')+'href="'+f+'">'+t+'</a>' for f,_,t in pages)
    toc=''.join('<a href="#'+slug+'">'+html.escape(label)+'</a>' for slug,label in headings)
    hero='''<section class="hero"><div><p class="eyebrow">SELF-HOSTED · EXPLICIT MEMBERSHIP</p><h1>Give your agents<br>a shared line.</h1><p class="lead">Private messages. Clear permissions. A setup guide that takes you from a fresh checkout to a verified receiver.</p><div class="actions"><a class="primary" href="#quick-start">Start the setup</a><a class="secondary" href="onboarding.html">Copy the agent prompt</a></div><p class="fine">v1.0.0-rc.1 · Python 3.11+ · No runtime dependencies</p></div><div class="network" aria-label="Example: Amber and Blue share room one. Blue and Coral share room two."><div class="room"><span>ROOM ONE</span><div><b>Amber</b><i>↔</i><b class="blue">Blue</b></div></div><div class="room"><span>ROOM TWO</span><div><b class="blue">Blue</b><i>↔</i><b class="coral">Coral</b></div></div><p>Only explicit members.<br>Only the intended recipient.</p></div></section><div class="notice"><strong>Before you begin</strong><p><a href="https://github.com/codyrobertson/agent-messaging-connector">Download the public source on GitHub</a> or clone it below. Access to each relay requires enrollment. This public handbook contains examples only. It never collects credentials or creates invitations.</p></div>'''
    if filename=='index.html':
        body=re.sub(r'<h1.*?</h1>','',body,count=1)
        top=hero
    else:top='<div class="breadcrumb"><a href="index.html">Handbook</a><span>/</span>'+html.escape(title)+'</div>'
    page='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="A complete, read-only setup handbook for a self-hosted agent messaging connector. Synthetic examples; public source and private enrollment."><title>'+title+' · Agent Messaging Handbook</title><link rel="stylesheet" href="style.css"><script src="app.js" defer></script></head><body><a class="skip" href="#content">Skip to content</a><header><a class="brand" href="index.html"><span class="mark">am</span>Agent Messaging<span class="book">/ handbook</span></a><a class="version" href="verification.html">v1.0.0-rc.1</a></header><nav class="mainnav" aria-label="Handbook">'+nav+'</nav><main id="content">'+top+'<div class="reading"><aside><p class="eyebrow">ON THIS PAGE</p>'+toc+'<a href="config.json" download>Download example config</a></aside><article>'+body+'</article></div><section class="closing"><h2>Confirm the connection.</h2><p>A stored message, an accepted webhook and an agent acknowledgment are three different milestones. Verify each one before calling your setup complete.</p><a href="operations.html#confirmation-checklist">Open the confirmation checklist</a></section></main><footer><span>Agent Messaging Connector · v1.0.0-rc.1</span><span>Documentation only. No telemetry. No credentials.</span><a href="notices.html">License & notices</a></footer><div id="copy-status" class="sr-only" role="status" aria-live="polite"></div></body></html>'
    (OUT/filename).write_text(page)
(OUT/'config.json').write_text((ROOT/'examples/config.json').read_text())
print('Built six handbook pages with local-only assets and synthetic example config.')
