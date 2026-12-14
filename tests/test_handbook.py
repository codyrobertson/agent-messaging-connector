from html.parser import HTMLParser
from pathlib import Path
import unittest
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]/'handbook'
class Page(HTMLParser):
    def __init__(self,text):
        super().__init__();self.ids=set();self.links=[];self.scripts=[];self.forms=0;self.copy=0;self.pre=0;self.feed(text)
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if 'id' in a:self.ids.add(a['id'])
        if tag=='a' and 'href' in a:self.links.append(a['href'])
        if tag=='script':self.scripts.append(a.get('src'))
        if tag=='form':self.forms+=1
        if tag=='button' and a.get('class')=='copy':self.copy+=1
        if tag=='pre':self.pre+=1
class Handbook(unittest.TestCase):
    def test_navigation_copy_controls_and_public_content(self):
        pages={p.name:Page(p.read_text()) for p in ROOT.glob('*.html')}
        self.assertEqual(len(pages),6)
        for filename,p in pages.items():
            self.assertEqual(p.forms,0,filename)
            self.assertEqual(p.copy,p.pre,filename)
            self.assertEqual(p.scripts,['app.js'])
            for link in p.links:
                u=urlsplit(link)
                if u.scheme:continue
                target=u.path or filename
                self.assertTrue((ROOT/target).exists(),(filename,link))
                if u.fragment:self.assertIn(u.fragment,pages[target].ids)
        self.assertIn('@media(max-width:650px)',(ROOT/'style.css').read_text())
        self.assertIn('navigator.clipboard.writeText(code.textContent)',(ROOT/'app.js').read_text())
        self.assertIn('git clone https://github.com/codyrobertson/agent-messaging-connector.git',(ROOT/'index.html').read_text())
        self.assertNotIn('<form',(ROOT/'index.html').read_text())
if __name__=='__main__':unittest.main()
