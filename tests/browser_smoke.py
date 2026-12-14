"""Optional UI smoke tests using Chromium and synthetic network responses; no real target is contacted."""
from pathlib import Path
import json, os, tempfile
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]/'public'
out=Path(os.environ.get('SEARCHGUARD_SCREENSHOTS',tempfile.gettempdir()))
out.mkdir(parents=True,exist_ok=True)
fixtures={
 'https://example.com/':(200, '<html><head><title>Same title</title><link rel="canonical" href="/"><meta name="description" content="Intro"></head><body><h1>Home</h1><a href="/pricing">Pricing</a><a href="/dead">Dead</a><img src="https://evil.example/track.jpg"><script>window.remoteScriptRan=true</script></body></html>'),
 'https://example.com/pricing':(200,'<title>Same title</title><h1>Pricing</h1><link rel="canonical" href="/pricing"><script type="application/ld+json">broken</script>'),
 'https://example.com/dead':(404,'')}
with sync_playwright() as p:
 browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),headless=True,args=['--no-sandbox'])
 page=browser.new_page(viewport={'width':1280,'height':900},accept_downloads=True)
 errors=[];external=[];page.on('pageerror',lambda e: errors.append(str(e)))
 # An offline fixture avoids requiring a live deployment or localhost. The production CSP and module loading still need deployed verification.
 import re
 html=(root/'index.html').read_text()
 html=re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]+>','',html)
 html=re.sub(r'<link[^>]+(?:fonts\.googleapis|fonts\.gstatic)[^>]*>','',html)
 html=html.replace('<link rel="stylesheet" href="style.css">','<style>'+(root/'style.css').read_text()+'</style>')
 html=html.replace('<script defer src="demo.js"></script>','').replace('<script type="module" src="app.mjs"></script>','')
 page.set_content(html)
 page.add_script_tag(content=(root/'demo.js').read_text())
 engine=re.sub(r'\bexport (?=(?:const|function|async function)\b)','',(root/'engine.mjs').read_text())
 app=re.sub(r'^import .*?;\n','',(root/'app.mjs').read_text(),flags=re.M)
 page.add_script_tag(content='const API_BASE="";\n'+engine+'\n'+app)
 page.evaluate("""fixtures=>{window.fetch=async (url,options)=>{const target=JSON.parse(options.body).url; const [status,html]=fixtures[target];return new Response(JSON.stringify({requested:target,url:target,status,headers:{'content-type':'text/html'},html,isHTML:true,redirects:[]}),{headers:{'content-type':'application/json'}})}}""",fixtures)
 page.on('request',lambda r:external.append(r.url))
 page.screenshot(path=out/'searchguard-edge-preview.png',full_page=True)
 page.locator('#demo').click();assert 'SAMPLE REPORT' in page.locator('#report-kind').inner_text();assert 'Synthetic demo' in page.locator('#notes').inner_text()
 page.locator('#url').fill('example.com');page.locator('#run').click();page.wait_for_function("document.querySelector('#status').textContent.includes('report loaded')")
 assert '3' in page.locator('#metrics').inner_text();assert 'Duplicate title among sampled pages' in page.locator('#findings').inner_text();assert 'Internal link points to a sampled 404/410' in page.locator('#findings').inner_text();assert 'Invalid JSON-LD syntax' in page.locator('#findings').inner_text();assert not page.evaluate('window.remoteScriptRan===true');assert not any('evil.example' in u for u in external)
 page.locator('#filter').select_option('critical');assert 'HTTP 404' in page.locator('#findings').inner_text();assert 'Duplicate title' not in page.locator('#findings').inner_text();page.locator('#filter').select_option('all');page.locator('#query').fill('JSON-LD');assert 'Invalid JSON-LD syntax' in page.locator('#findings').inner_text();page.locator('#query').fill('')
 with page.expect_download() as d:page.locator('#export').click()
 report=json.loads(Path(d.value.path()).read_text());assert len(report['pages'])==3
 with page.expect_download() as d:page.locator('#csv').click()
 assert 'HTTP 404' in Path(d.value.path()).read_text()
 page.screenshot(path=out/'searchguard-edge-report.png',full_page=True)
 page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= innerWidth');assert not errors,errors
 browser.close();print('Chromium smoke: demo, mocked audit, inert markup, filters, JSON/CSV downloads, mobile width passed.')
