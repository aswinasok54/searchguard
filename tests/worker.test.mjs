import {test} from 'node:test';import assert from 'node:assert/strict';
import worker,{targetURL,publicIP,patternMatches,robotsAllows,fetchPage} from '../src/worker.mjs';
import {normalizeInput,aggregate} from '../public/engine.mjs';
const html=(text='<!doctype html><title>Hello</title>')=>new Response(text,{headers:{'content-type':'text/html'}});
const txt=(text='User-agent: *\nAllow: /')=>new Response(text,{headers:{'content-type':'text/plain'}});
function mock(routes={},ip='93.184.216.34'){let calls=[];return {calls,fetcher:async(url)=>{calls.push(url);let u=new URL(url);if(u.hostname==='cloudflare-dns.com')return Response.json({Status:0,Answer:u.searchParams.get('type')==='A'?[{type:1,data:ip}]:[]});if(routes[url])return routes[url]();if(u.pathname==='/robots.txt')return txt();return html();}}}
for(const input of ['http://127.0.0.1/','http://2130706433/','http://0x7f000001/','http://[::1]/','http://localhost/','https://foo.internal/','http://user:pass@example.com/','https://example.com:8080/','file:///etc/passwd','https://foo.workers.dev/'])test('reject '+input,()=>assert.throws(()=>targetURL(input)));
test('valid URL strips fragment',()=>assert.equal(targetURL('https://example.com/a#b').href,'https://example.com/a'));
test('DNS IP policy',()=>{for(const ip of ['10.0.0.1','172.31.0.1','192.168.1.1','169.254.169.254','100.64.1.1','::1','::ffff:127.0.0.1','fc00::1','2001:db8::1'])assert.equal(publicIP(ip),false,ip);assert.equal(publicIP('1.1.1.1'),true);assert.equal(publicIP('2606:4700::1111'),true);});
test('robots longest match and wildcard',()=>{let t='User-agent: *\nDisallow: /private\nAllow: /private/public\nDisallow: /*.pdf$';assert.equal(robotsAllows(t,new URL('https://a.com/private')),false);assert.equal(robotsAllows(t,new URL('https://a.com/private/public')),true);assert.equal(robotsAllows(t,new URL('https://a.com/a.pdf')),false);assert.equal(robotsAllows(t,new URL('https://a.com/a.pdf?q=1')),true);assert.equal(patternMatches('/a*b$','/axyb'),true);});
test('specific agent wins and crawl delay stops',()=>{assert.equal(robotsAllows('User-agent: *\nDisallow: /\nUser-agent: SearchGuardBot\nAllow: /',new URL('https://a.com/')),true);assert.equal(robotsAllows('User-agent: *\nCrawl-delay: 5',new URL('https://a.com/')),false);});
test('real fetch flow with mocked upstream',async()=>{const m=mock();const r=await fetchPage('https://example.com/',m);assert.equal(r.status,200);assert.match(r.html,/Hello/);assert.equal(m.calls.length,4);});
test('private DNS rejected before target fetch',async()=>{const m=mock({},'10.0.0.5');await assert.rejects(fetchPage('https://example.com/',m),/public DNS/);assert.equal(m.calls.length,2);});
test('robots disallow stops page fetch',async()=>{const m=mock({'https://example.com/robots.txt':()=>txt('User-agent: *\nDisallow: /')});await assert.rejects(fetchPage('https://example.com/',m),/disallows/);assert.ok(!m.calls.includes('https://example.com/'));});
test('redirect checks destination',async()=>{const m=mock({'https://example.com/':()=>new Response(null,{status:302,headers:{location:'http://127.0.0.1/'}})});await assert.rejects(fetchPage('https://example.com/',m),/public HTTP/);});
test('redirect follows public destination',async()=>{const m=mock({'https://example.com/':()=>new Response(null,{status:301,headers:{location:'https://www.example.com/'}})});const r=await fetchPage('https://example.com/',m);assert.equal(r.url,'https://www.example.com/');assert.equal(r.redirects.length,1);});
test('body cap and non-HTML',async()=>{const m=mock({'https://example.com/':()=>html('x'.repeat(513*1024))});await assert.rejects(fetchPage('https://example.com/',m),/size limit/);const n=mock({'https://example.com/':()=>new Response('secret',{headers:{'content-type':'application/json'}})});const r=await fetchPage('https://example.com/',n);assert.equal(r.html,'');assert.equal(r.isHTML,false);});
test('API rejects disallowed origin and missing bindings',async()=>{const req=(origin)=>new Request('https://seo.aswinasok.com/api/fetch',{method:'POST',headers:{origin,'content-type':'application/json'},body:'{}'});assert.equal((await worker.fetch(req('https://evil.com'),{})).status,403);assert.equal((await worker.fetch(req('https://seo.aswinasok.com'),{})).status,503);});
test('API rate limit',async()=>{const req=new Request('https://seo.aswinasok.com/api/fetch',{method:'POST',headers:{origin:'https://seo.aswinasok.com','content-type':'application/json'},body:'{}'});const limiter={limit:async()=>({success:false})};assert.equal((await worker.fetch(req,{VISITOR_LIMIT:limiter,TARGET_LIMIT:limiter})).status,429);});
test('URL normalization and duplicate/broken aggregation',()=>{assert.equal(normalizeInput('example.com'),'https://example.com/');const page=(url,status,title,links=[])=>({url,path:new URL(url).pathname,status,title,links,canonical:[],findings:[]});const r=aggregate('https://example.com/',[page('https://example.com/',200,'Same',['https://example.com/dead']),page('https://example.com/second',200,'Same'),page('https://example.com/dead',404,'')]);assert.equal(r.findings.filter(f=>f.code==='duplicate_title').length,2);assert.equal(r.findings.filter(f=>f.code==='broken_internal_link').length,1);});

import {AuditWindow} from '../src/worker.mjs';
import {audit} from '../public/engine.mjs';
function quotaFixture(){
  const storage={get:async()=>structuredClone(storage.run),put:async(k,v)=>{storage.run=structuredClone(v)},setAlarm:async t=>{storage.alarm=t},deleteAll:async()=>{delete storage.run}};
  const window=new AuditWindow({storage,blockConcurrencyWhile:fn=>fn()});
  const call=(action,token,origin='https://example.com')=>window.fetch(new Request('https://audit.internal/',{method:'POST',body:JSON.stringify({action,token,origin,limit:100})}));
  return {storage,call};
}
test('IP quota covers a whole audit, blocks replay, and expires after one hour',async()=>{
  const {storage,call}=quotaFixture();
  const {token}=await (await call('start')).json();
  assert.equal((await call('start')).status,429);
  assert.equal((await call('confirm',token)).status,200);
  assert.equal(storage.alarm-storage.run.start,3600000);
  assert.equal((await call('page','wrong')).status,403);
  assert.equal((await call('page',token,'https://other.example.com')).status,403);
  for(let i=2;i<=100;i++) assert.equal((await call('page',token)).status,200);
  assert.equal((await call('page',token)).status,429);
  assert.equal((await call('start')).status,429);
  storage.run.until=Date.now()-1;
  assert.equal((await call('start')).status,200);
});
test('a failed start releases the reservation',async()=>{
  const {call}=quotaFixture();const {token}=await (await call('start')).json();
  assert.equal((await call('release',token)).status,200);
  assert.equal((await call('start')).status,200);
});
test('100 URL ceiling with more than 100 discovered links',async()=>{
  const old=globalThis.document;
  const links=Array.from({length:135},(_,i)=>({getAttribute:()=>'/item/'+i}));
  globalThis.document={createElement:()=>({content:{querySelector:()=>null,querySelectorAll:s=>s==='a[href]'?links:[]}})};
  try{
    const result=await audit('https://example.com/',async url=>({url,requested:url,status:200,html:'',isHTML:true}),{limit:500});
    assert.equal(result.pages.length,100);
    assert.equal(result.skipped.length,0);
  }finally{if(old) globalThis.document=old;else delete globalThis.document;}
});
