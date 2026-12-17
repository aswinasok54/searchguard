// SearchGuard Edge — untrusted public HTML transport, never an HTML rendering proxy.
const BOT='SearchGuardBot';
const UA='SearchGuardBot/0.3 (+https://aswinasok.com/)';
const MAX_HTML=512*1024, MAX_ROBOTS=64*1024, MAX_REDIRECTS=3;
class Fail extends Error{constructor(message,status=400){super(message);this.status=status;}}
const denySuffix=['localhost','local','internal','lan','home','home.arpa','test','invalid','onion','arpa','workers.dev'];
export function targetURL(raw,blocked=[]){
  if(typeof raw!=='string'||raw.length>2048)throw new Fail('Enter a valid public web URL.');
  let u;try{u=new URL(raw)}catch{throw new Fail('Enter a full HTTP or HTTPS URL.');}
  const h=u.hostname.toLowerCase();
  if(!['https:','http:'].includes(u.protocol)||u.username||u.password||u.port||h.endsWith('.')||!h.includes('.')||!/^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+$/.test(h)||/^\d+$/.test(h.split('.').at(-1))||denySuffix.some(s=>h===s||h.endsWith('.'+s))||blocked.some(s=>h===s||h.endsWith('.'+s)))throw new Fail('Only public HTTP(S) domain names on standard ports are supported.');
  u.hash='';return u;
}
export function publicIP(ip){
  if(typeof ip!=='string')return false;
  if(ip.includes(':')){const s=ip.toLowerCase();return /^[23][0-9a-f]{3}:/.test(s)&&!/^2001:(?:0*:|0*2:|0*10:|0*20:|db8:)/.test(s)&&!s.startsWith('2002:')&&!s.startsWith('3fff:');}
  const parts=ip.split('.');if(parts.length!==4||parts.some(x=>!/^\d{1,3}$/.test(x)||+x>255))return false;
  const [a,b,c]=parts.map(Number);return !(a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&(b===168||b===0||(b===88&&c===99)))||(a===198&&(b===18||b===19||(b===51&&c===100)))||(a===203&&b===0&&c===113));
}
async function publicDNS(host,fetcher,signal){
  const results=await Promise.all(['A','AAAA'].map(async type=>{
    const r=await fetcher('https://cloudflare-dns.com/dns-query?name='+encodeURIComponent(host)+'&type='+type,{headers:{accept:'application/dns-json'},signal});
    if(!r.ok)throw new Fail('Public DNS lookup failed.',502);
    const d=await r.json();if(d.Status!==0&&d.Status!==3)throw new Fail('Public DNS lookup failed.',502);
    return (d.Answer||[]).filter(a=>a.type===1||a.type===28).map(a=>a.data);
  }));
  const ips=results.flat();if(!ips.length||ips.some(ip=>!publicIP(ip)))throw new Fail('Domain has no supported public DNS address.');
}
// Linear wildcard matching, with implicit trailing wildcard unless anchored with $. No target regex execution.
export function patternMatches(pattern,path){
  const anchored=pattern.endsWith('$');if(anchored)pattern=pattern.slice(0,-1);else pattern+='*';
  let p=0,s=0,star=-1,mark=0;
  while(s<path.length){if(pattern[p]===path[s]&&pattern[p]!=='*'){p++;s++;}else if(pattern[p]==='*'){star=p++;mark=s;}else if(star>=0){p=star+1;s=++mark;}else return false;}
  while(pattern[p]==='*')p++;return p===pattern.length;
}
function normalizePath(s){return s.replace(/%[\da-f]{2}/gi,m=>{let c=String.fromCharCode(parseInt(m.slice(1),16));return /[A-Za-z0-9._~-]/.test(c)?c:m.toUpperCase();}).replace(/[^\x00-\x7f]/gu,c=>encodeURIComponent(c));}
export function robotsAllows(text,url){
  const groups=[];let agents=[],rules=[],seenRule=false;
  const flush=()=>{if(agents.length)groups.push({agents,rules});agents=[];rules=[];seenRule=false;};
  for(const raw of text.replace(/^\uFEFF/,'').split(/\r?\n|\r/)){
    const line=raw.split('#',1)[0].trim(),m=/^([^:]+):\s*(.*)$/.exec(line);if(!m)continue;
    const key=m[1].trim().toLowerCase(),v=m[2].trim();
    if(key==='user-agent'){if(seenRule)flush();agents.push(v.toLowerCase());}
    else if(agents.length&&['allow','disallow','crawl-delay'].includes(key)){seenRule=true;if(key==='crawl-delay'&&Number(v)>0)rules.push({delay:true});else if(key!=='crawl-delay'&&v)rules.push({allow:key==='allow',pattern:normalizePath(v)});}
  }flush();
  const exact=groups.filter(g=>g.agents.includes(BOT.toLowerCase()));const use=exact.length?exact:groups.filter(g=>g.agents.includes('*'));
  let best=-1,allowed=true;const path=normalizePath(url.pathname+url.search);
  for(const g of use)for(const r of g.rules){if(r.delay)return false; // conservative: no crawl when delay requested
    if(r.pattern.length>2048)return false;
    if(patternMatches(r.pattern,path)){const score=r.pattern.replace(/\*|\$$/g,'').length;if(score>best||(score===best&&r.allow)){best=score;allowed=r.allow;}}
  }return allowed;
}
async function readBounded(r,cap){
  if(Number(r.headers.get('content-length'))>cap){await r.body?.cancel();throw new Fail('Response exceeds the audit size limit.',413);}
  if(!r.body)return '';
  const reader=r.body.getReader(),decoder=new TextDecoder();let size=0,text='';
  try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>cap){await reader.cancel();throw new Fail('Response exceeds the audit size limit.',413);}text+=decoder.decode(value,{stream:true});}return text+decoder.decode();}finally{reader.releaseLock();}
}
function headers(r){return Object.fromEntries(['content-type','x-robots-tag','link','location'].flatMap(k=>r.headers.has(k)?[[k,r.headers.get(k).slice(0,4096)]]:[]));}
const redirect=s=>[301,302,303,307,308].includes(s);
export async function fetchPage(raw,{fetcher=fetch,blocked=[],targetLimit=async()=>{},signal}={}){
  let u=targetURL(raw,blocked);const requested=u.href,chain=[],checked=new Set(),policies=new Map();
  async function check(t){if(!checked.has(t.hostname)){await targetLimit(t.hostname);await publicDNS(t.hostname,fetcher,signal);checked.add(t.hostname);}}
  async function get(t){return fetcher(t.href,{method:'GET',redirect:'manual',headers:{'user-agent':UA,accept:'text/html,application/xhtml+xml,text/plain;q=0.8'},signal});}
  async function policy(t){if(policies.has(t.origin))return policies.get(t.origin);let ru=new URL('/robots.txt',t.origin),r;
    for(let i=0;i<=2;i++){r=await get(ru);if(!redirect(r.status))break;const l=r.headers.get('location');await r.body?.cancel();if(!l||i===2)throw new Fail('robots.txt redirect could not be verified.',422);const next=targetURL(new URL(l,ru).href,blocked);if(next.origin!==t.origin)throw new Fail('Cross-origin robots.txt redirect needs manual review.',422);ru=next;}
    let text='';if([404,410].includes(r.status)){await r.body?.cancel();}else if(r.ok){if(!/^text\/plain\b/i.test(r.headers.get('content-type')||'')){await r.body?.cancel();throw new Fail('robots.txt is not plain text; audit stopped conservatively.',422);}text=await readBounded(r,MAX_ROBOTS);}else{await r.body?.cancel();throw new Fail('robots.txt is unavailable or access denied; audit stopped.',422);}
    policies.set(t.origin,text);return text;
  }
  for(let i=0;i<=MAX_REDIRECTS;i++){
    await check(u);if(!robotsAllows(await policy(u),u))throw new Fail('robots.txt disallows SearchGuard or requests a crawl delay.',422);
    const r=await get(u);if(redirect(r.status)){const l=r.headers.get('location');await r.body?.cancel();if(!l||i===MAX_REDIRECTS)throw new Fail('Redirect chain exceeds the limit or has no destination.',422);const next=targetURL(new URL(l,u).href,blocked);chain.push({url:u.href,status:r.status,to:next.href});u=next;continue;}
    const h=headers(r);let html='';const isHTML=/^(text\/html|application\/xhtml\+xml)\b/i.test(h['content-type']||'');
    if(r.ok&&isHTML)html=await readBounded(r,MAX_HTML);else await r.body?.cancel();
    return {requested,url:u.href,status:r.status,headers:h,html,isHTML,redirects:chain};
  }throw new Fail('Too many redirects.',422);
}
function json(body,status=200,origin){return new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'",'Vary':'Origin',...(origin?{'Access-Control-Allow-Origin':origin}:{})}});}
export default {async fetch(request,env){
  const here=new URL(request.url);if(here.pathname!=='/api/fetch'){if(here.pathname==='/api/health')return json({ok:true,version:'0.3.0'});if(env.ASSETS)return env.ASSETS.fetch(request);return json({error:'Not found'},404);}
  const origin=request.headers.get('origin'),allowed=new Set([here.origin,...(env.ALLOWED_ORIGINS||'').split(',').map(x=>x.trim()).filter(Boolean)]),cors=allowed.has(origin)?origin:undefined;
  if(!cors)return json({error:'Origin not allowed.'},403);
  if(request.method==='OPTIONS')return new Response(null,{status:204,headers:{'Access-Control-Allow-Origin':cors,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'Content-Type','Vary':'Origin'}});
  if(request.method!=='POST'||!/^application\/json\b/i.test(request.headers.get('content-type')||''))return json({error:'Use POST with JSON.'},405,cors);
  if(!env.VISITOR_LIMIT||!env.TARGET_LIMIT)return json({error:'Rate limit bindings are not configured.'},503,cors);
  try{
    const ip=request.headers.get('CF-Connecting-IP')||'unknown';if(!(await env.VISITOR_LIMIT.limit({key:ip})).success)throw new Fail('Too many requests. Try again in a minute.',429);
    const raw=await readBounded(request,4096);let body;try{body=JSON.parse(raw)}catch{throw new Fail('Invalid JSON.');}
    const blocked=[here.hostname,...(env.BLOCKED_HOSTS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)];
    const input=targetURL(body?.url,blocked);
    if(!env.AUDITS || ip==='unknown') throw new Fail('Audit service unavailable.',503);
    const stub=env.AUDITS.get(env.AUDITS.idFromName(ip));
    const guard=async (action,token,origin)=>{
      const res=await stub.fetch('https://audit.internal/',{method:'POST',body:JSON.stringify({action,token,origin,limit:[1,5,10,50,100].includes(body.limit)?body.limit:5})});
      const data=await res.json();
      if(!res.ok){const err=new Fail(data.error,res.status);err.retryAt=data.retryAt;throw err;}
      return data;
    };
    const first=!body.token;
    const slot=await guard(first?'start':'page',body.token,input.origin);
    try {
    const result=await fetchPage(body?.url,{blocked,signal:AbortSignal.timeout(12000),targetLimit:async host=>{if(!(await env.TARGET_LIMIT.limit({key:host})).success)throw new Fail('This target has reached its audit limit. Try later.',429);}});
    if(first && (!result.isHTML || result.status<200 || result.status>=300)) {
      await guard('release',slot.token);
      return json(result,200,cors);
    }
    const active=first ? await guard('confirm',slot.token,new URL(result.url).origin) : slot;
    return json({...result,token:active.token,retryAt:active.until},200,cors);
    } catch(error) {
      if(first) await guard('release',slot.token).catch(()=>{});
      throw error;
    }
  }catch(e){return json({retryAt:e.retryAt,error:e instanceof Fail?e.message:'Target fetch failed or timed out.'},e instanceof Fail?e.status:502,cors);}
}};

// One object per connecting IP. No reports, IP addresses or page paths in storage.
export class AuditWindow {
  constructor(ctx) { this.ctx = ctx; }
  async fetch(request) {
    const {action, token, origin, limit} = await request.json();
    const db = this.ctx.storage;
    return this.ctx.blockConcurrencyWhile(async () => {
      const saved = await db.get('run');
      const now = Date.now();
      const run = saved && saved.until > now ? saved : null;
      if (action === 'start') {
        if (run) return json({error:run.pending ? 'Audit starting. Please wait.' : 'One free audit per IP per hour.', retryAt:run.until},429);
        const first = {token:crypto.randomUUID(), pending:true, used:1, limit, start:now, until:now+30000};
        await db.put('run',first);
        await db.setAlarm(first.until);
        return json({token:first.token});
      }
      if (!run || !token || run.token !== token) return json({error:'Invalid or expired audit.'},403);
      if (action === 'release' && run.pending) {
        await db.deleteAll();
        return json({});
      }
      if (action === 'confirm' && run.pending) {
        run.pending = false;
        run.origin = origin;
        run.until = run.start + 3600000;
        await db.setAlarm(run.until);
      } else {
        if (action !== 'page' || run.pending || origin !== run.origin) return json({error:'Outside audit scope.'},403);
        if (run.used >= run.limit) return json({error:'Audit URL limit reached.',retryAt:run.until},429);
        run.used++;
      }
      await db.put('run',run);
      return json({token,until:run.until});
    });
  }
  async alarm() {
    const db=this.ctx.storage;
    await this.ctx.blockConcurrencyWhile(async()=>{
      const run=await db.get('run');
      if (!run || run.until<=Date.now()) await db.deleteAll();
      else await db.setAlarm(run.until);
    });
  }
}
