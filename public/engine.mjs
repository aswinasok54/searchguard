// Analysis runs in the browser. Remote markup is parsed in an inert template, never inserted into the page.
export const FIX={http_error:'Check whether this URL should exist. Restore intended pages or update links.',fetch_error:'Review the access error, robots rules or firewall; retry if appropriate.',non_html:'Check whether this resource should be an HTML page.',redirect:'Update internal links to the intended final URL.',noindex:'Confirm exclusion is intended. Remove noindex only for pages that should be indexed.',missing_title:'Add a unique, descriptive HTML title.',duplicate_title:'Differentiate titles for distinct indexable pages or consolidate duplicate URLs.',missing_description:'Write a relevant meta description where appropriate.',missing_h1:'Add a descriptive main heading if appropriate.',multiple_h1:'Check that the heading structure makes sense; multiple H1s are not inherently an SEO error.',missing_canonical:'Consider a self-referencing canonical for the preferred URL.',multiple_canonical:'Use a single consistent canonical destination.',cross_origin_canonical:'Verify the other origin is the intended canonical destination.',canonical_diff:'Verify this alternate canonical is intentional.',broken_canonical:'Point the canonical to the intended accessible URL.',broken_internal_link:'Update or remove links to the unavailable destination.',missing_alt:'Provide meaningful alt text for informative images; use empty alt for decorative images.',invalid_jsonld:'Correct the JSON syntax and test the structured data separately.',no_lang:'Declare the document language to help accessibility tools.',http:'Use HTTPS for the preferred public URL.',base_external:'Check whether the external base URL is intended.'};
export const cleanUrl=(raw,base)=>{try{const u=new URL(raw,base);if(!['http:','https:'].includes(u.protocol)||u.username||u.password||u.port)return null;u.hash='';return u.href;}catch{return null;}};
export const normalizeInput=raw=>{raw=raw.trim();if(!raw)throw Error('Enter a website URL.');const u=cleanUrl(/^[a-z][a-z\d+.-]*:\/\//i.test(raw)?raw:'https://'+raw);if(!u)throw Error('Enter a valid HTTP(S) URL.');return u;};
export function inspect(payload){
  const {url,requested,status,headers={},html='',isHTML,redirects=[]}=payload;
  const page={url,requested,path:new URL(url).pathname+new URL(url).search,status,redirects,title:'',description:'',canonical:[],h1:[],links:[],noindex:false,images:0,missingAlt:0,jsonld:0,findings:[]};
  const f=(severity,code,message,evidence='')=>page.findings.push({url,path:page.path,severity,code,message,evidence});
  if(redirects.length)f('info','redirect','URL redirects',redirects.map(x=>`${x.status} ${x.url} → ${x.to}`).join(' | '));
  if(status>=400){f(status===404||status===410||status>=500?'critical':'warning','http_error',`HTTP ${status}`,'Observed from the audit Worker; access restrictions may differ from Googlebot.');return page;}
  if(status<200||status>=300){f('warning','http_error',`HTTP ${status}`);return page;}
  if(!isHTML){f('info','non_html','Not an HTML document',headers['content-type']||'No content type');return page;}
  const template=document.createElement('template');template.innerHTML=html;const root=template.content;
  const all=s=>Array.from(root.querySelectorAll(s));const attr=(e,k)=>e.getAttribute(k)||'';const trim=s=>s.replace(/\s+/g,' ').trim();
  const base=cleanUrl(root.querySelector('base[href]')?.getAttribute('href')||url,url)||url;
  if(new URL(base).origin!==new URL(url).origin)f('warning','base_external','HTML base URL uses another origin',base);
  page.title=trim(root.querySelector('title')?.textContent||'');
  const metas=all('meta[name]');const named=n=>metas.filter(m=>attr(m,'name').toLowerCase()===n);
  page.description=trim(named('description')[0]?.getAttribute('content')||'');page.h1=all('h1').map(n=>trim(n.textContent)).slice(0,20);
  const robots=[...named('robots'),...named('googlebot')].map(n=>attr(n,'content'));if(headers['x-robots-tag'])robots.push(headers['x-robots-tag']);
  page.noindex=robots.some(s=>/(?:^|[\s,:;])(?:noindex|none)(?:$|[\s,;])/i.test(s));
  if(page.noindex)f('warning','noindex','Noindex or none directive observed',robots.join(' | '));
  if(!page.title)f('warning','missing_title','Missing HTML title');
  if(!page.description)f('info','missing_description','Missing meta description');
  if(!page.h1.length)f('info','missing_h1','No H1 in source HTML');else if(page.h1.length>1)f('info','multiple_h1','Multiple H1 headings (review only)',`${page.h1.length} headings`);
  const rawCanon=all('link[rel][href]').filter(n=>attr(n,'rel').toLowerCase().split(/\s+/).includes('canonical')).map(n=>attr(n,'href'));
  if(headers.link){for(const m of headers.link.matchAll(/<([^>]+)>\s*;[^,]*?\brel\s*=\s*(?:"canonical"|canonical)(?=\s|;|,|$)/gi))rawCanon.push(m[1]);}
  page.canonical=rawCanon.map(s=>cleanUrl(s,base)).filter(Boolean);
  if(!page.canonical.length)f('info','missing_canonical','No valid canonical found');
  if(rawCanon.length>1)f(new Set(page.canonical).size>1?'warning':'info','multiple_canonical','Multiple canonical declarations',rawCanon.join(' | '));
  for(const c of new Set(page.canonical)){if(new URL(c).origin!==new URL(url).origin)f('warning','cross_origin_canonical','Canonical points to another origin',c);else if(c!==url)f('info','canonical_diff','Canonical differs from inspected URL',c);}
  const images=all('img');page.images=images.length;page.missingAlt=images.filter(n=>!n.hasAttribute('alt')).length;
  if(page.missingAlt)f('info','missing_alt','Images with missing alt attributes',`${page.missingAlt} of ${page.images}; empty alt is not counted.`);
  const scripts=all('script[type]').filter(n=>attr(n,'type').toLowerCase()==='application/ld+json');page.jsonld=scripts.length;let bad=0;for(const s of scripts){try{JSON.parse(s.textContent)}catch{bad++;}}if(bad)f('warning','invalid_jsonld','Invalid JSON-LD syntax',`${bad} of ${scripts.length} blocks`);
  if(new URL(url).protocol==='http:')f('warning','http','Final URL uses HTTP rather than HTTPS');
  // Avoid fragments, non-web protocols, potentially expensive faceted/query URLs and obvious logout/action links in auto-discovery.
  const seen=new Set();for(const a of all('a[href]')){const raw=attr(a,'href');if(!raw||raw.startsWith('#'))continue;const l=cleanUrl(raw,base);if(!l)continue;const lu=new URL(l);if(lu.origin!==new URL(url).origin||lu.search||/(?:^|\/)(?:logout|log-out|signout|sign-out|delete|remove|unsubscribe|cart|checkout|wp-admin|wp-login\.php)(?:\/|$)/i.test(lu.pathname)||/\.(?:pdf|zip|xml|jpg|jpeg|png|gif|webp|svg|mp4|css|js|woff2?)$/i.test(lu.pathname))continue;seen.add(l);if(seen.size>=1500)break;}page.links=[...seen];
  return page;
}
export function aggregate(target,pages,skipped=[],notes=[]){
  const findings=pages.flatMap(p=>p.findings||[]),map=new Map();for(const p of pages){if(p.url)map.set(p.url,p);if(p.requested)map.set(p.requested,p);}
  const add=(p,severity,code,message,evidence)=>findings.push({url:p.url,path:p.path,severity,code,message,evidence});const groups=new Map();
  for(const p of pages){if(p.status>=200&&p.status<300&&!p.noindex&&p.title&&(!p.canonical.length||p.canonical.includes(p.url))){const k=p.title.toLowerCase();if(!groups.has(k))groups.set(k,[]);groups.get(k).push(p);}
    for(const l of p.links||[]){const to=map.get(l);if(to&&[404,410].includes(to.status))add(p,'warning','broken_internal_link','Internal link points to a sampled 404/410',l);}
    for(const l of p.canonical||[]){const to=map.get(l);if(to&&[404,410].includes(to.status))add(p,'warning','broken_canonical','Canonical points to a sampled 404/410',l);}}
  for(const g of groups.values())if(new Set(g.map(p=>p.url)).size>1)for(const p of g)add(p,'warning','duplicate_title','Duplicate title among sampled pages',p.title);
  for(const s of skipped)findings.push({url:s.url,path:s.url,severity:'info',code:'fetch_error',message:'URL not inspected',evidence:s.error});
  return {schema:1,kind:'snapshot',target,created_at:new Date().toISOString(),pages:pages.map(({findings,...p})=>p),findings,skipped,notes};
}
export async function audit(target,fetchPage,{limit=100,onProgress=()=>{},signal}={}){
  const queue=[target],seen=new Set(),pages=[],skipped=[],notes=[];let scope=null;limit=Math.min(100,Math.max(1,Math.floor(Number(limit)||1)));
  while(queue.length&&seen.size<limit){if(signal?.aborted)throw Error('Audit cancelled.');const url=queue.shift();if(seen.has(url))continue;seen.add(url);onProgress(seen.size,limit,url);try{const payload=await fetchPage(url,signal);if(signal?.aborted)throw Error('Audit cancelled.');const page=inspect(payload);if(!scope)scope=new URL(page.url).origin;if(!pages.some(p=>p.url===page.url))pages.push(page);if(new URL(page.url).origin===scope)for(const l of page.links){if(!seen.has(l)&&!queue.includes(l)&&queue.length<100)queue.push(l);} }catch(e){if(signal?.aborted)throw Error('Audit cancelled.');skipped.push({url,error:e.message});if(!pages.length || e.stopAudit)break;}}
  notes.push(`${seen.size} URL requests attempted; ${pages.length} unique final responses inspected; ${skipped.length} not inspected. Link and duplicate checks cover only this sample. Source HTML only; no JavaScript rendering, rankings, Google indexing or Core Web Vitals.`);return aggregate(target,pages,skipped,notes);
}
