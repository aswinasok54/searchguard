import {audit, normalizeInput, FIX} from './engine.mjs';
import {API_BASE} from './config.mjs';
'use strict';
const $=id=>document.getElementById(id);let report=null,busy=false;
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n};
function status(s){$('status').textContent='$ '+s}
function valid(r){return r&&r.schema===1&&['snapshot','comparison'].includes(r.kind)&&typeof r.target==='string'&&Array.isArray(r.pages)&&Array.isArray(r.findings)&&r.pages.every(p=>p&&typeof p.path==='string'&&typeof p.status==='number')&&r.findings.every(f=>f&&typeof f.path==='string'&&typeof f.message==='string'&&['critical','warning','info'].includes(f.severity))}
function show(r,demo=false){if(!valid(r))throw Error('Not a valid SearchGuard v1 report');report=r;$('results').hidden=false;$('report-kind').textContent='02 / '+(r.kind==='comparison'?'REGRESSION REPORT':(demo?'SAMPLE REPORT':'LIVE AUDIT'));$('target').textContent=(demo?'SAMPLE DATA — ': '')+(r.kind==='comparison'?`${r.baseline} → ${r.target}`:r.target);let metrics=[[r.pages.length,'URLs inspected'],[r.findings.filter(f=>f.severity==='critical').length,'critical findings'],[r.findings.filter(f=>f.severity==='warning').length,'warnings'],[r.kind==='comparison'?r.matched:r.findings.filter(f=>f.severity==='info').length,r.kind==='comparison'?'matched paths':'info findings']];$('metrics').replaceChildren(...metrics.map(([v,k])=>{let d=el('div');d.append(el('strong',v),el('span',k));return d}));let notes=Array.isArray(r.notes)?r.notes.map(String):[];if(r.kind==='comparison')notes.push(`${r.before_only?.length??0} baseline-only / ${r.after_only?.length??0} current-only paths.`);else if(r.skipped?.length)notes.push(`${r.skipped.length} URL(s) not inspected; see evidence.`);$('notes').textContent=notes.join(' ');$('filter').value='all';$('query').value='';render();$('pages').replaceChildren(...r.pages.map(p=>{let d=el('div',undefined,'page-row');d.append(el('span',p.status||'ERR','yellow'),el('span',p.path));return d}));status('report loaded — '+r.findings.length+' findings');$('results').scrollIntoView({block:'start'});}
function render(){if(!report)return;let q=$('query').value.toLowerCase(),s=$('filter').value;let matches=report.findings.filter(f=>(s==='all'||s===f.severity)&&[f.path,f.message,f.code,f.evidence].join(' ').toLowerCase().includes(q)).sort((a,b)=>['critical','warning','info'].indexOf(a.severity)-['critical','warning','info'].indexOf(b.severity));$('count').textContent=matches.length+' / '+report.findings.length;let nodes=matches.map(f=>{let d=el('article',undefined,'finding'),top=el('div',undefined,'finding-top');top.append(el('span','['+f.severity.toUpperCase()+']','severity '+f.severity),el('strong',f.path));d.append(top,el('div',f.message));if(f.evidence)d.append(el('p',f.evidence));let fix=el('p',undefined,'fix');fix.append(el('b','Next step: '),document.createTextNode(FIX[f.code]||'Review the reported change and confirm it is intentional.'));d.append(fix);if(Number.isFinite(f.historical_clicks))d.append(el('p',`${f.historical_clicks.toLocaleString()} historical clicks • ${(f.historical_impressions||0).toLocaleString()} impressions (selected CSV period, not forecast loss)`,'impact'));return d});$('findings').replaceChildren(...(nodes.length?nodes:[el('p','No findings match this filter.','dim')]));}

$('demo').addEventListener('click',()=>{if(!busy)show(window.SEARCHGUARD_DEMO,true);});
$('filter').addEventListener('change',render);$('query').addEventListener('input',render);

function pause(ms,signal){
  return new Promise((resolve,reject)=>{
    const stop=()=>{clearTimeout(timer);reject(Error('Audit cancelled.'));};
    const timer=setTimeout(()=>{signal.removeEventListener('abort',stop);resolve();},ms);
    signal.addEventListener('abort',stop,{once:true});
  });
}
let retryAt=0;
const key='searchguard:nextAudit';
function tick(){
  const remaining=Math.max(0,Math.ceil((retryAt-Date.now())/1000));
  const notice=$('cooldown');
  if(notice) notice.textContent=remaining?'Next free audit in '+Math.floor(remaining/60)+'m '+String(remaining%60).padStart(2,'0')+'s.':'';
  $('run').disabled=busy || remaining>0;
}
function remember(time){
  retryAt=time;
  try{localStorage.setItem(key,String(time));}catch{}
  tick();
}
try{retryAt=Number(localStorage.getItem(key))||0;}catch{}
window.addEventListener('storage',e=>{if(e.key===key){retryAt=Number(e.newValue)||0;tick();}});
setInterval(tick,1000);tick();
let controller=null;
$('cancel').addEventListener('click',()=>controller?.abort());
$('audit-form').addEventListener('submit',async e=>{e.preventDefault();if(busy||Date.now()<retryAt)return;busy=true;$('run').disabled=true;$('demo').disabled=true;$('cancel').hidden=false;controller=new AbortController();try{const target=normalizeInput($('url').value);if(!API_BASE&&location.hostname.endsWith('aswinasok.com')&&location.hostname!=='seo.aswinasok.com')throw Error('Worker URL has not been configured. See config.mjs.');let token, nextRequest=0;
const limit=Number($('limit').value);
const fetchPage=async(url,signal)=>{
  const wait=Math.max(0,nextRequest-Date.now());
  if(wait) await pause(wait,signal);
  signal.throwIfAborted();
  nextRequest=Date.now()+3500;
  const resp=await fetch(API_BASE+'/api/fetch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,token,limit}),signal});
  if(!resp.headers.get('content-type')?.includes('application/json')) throw Object.assign(Error('Fetch service returned HTTP '+resp.status),{stopAudit:true});
  const data=await resp.json();
  if(data.retryAt) remember(data.retryAt);
  if(!resp.ok) throw Object.assign(Error(data.error||'Fetch failed'),{stopAudit:[403,429,503].includes(resp.status)});
  if(data.token) token=data.token;
  return data;
};const result=await audit(target,fetchPage,{limit:Number($('limit').value),signal:controller.signal,onProgress:(i,n,url)=>status(`fetching ${i}/${n} — ${url}`)});if(result.pages.length)show(result);else status(result.skipped[0]?.error||'No pages inspected.');}catch(e){status(e.message==='Audit cancelled.'?'audit cancelled':`error: ${e.message}`);}finally{busy=false;controller=null;tick();$('demo').disabled=false;$('cancel').hidden=true;}});
function download(data,type,name){let u=URL.createObjectURL(new Blob([data],{type}));let a=el('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000)}
$('export').addEventListener('click',()=>{if(report)download(JSON.stringify(report,null,2),'application/json','searchguard-report.json')});
function cell(v){let s=String(v??'');if(/^[\s]*[=+@-]|^[\t\r\n]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"'}
$('csv').addEventListener('click',()=>{if(!report)return;let rows=[['URL','Severity','Issue','Evidence','Next step'],...report.findings.map(f=>[f.url||f.path,f.severity,f.message,f.evidence,FIX[f.code]||'Review the reported change.'])];download(rows.map(r=>r.map(cell).join(',')).join('\r\n'),'text/csv;charset=utf-8','searchguard-findings.csv')});
