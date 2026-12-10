
const $=s=>document.querySelector(s);let kind='url';
const setKind=k=>{kind=k;$('#tab-url').ariaSelected=k==='url';$('#tab-repo').ariaSelected=k==='repo';
$('#target-label').textContent=k==='url'?'Website URL':'GitHub repo (owner/repo)';
$('#target').placeholder=k==='url'?'https://your-site.example':'owner/repo';};
const tu=$('#tab-url'),tr=$('#tab-repo');if(tu)tu.onclick=()=>setKind('url');if(tr)tr.onclick=()=>setKind('repo');
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text)e.textContent=text;if(cls)e.className=cls;return e;};
$('#audit-form')?.addEventListener('submit',async ev=>{ev.preventDefault();
const status=$('#status'),report=$('#report');report.replaceChildren();status.textContent='Running audit checks…';
$('#run').disabled=true;
try{const res=await fetch('/api/audit',{method:'POST',headers:{'content-type':'application/json'},
body:JSON.stringify({kind,target:$('#target').value,...(window.__vvTurnstileToken?{turnstileToken:window.__vvTurnstileToken}:{})})});const data=await res.json();
if(!res.ok)throw new Error(data.error||'Audit failed');
status.textContent='';
const card=el('section',null,'card');card.append(el('p','Verdict — '+data.target,'muted'));
const score=el('p',data.score+' / 100 — '+data.verdict,'score mono');card.append(score,el('p',data.scopeNote,'muted'));
for(const c of data.categories)card.append(el('p',c.name+': '+c.score+' (weight '+c.weight+')','mono'));
for(const l of data.limits)card.append(el('p','Limit: '+l,'muted'));
report.append(card);
const list=el('section',null,'card');list.append(el('h2','Findings'));
for(const f of data.findings){const d=el('div',null,'finding');
const b=el('span',f.severity.toUpperCase(),'badge sev-'+f.severity);d.append(b,el('h3',f.title));
d.append(el('p',f.category+' — '+f.evidence,'muted'));if(f.fix)d.append(el('p','Fix: '+f.fix));list.append(d);}
report.append(list);
const actions=el('section',null,'card');
const promptBtn=el('button','Copy AI fix prompt');promptBtn.type='button';
promptBtn.onclick=async()=>{const lines=['Fix these audit findings in my project. For each: explain root cause, give exact code change, do not break existing features.','Target: '+data.target+' Score: '+data.score+'/100 Verdict: '+data.verdict];
for(const f of data.findings)if(f.severity!=='pass')lines.push('- ['+f.severity+'] '+f.title+' | Evidence: '+f.evidence+' | Fix: '+f.fix);
await navigator.clipboard.writeText(lines.join('\n'));status.textContent='AI fix prompt copied.';};
const pdfBtn=el('button','Download PDF report');pdfBtn.type='button';
pdfBtn.onclick=()=>{const lines=['Vibe Verdict report','Target: '+data.target,'Score: '+data.score+'/100  Verdict: '+data.verdict,data.scopeNote,''];
for(const f of data.findings)lines.push('['+f.severity.toUpperCase()+'] '+f.title,'  '+f.category+' - '+f.evidence,f.fix?'  Fix: '+f.fix:'');
const esc=t=>t.replace(/\\/g,'\\\\').replace(/\(/g,'\\(').replace(/\)/g,'\\)').replace(/[^\x20-\x7e]/g,'?');
let stream='BT /F1 11 Tf 50 800 Td 14 TL ';for(const l of lines.slice(0,52))stream+='('+esc(l.slice(0,95))+') Tj T* ';stream+='ET';
const objs=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>','<< /Length '+stream.length+' >>\nstream\n'+stream+'\nendstream','<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];
let pdf='%PDF-1.4\n';const offs=[];objs.forEach((o,i)=>{offs.push(pdf.length);pdf+=(i+1)+' 0 obj\n'+o+'\nendobj\n';});
const xref=pdf.length;pdf+='xref\n0 '+(objs.length+1)+'\n0000000000 65535 f \n';
for(const o of offs)pdf+=String(o).padStart(10,'0')+' 00000 n \n';
pdf+='trailer << /Size '+(objs.length+1)+' /Root 1 0 R >>\nstartxref\n'+xref+'\n%%EOF';
const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([pdf],{type:'application/pdf'}));a.download='vibe-verdict-report.pdf';a.click();URL.revokeObjectURL(a.href);};
actions.append(promptBtn,pdfBtn);
if(window.__vvConfig&&window.__vvConfig.email&&window.__vvConfig.email.enabled&&window.__vvUser&&data.historyId){
const mailBtn=el('button','Email report to me');mailBtn.type='button';
mailBtn.onclick=async()=>{mailBtn.disabled=true;try{const r=await fetch('/api/report/email',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({historyId:data.historyId})});const d=await r.json();status.textContent=r.ok?('Report emailed to '+d.to):('Error: '+(d.reason||d.error));}catch(e){status.textContent='Error: '+e.message;}finally{mailBtn.disabled=false;}};
actions.append(mailBtn);}
try{const prev=JSON.parse(localStorage.getItem('vv-last-report')||'null');
if(prev&&prev.target===data.target)actions.append(el('p','Re-test comparison: previous '+prev.score+'/100 ('+prev.verdict+') -> now '+data.score+'/100 ('+data.verdict+'), delta '+(data.score-prev.score>=0?'+':'')+(data.score-prev.score),'muted'));
localStorage.setItem('vv-last-report',JSON.stringify({target:data.target,score:data.score,verdict:data.verdict,at:Date.now()}));}catch(e){}
report.append(actions);
}catch(e){status.textContent='Error: '+e.message;}finally{$('#run').disabled=false;}});

// --- Phase 5/6: config, login state, agent pairing, Turnstile ---
(async()=>{try{
const [cfgRes,meRes]=await Promise.all([fetch('/api/config'),fetch('/api/me')]);
const cfg=await cfgRes.json(),me=await meRes.json();
window.__vvConfig=cfg;window.__vvUser=me.user;
const area=$('#auth-area'),status=$('#auth-status');
if(area){if(me.user){area.append(el('span',(me.user.name||me.user.email||'Logged in'),'muted'));
const out=el('button','Logout');out.type='button';
out.onclick=async()=>{await fetch('/api/auth/logout',{method:'POST'});location.reload();};
area.append(out);}
else{for(const[prov,label]of[['google','Login with Google'],['github','Login with GitHub']]){
if(cfg.auth[prov]){const a=el('a',label,'nav-link');a.href='/api/auth/'+prov;area.append(a);}
else{const b=el('button',label);b.type='button';b.disabled=true;b.title=cfg.auth.reason||'Login not configured yet';area.append(b);}}}}
if(status)status.textContent=me.user?('Logged in as '+(me.user.email||me.user.name||'')+(cfg.auth.required?'':' (registration becomes compulsory once AUTH_REQUIRED is switched on)'))
:(cfg.auth.reason||'Login is enabled — private repos need GitHub login.');
const rel=$('#agent-release-status');
if(rel)rel.textContent=cfg.agent.releasePublished?'Agent release is published.':cfg.agent.reason;
if(cfg.turnstileSiteKey){const box=$('#turnstile-box');
const sc=document.createElement('script');sc.src='https://challenges.cloudflare.com/turnstile/v0/api.js';sc.async=true;
sc.onload=()=>{window.turnstile&&window.turnstile.render(box,{sitekey:cfg.turnstileSiteKey,callback:t=>{window.__vvTurnstileToken=t;}});};
document.head.append(sc);}
}catch(e){const rel=$('#agent-release-status');if(rel)rel.textContent='Could not load agent status.';}})();
$('#pair-code-btn')?.addEventListener('click',async()=>{const out=$('#pair-code-out');out.textContent='Generating…';
try{const r=await fetch('/api/agent/pair/code',{method:'POST'});const d=await r.json();
out.textContent=r.ok?('Pairing code: '+d.code+' (expires '+new Date(d.expiresAt).toLocaleTimeString()+') — run: vibe-agent pair '+d.code+' --server '+location.origin)
:('Error: '+(d.reason||d.error));}catch(e){out.textContent='Error: '+e.message;}});
