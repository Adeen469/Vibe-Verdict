
const $=s=>document.querySelector(s);let kind='url';
const setKind=k=>{kind=k;$('#tab-url').ariaSelected=k==='url';$('#tab-repo').ariaSelected=k==='repo';
$('#target-label').textContent=k==='url'?'Website URL':'GitHub repo (owner/repo)';
$('#target').placeholder=k==='url'?'https://your-site.example':'owner/repo';};
const tu=$('#tab-url'),tr=$('#tab-repo');if(tu)tu.onclick=()=>setKind('url');if(tr)tr.onclick=()=>setKind('repo');
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text)e.textContent=text;if(cls)e.className=cls;return e;};
// Turnstile tokens are single-use: consume + clear before submit, reset
// the widget after every attempt so a fresh token is issued.
window.__vvTurnstileToken=null;let vvTurnstileWidgetId=null;
const vvResetTurnstile=()=>{window.__vvTurnstileToken=null;
try{if(window.turnstile)window.turnstile.reset(vvTurnstileWidgetId??undefined);}catch(e){}};
const vvConsumeTurnstileToken=()=>{const t=window.__vvTurnstileToken;window.__vvTurnstileToken=null;return t;};
$('#audit-form')?.addEventListener('submit',async ev=>{ev.preventDefault();
const status=$('#status'),report=$('#report');report.replaceChildren();status.textContent='Running audit checks…';
$('#run').disabled=true;const turnstileToken=vvConsumeTurnstileToken();
try{if(window.__vvConfig&&window.__vvConfig.turnstileSiteKey&&!turnstileToken)
throw new Error('Complete the verification check, then run the audit again.');
const res=await fetch('/api/audit',{method:'POST',headers:{'content-type':'application/json'},
body:JSON.stringify({kind,target:$('#target').value,...(turnstileToken?{turnstileToken}:{})})});const data=await res.json();
if(!res.ok)throw new Error((data.error||'Audit failed')+(data.code?' ('+data.code+')':''));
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
}catch(e){status.textContent='Error: '+e.message;}finally{vvResetTurnstile();$('#run').disabled=false;}});

// --- Phase 5/6: config, login state, agent pairing, Turnstile ---
(async()=>{try{
const [cfgRes,meRes]=await Promise.all([fetch('/api/config'),fetch('/api/me')]);
const cfg=await cfgRes.json(),me=await meRes.json();
window.__vvConfig=cfg;window.__vvUser=me.user;
const area=$('#auth-area'),status=$('#auth-status');
if(area){if(me.user){area.append(el('span',(me.user.name||me.user.email||'Logged in'),'muted'));
const linked=me.user.providers||[me.user.provider];
for(const[prov,label]of[['github','Connect GitHub'],['google','Connect Google']]){
if(linked.includes(prov))area.append(el('span',(prov==='github'?'GitHub':'Google')+' connected','muted'));
else if(cfg.auth[prov]){const a=el('a',label,'nav-link');a.href='/api/auth/connect/'+prov;area.append(a);}}
const out=el('button','Logout');out.type='button';
out.onclick=async()=>{await fetch('/api/auth/logout',{method:'POST'});location.reload();};
area.append(out);}
else{for(const[prov,label]of[['google','Login with Google'],['github','Login with GitHub']]){
if(cfg.auth[prov]){const a=el('a',label,'nav-link');a.href='/api/auth/'+prov;area.append(a);}
else{const b=el('button',label);b.type='button';b.disabled=true;b.title=cfg.auth.reason||'Login coming soon.';area.append(b);}}}}
if(status)status.textContent=me.user?('Logged in as '+(me.user.email||me.user.name||'')+' — linked: '+((me.user.providers||[me.user.provider]).join(' + '))+((me.user.providers||[]).includes('github')?'. Private repos enabled.':'. Connect GitHub to audit private repos on this same account.'))
:(cfg.auth.google||cfg.auth.github||cfg.auth.emailPassword?'Log in with email, Google, or GitHub — private repos need GitHub connected.':'Login coming soon.');
if(cfg.turnstileSiteKey){const box=$('#turnstile-box');
const sc=document.createElement('script');sc.src='https://challenges.cloudflare.com/turnstile/v0/api.js';sc.async=true;
sc.onload=()=>{if(window.turnstile)vvTurnstileWidgetId=window.turnstile.render(box,{sitekey:cfg.turnstileSiteKey,
callback:t=>{window.__vvTurnstileToken=t;},
'expired-callback':()=>{window.__vvTurnstileToken=null;},
'error-callback':()=>{window.__vvTurnstileToken=null;},
'timeout-callback':()=>{window.__vvTurnstileToken=null;}});};
document.head.append(sc);}
}catch(e){}})();
$('#pair-code-btn')?.addEventListener('click',async()=>{const out=$('#pair-code-out');out.textContent='Generating…';
try{const r=await fetch('/api/agent/pair/code',{method:'POST'});const d=await r.json();
out.textContent=r.ok?('Pairing code: '+d.code+' (expires '+new Date(d.expiresAt).toLocaleTimeString()+') — run: vibe-agent pair '+d.code+' --server '+location.origin)
:('Error: '+(d.reason||d.error));}catch(e){out.textContent='Error: '+e.message;}});

// --- Email + password auth (same account as Google/GitHub) ---
const authPost=async(path,body)=>{const needsTurnstile=
['/api/auth/login','/api/auth/signup','/api/auth/forgot-password'].includes(path);
const turnstileToken=needsTurnstile?vvConsumeTurnstileToken():null;
try{if(needsTurnstile&&window.__vvConfig&&window.__vvConfig.turnstileSiteKey&&!turnstileToken)
return{r:{ok:false},d:{error:'Complete the verification check, then try again.'}};
const r=await fetch(path,{method:'POST',headers:{'content-type':'application/json'},
body:JSON.stringify({...body,...(turnstileToken?{turnstileToken}:{})})});
const d=await r.json().catch(()=>({}));return{r,d};}
finally{if(needsTurnstile)vvResetTurnstile();}};
const authStatus=t=>{const s=$('#auth-form-status');if(s)s.textContent=t;};
const authCreds=()=>({email:$('#auth-email').value.trim(),password:$('#auth-password').value});
$('#auth-form')?.addEventListener('submit',async ev=>{ev.preventDefault();
try{const{r,d}=await authPost('/api/auth/login',authCreds());
if(r.ok)location.reload();else authStatus(d.error||d.reason||'Login failed.');}
catch(e){authStatus('Error: '+e.message);}});
$('#auth-signup-btn')?.addEventListener('click',async()=>{
try{const{r,d}=await authPost('/api/auth/signup',authCreds());
authStatus(d.message||d.error||d.reason||'Done.');}catch(e){authStatus('Error: '+e.message);}});
$('#auth-forgot-btn')?.addEventListener('click',async()=>{
try{const{r,d}=await authPost('/api/auth/forgot-password',{email:$('#auth-email').value.trim()});
authStatus(d.message||d.error||d.reason||'Done.');}catch(e){authStatus('Error: '+e.message);}});
$('#auth-set-password-btn')?.addEventListener('click',async()=>{
try{const{r,d}=await authPost('/api/auth/set-password',
{email:$('#auth-email').value.trim()||undefined,password:$('#auth-password').value,
currentPassword:$('#auth-current-password').value||undefined});
authStatus(d.message||d.error||d.reason||'Done.');if(r.ok&&!d.verificationRequired)setTimeout(()=>location.reload(),800);}
catch(e){authStatus('Error: '+e.message);}});
(async()=>{const q=new URLSearchParams(location.search);
const clean=()=>history.replaceState(null,'',location.pathname);
if(q.get('verifyToken')){try{const{r,d}=await authPost('/api/auth/verify-email',{token:q.get('verifyToken')});
authStatus(d.message||d.error||'Verification failed.');}catch(e){authStatus('Error: '+e.message);}clean();}
if(q.get('resetToken')){authStatus('Enter your email and a new password (12+ characters), then press "Set new password".');
const btn=$('#auth-login-btn');if(btn){btn.textContent='Set new password';
$('#auth-form').onsubmit=async ev=>{ev.preventDefault();
try{const{r,d}=await authPost('/api/auth/reset-password',
{token:q.get('resetToken'),password:$('#auth-password').value});
authStatus(d.message||d.error||'Reset failed.');if(r.ok)clean();}
catch(e){authStatus('Error: '+e.message);}};}}
// Logged-in: reveal set/change password; disabled: honest coming-soon.
try{const[cfg,me]=await Promise.all([fetch('/api/config').then(r=>r.json()),
fetch('/api/me').then(r=>r.json())]);
if(me.user){const b=$('#auth-set-password-btn');if(b)b.hidden=false;
const cl=$('#auth-current-label'),cp=$('#auth-current-password');
if(cl)cl.hidden=false;if(cp)cp.hidden=false;
const h=$('#auth-heading');if(h)h.textContent='Account password';
if(me.user.email&&$('#auth-email'))$('#auth-email').value=me.user.email;}
else if(!cfg.auth.emailPassword){for(const id of['#auth-login-btn','#auth-signup-btn','#auth-forgot-btn']){
const b=$(id);if(b){b.disabled=true;b.title='Login coming soon.';}}
authStatus('Login coming soon.');}
}catch(e){}})();

// --- Local agent sandbox job: create, poll status, show result ---
$('#sandbox-form')?.addEventListener('submit',async ev=>{ev.preventDefault();
const status=$('#sandbox-status'),out=$('#sandbox-report'),btn=$('#sandbox-run');
out.replaceChildren();btn.disabled=true;
const turnstileToken=vvConsumeTurnstileToken();
try{if(window.__vvConfig&&window.__vvConfig.turnstileSiteKey&&!turnstileToken)
throw new Error('Complete the verification check in the audit form above, then start again.');
if(window.__vvConfig&&(window.__vvConfig.auth.google||window.__vvConfig.auth.github||window.__vvConfig.auth.emailPassword)&&!window.__vvUser)
throw new Error('Log in first, pair your agent, then start the sandbox audit.');
status.textContent='Creating job… make sure vibe-agent.cmd start is running and that window is open.';
const r=await fetch('/api/jobs',{method:'POST',headers:{'content-type':'application/json'},
body:JSON.stringify({kind:'repo',target:$('#sandbox-target').value.trim(),...(turnstileToken?{turnstileToken}:{})})});
const d=await r.json().catch(()=>({}));
if(!r.ok)throw new Error(d.reason||d.error||'Could not create job');
const labels={queued:'Queued — waiting for your agent. Is vibe-agent.cmd start running?',
claimed:'Claimed by your agent…',running:'Running in Docker sandbox on your machine…',
done:'Done',failed:'Finished with a problem (see below)'};
for(let i=0;i<360;i++){
const jr=await fetch('/api/jobs/'+d.id);const job=await jr.json().catch(()=>({}));
if(!jr.ok)throw new Error(job.error||'Job status unavailable');
status.textContent=(labels[job.status]||job.status)+(job.stage?' ('+job.stage+')':'')+' — '+job.target;
if(job.status==='done'||job.status==='failed'){
const res=job.result||{};const card=el('section',null,'card');
card.append(el('h3','Sandbox result — '+job.target));
if(res.summary)card.append(el('p',res.summary));
const byCat={};for(const f of (res.findings||[]))(byCat[f.category||'Sandbox']??=[]).push(f);
for(const[cat,items]of Object.entries(byCat)){card.append(el('h3',cat+' ('+items.length+')'));
for(const f of items){const div=el('div',null,'finding');
div.append(el('span',String(f.severity||'untested').toUpperCase(),'badge sev-'+f.severity),el('h3',f.title));
div.append(el('p',(f.category||'')+' — '+(f.evidence||''),'muted'));
if(f.fix)div.append(el('p','Fix: '+f.fix));card.append(div);}}
out.append(card);break;}
if(i===359)status.textContent='Still '+(labels[job.status]||job.status)+' — check the agent CMD window; job stays queued for your agent.';
await new Promise(r2=>setTimeout(r2,5000));}
}catch(e){status.textContent='Error: '+e.message;}
finally{vvResetTurnstile();btn.disabled=false;}});
