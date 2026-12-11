
// Vibe Verdict landing (pivot 2026-12-12): the website is the agent
// download + login place. No audit runs here — all testing is in the CLI
// agent (`vibe-agent audit owner/repo`). This script only does: splash
// dismiss, config/login state, agent pairing (older polling mode),
// Turnstile for the login forms, and email + password auth.
const $=s=>document.querySelector(s);
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text)e.textContent=text;if(cls)e.className=cls;return e;};

// --- Splash: auto-hides by CSS animation; dismiss early on click/keypress.
(function(){const sp=$('#splash');if(!sp)return;
const dismiss=()=>sp.classList.add('dismissed');
if(matchMedia('(prefers-reduced-motion: reduce)').matches){dismiss();return;}
setTimeout(dismiss,1600);
sp.addEventListener('click',dismiss);
document.addEventListener('keydown',function onKey(e){if(e.key==='Escape'||e.key==='Enter'||e.key===' '){dismiss();document.removeEventListener('keydown',onKey);}});})();

// Turnstile tokens are single-use: consume + clear before submit, reset
// the widget after every attempt so a fresh token is issued.
window.__vvTurnstileToken=null;let vvTurnstileWidgetId=null;
const vvResetTurnstile=()=>{window.__vvTurnstileToken=null;
try{if(window.turnstile)window.turnstile.reset(vvTurnstileWidgetId??undefined);}catch(e){}};
const vvConsumeTurnstileToken=()=>{const t=window.__vvTurnstileToken;window.__vvTurnstileToken=null;return t;};

// --- Config, login state, Turnstile ---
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
if(status)status.textContent=me.user?('Logged in as '+(me.user.email||me.user.name||'')+' — linked: '+((me.user.providers||[me.user.provider]).join(' + '))+((me.user.providers||[]).includes('github')?'. Private repos enabled for the CLI agent.':'. Connect GitHub so the CLI agent can audit your private repos.'))
:(cfg.auth.google||cfg.auth.github||cfg.auth.emailPassword?'Log in with email, Google, or GitHub — the CLI agent uses this account for private repos.':'Login coming soon.');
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
out.textContent=r.ok?('Pairing code: '+d.code+' (expires '+new Date(d.expiresAt).toLocaleTimeString()+') — run: vibe-agent pair '+d.code+' --server '+location.origin+' (older polling mode only)')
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
// After login, return to where the user came from (e.g. /authorize/device
// when approving a CLI login); only same-site relative targets are used.
const afterLogin=()=>{const next=new URLSearchParams(location.search).get('next');
if(next&&next.startsWith('/')&&!next.startsWith('//'))location.href=next;else location.reload();};
$('#auth-form')?.addEventListener('submit',async ev=>{ev.preventDefault();
try{const{r,d}=await authPost('/api/auth/login',authCreds());
if(r.ok)afterLogin();else authStatus(d.error||d.reason||'Login failed.');}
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
