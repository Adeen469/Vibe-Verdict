// /authorize/device page logic (CSP-safe external script; no inline JS).
// Shows the login options when signed out, the code form when signed in.
(function(){
const $=s=>document.querySelector(s);
const q=new URLSearchParams(location.search);
const code=(q.get('user_code')||'').toUpperCase();
const next='/authorize/device'+(code?'?user_code='+encodeURIComponent(code):'');
const input=$('#device-user-code');
if(input&&code)input.value=code;
const show=(id,showIt)=>{const e=$(id);if(e)e.hidden=!showIt;};
(async()=>{try{
const me=await (await fetch('/api/me')).json();
if(me.user){show('#device-authorize-card',true);}
else{
show('#device-login-card',true);
const g=$('#device-google-login'),h=$('#device-github-login'),e=$('#device-email-login');
if(g)g.href='/api/auth/google?next='+encodeURIComponent(next);
if(h)h.href='/api/auth/github?next='+encodeURIComponent(next);
if(e)e.href='/?next='+encodeURIComponent(next);
}
}catch(e){show('#device-login-card',true);}})();
$('#device-authorize-form')?.addEventListener('submit',async ev=>{ev.preventDefault();
const status=$('#device-authorize-status'),btn=$('#device-authorize-btn');
if(btn)btn.disabled=true;if(status)status.textContent='Authorizing…';
try{const r=await fetch('/api/auth/device/authorize',{method:'POST',
headers:{'content-type':'application/json'},
body:JSON.stringify({user_code:input.value.trim()})});
const d=await r.json().catch(()=>({}));
if(status)status.textContent=r.ok?(d.message||'Device authorized.')
:('Error: '+(d.reason||d.error||'Authorization failed.'));
if(r.ok&&input)input.value='';
}catch(e){if(status)status.textContent='Error: '+e.message;}
finally{if(btn)btn.disabled=false;}});
})();
