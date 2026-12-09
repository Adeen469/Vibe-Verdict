
const $=s=>document.querySelector(s);let kind='url';
const setKind=k=>{kind=k;$('#tab-url').ariaSelected=k==='url';$('#tab-repo').ariaSelected=k==='repo';
$('#target-label').textContent=k==='url'?'Website URL':'GitHub repo (owner/repo)';
$('#target').placeholder=k==='url'?'https://your-site.example':'owner/repo';};
$('#tab-url').onclick=()=>setKind('url');$('#tab-repo').onclick=()=>setKind('repo');
const toggle=$('#theme-toggle');if(toggle)toggle.onclick=()=>{const d=document.documentElement;
const next=d.dataset.theme==='dark'?'light':'dark';d.dataset.theme=next==='dark'?'dark':'';localStorage.setItem('vv-theme',next);};
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text)e.textContent=text;if(cls)e.className=cls;return e;};
$('#audit-form')?.addEventListener('submit',async ev=>{ev.preventDefault();
const status=$('#status'),report=$('#report');report.replaceChildren();status.textContent='Running Phase 1 checks…';
$('#run').disabled=true;
try{const res=await fetch('/api/audit',{method:'POST',headers:{'content-type':'application/json'},
body:JSON.stringify({kind,target:$('#target').value})});const data=await res.json();
if(!res.ok)throw new Error(data.error||'Audit failed');
status.textContent='';
const card=el('section',null,'card');card.append(el('p','Phase 1 verdict — '+data.target,'muted'));
const score=el('p',data.score+' / 100 — '+data.verdict,'score mono');card.append(score,el('p',data.scopeNote,'muted'));
for(const c of data.categories)card.append(el('p',c.name+': '+c.score+' (weight '+c.weight+')','mono'));
for(const l of data.limits)card.append(el('p','Limit: '+l,'muted'));
report.append(card);
const list=el('section',null,'card');list.append(el('h2','Findings'));
for(const f of data.findings){const d=el('div',null,'finding');
const b=el('span',f.severity.toUpperCase(),'badge sev-'+f.severity);d.append(b,el('h3',f.title));
d.append(el('p',f.category+' — '+f.evidence,'muted'));if(f.fix)d.append(el('p','Fix: '+f.fix));list.append(d);}
report.append(list);
}catch(e){status.textContent='Error: '+e.message;}finally{$('#run').disabled=false;}});
