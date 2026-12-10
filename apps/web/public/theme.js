(function(){var t=localStorage.getItem('vv-theme');if(t==='dark'||(!t&&matchMedia('(prefers-color-scheme: dark)').matches))document.documentElement.dataset.theme='dark';
document.addEventListener('DOMContentLoaded',function(){
var toggle=document.getElementById('theme-toggle');
if(toggle)toggle.addEventListener('click',function(){var d=document.documentElement;var next=d.dataset.theme==='dark'?'light':'dark';d.dataset.theme=next==='dark'?'dark':'';localStorage.setItem('vv-theme',next);});
var btn=document.querySelector('.nav-toggle'),nav=document.getElementById('primary-nav');
if(!btn||!nav)return;
function close(){nav.classList.remove('open');btn.setAttribute('aria-expanded','false');btn.setAttribute('aria-label','Open menu');}
btn.addEventListener('click',function(){var open=nav.classList.toggle('open');btn.setAttribute('aria-expanded',String(open));btn.setAttribute('aria-label',open?'Close menu':'Open menu');});
nav.addEventListener('click',function(e){if(e.target.closest('a'))close();});
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&nav.classList.contains('open')){close();btn.focus();}});
matchMedia('(min-width:641px)').addEventListener('change',function(e){if(e.matches)close();});
});})();
