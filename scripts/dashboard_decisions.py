#!/usr/bin/env python3
"""ViaDigiTech SOC — écrans « Décisions » (journal, réseaux, essai de la règle) et « Rapports » (archives des mails)."""

import json
import os
import re
from datetime import datetime, timedelta
from html import escape

import soc_stats as st
from mail_theme import ARCHIVE

DAYS = 30
VERDICTS = [  # (libellé, groupe) — l'ordre donne l'index utilisé dans les données
    ("Bannie", "ban"), ("Bannie par la règle", "ban"), ("Bannie sur avis de l'IA", "ban"), ("Ban temporaire", "ban"),
    ("Bannie, pays bloqué", "ban"), ("Surveillée", "watch"), ("Attaque lente", "watch"), ("Échec du ban", "fail"), ("Débannie", "other"), ("Autre", "other"),
]
_INDEX = {"BAN_AUTO": 0, "BAN_AUTO_REGLE": 1, "BAN_OLLAMA": 2, "BAN_TEMP": 3, "BAN_GEO": 4, "SURVEILLE": 5, "OLLAMA_SURVEILLE": 5,
          "LOW_SLOW": 6, "BAN_ECHEC": 7, "UNBAN": 8}


def _json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")


def build_decisions():
    now = datetime.now()
    rows = st.decisions(now - timedelta(days=DAYS))
    lands, isps = {}, {}
    data = [[int(d["ts"].timestamp()), d["ip"], _INDEX.get(d["action"], 9), d["score"], d["n"],
             lands.setdefault(st.pays(d["cc"]), len(lands)), isps.setdefault(d["isp"], len(isps))] for d in reversed(rows)]
    payload = {"rows": data, "lands": list(lands), "isps": list(isps), "verdicts": VERDICTS, "grey": st.grey_zone(), "days": DAYS}
    options = "".join(f"<option>{escape(p)}</option>" for p in sorted(lands))
    return f'''<div class="screen" id="screen-decisions">
  <div class="page-head"><h1>Décisions</h1><p id="dec-sum" aria-live="polite"></p></div>
  <div class="filters" role="search">
    <input id="dec-q" type="search" placeholder="Adresse, réseau ou opérateur" aria-label="Filtrer par adresse, réseau ou opérateur">
    <div class="seg" role="group" aria-label="Période"><button data-d="1">24 h</button><button data-d="7" class="on">7 jours</button><button data-d="30">30 jours</button></div>
    <select id="dec-v" aria-label="Décision"><option value="">Toutes les décisions</option><option value="ban">Bannies</option><option value="watch">Surveillées</option><option value="fail">Échecs de ban</option></select>
    <select id="dec-c" aria-label="Pays"><option value="">Tous les pays</option>{options}</select>
    <button class="linkish" id="dec-reset" hidden>Effacer les filtres</button>
    <button class="btn-primary" id="dec-csv">Exporter en CSV</button>
  </div>
  <div class="dec-cols">
    <div class="dec-main">
      <table class="dec-t"><thead><tr><th>Quand</th><th>Adresse</th><th>Origine</th><th class="r">Score</th><th class="r">Essais</th><th>Décision</th></tr></thead><tbody id="dec-b"></tbody></table>
      <p id="dec-empty" class="empty" hidden>Aucune décision ne correspond. Élargissez la période ou effacez les filtres.</p>
      <button class="btn-primary" id="dec-more" hidden></button>
    </div>
    <div class="dec-side">
      <section><h2>Bans par jour</h2><div id="dec-days" class="cols"></div></section>
      <section><h2>Réseaux insistants</h2><div id="dec-nets"></div></section>
      <section><h2>Pays d'origine</h2><div id="dec-lands"></div></section>
    </div>
  </div>
  <section class="sim">
    <div><h2>Essayer la règle fixe</h2>
      <p>La règle décide pour les scores de 40 à 69. Changez ses réglages pour voir ce qu'elle aurait fait sur les cas passés. Rien n'est modifié dans le détecteur.</p>
      <label class="sim-r">Bannir à partir de <b id="sim-nv">3 essais</b><input type="range" id="sim-n" min="1" max="8" value="3"></label>
      <label><input type="checkbox" id="sim-p" checked> Bannir aussi une adresse déjà bannie</label>
      <label><input type="checkbox" id="sim-t" checked> Bannir aussi une adresse d'une liste de menaces</label>
    </div>
    <div class="sim-out" aria-live="polite"><div class="sim-big" id="sim-big"></div><div class="sim-bar"><i id="sim-i"></i></div><p id="sim-txt"></p></div>
  </section>
  <script type="application/json" id="dec-data">{_json(payload)}</script>
</div>'''


def build_reports():
    kinds = {"quotidien": "Rapport quotidien", "hebdomadaire": "Rapport hebdomadaire", "mensuel": "Rapport mensuel"}
    files = []
    if os.path.isdir(ARCHIVE):
        for name in sorted(os.listdir(ARCHIVE), reverse=True):
            m = re.fullmatch(r"(\d{4}-\d\d-\d\d)-(quotidien|hebdomadaire|mensuel)\.html", name)
            if m:
                files.append((name, datetime.fromisoformat(m.group(1)), kinds[m.group(2)]))
    if not files:
        body = '<p class="empty">Aucun rapport archivé. Le prochain sera ajouté ici après son envoi, chaque matin à 7 h UTC.</p>'
    else:
        items = "".join(
            f'<button class="rep{" on" if i == 0 else ""}" data-f="{name}"><b>{kind}</b><span>{st.JOURS[d.weekday()]} {st.date_fr(d)}</span></button>'
            for i, (name, d, kind) in enumerate(files[:90]))
        body = (f'<div class="rep-cols"><div class="rep-list">{items}</div>'
                f'<iframe id="rep-f" title="Rapport sélectionné" sandbox="allow-popups allow-popups-to-escape-sandbox" data-src="rapports/{files[0][0]}"></iframe></div>')
    return f'''<div class="screen" id="screen-rapports">
  <div class="page-head"><h1>Rapports</h1><p>Les rapports envoyés par mail, conservés ici.</p></div>
  {body}
</div>'''


CSS = """
.page-head{margin-bottom:18px}.page-head h1{font-size:26px;line-height:1.2;font-weight:600;font-stretch:110%}
.page-head p{color:var(--text2);font-size:15px;margin-top:6px;max-width:75ch}
.empty{color:var(--text2);padding:24px 0}
.filters{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:18px}
.filters input,.filters select{height:38px;padding:0 12px;border:1px solid var(--border2);border-radius:6px;background:var(--bg2);color:var(--text);font-size:14px}
.filters input{flex:1 1 220px;min-width:0;max-width:340px}
.filters .btn-primary{height:38px;min-height:38px;padding:0 14px;margin-left:auto}
.seg{display:flex;border:1px solid var(--border2);border-radius:6px;overflow:hidden}
.seg button{height:36px;padding:0 13px;border:0;background:var(--bg2);color:var(--text2);font-size:14px;cursor:pointer}
.seg button+button{border-left:1px solid var(--border2)}
.seg .on{background:var(--accent-bg);color:var(--text);font-weight:600}
.linkish{border:0;background:none;color:var(--accent-light);font-size:14px;cursor:pointer;padding:8px 2px}.linkish:hover{text-decoration:underline}
.dec-cols{display:grid;grid-template-columns:minmax(0,1fr) 320px;gap:36px;align-items:start}
.dec-t{width:100%;border-collapse:collapse;font-size:13.5px}
.dec-t th{padding:8px 10px 8px 0;color:var(--muted);border-bottom:1px solid var(--border2);background:none}
.dec-t td{padding:9px 10px 9px 0;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere}
.dec-t .r{text-align:right;padding-right:22px}.dec-t time{color:var(--muted);white-space:nowrap}
.dec-t small{display:block;color:var(--muted);font-size:12px}
.dec-t button.ip{white-space:nowrap;border:0;background:none;padding:0;color:var(--accent-light);cursor:pointer;text-align:left}.dec-t button.ip:hover{text-decoration:underline}
#dec-more{margin-top:16px;height:38px;padding:0 16px}
.v{display:inline-block;border-radius:4px;padding:1px 7px;font-size:12.5px;white-space:nowrap}
.v-ban{background:var(--accent-bg);color:var(--accent-light)}.v-watch{background:var(--warn-bg);color:var(--warn-text)}.v-fail{background:var(--crit-bg);color:var(--crit-text)}.v-other{background:var(--border);color:var(--text)}
.dec-side section{margin-bottom:28px}
.cols{display:flex;align-items:flex-end;gap:2px;height:96px}
.cols div{flex:1;min-width:0;background:var(--accent);border-radius:2px 2px 0 0;min-height:2px}
.cols div:hover{background:var(--accent-light)}
.bar{display:block;width:100%;border:0;background:none;color:var(--text);padding:7px 0;text-align:left;cursor:pointer;font-size:13.5px}
.bar span{display:flex;justify-content:space-between;gap:10px}.bar span b{font-weight:600}
.bar small{display:block;color:var(--muted);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar i{display:block;height:4px;border-radius:2px;background:var(--accent);margin-top:5px}
.bar:hover span:first-child{color:var(--accent-light)}
.sim{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:40px;background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:22px 24px;margin-top:32px}
.sim h2{font-size:17px}.sim p{color:var(--text2);font-size:14px;max-width:60ch}
.sim label{display:block;margin-top:12px;font-size:14px}.sim-r input{display:block;width:100%;max-width:340px;margin-top:8px;accent-color:var(--accent)}
.sim input[type=checkbox]{accent-color:var(--accent);margin-right:7px;vertical-align:-1px}
.sim-out{align-self:center}.sim-big{font-size:26px;font-weight:600;font-stretch:110%;line-height:1.2}
.sim-bar{height:10px;border-radius:3px;background:var(--border);margin:14px 0;overflow:hidden}.sim-bar i{display:block;height:100%;background:var(--accent)}
.rep-cols{display:grid;grid-template-columns:240px minmax(0,1fr);gap:24px;align-items:start}
.rep-list{max-height:calc(100vh - 200px);overflow-y:auto}
.rep{display:block;width:100%;border:0;border-radius:6px;background:none;color:var(--text);text-align:left;padding:10px 12px;cursor:pointer}
.rep b{display:block;font-size:14px;font-weight:600}.rep span{font-size:13px;color:var(--muted)}
.rep:hover{background:var(--bg2)}.rep.on{background:var(--accent-bg)}.rep.on span{color:var(--text2)}
#rep-f{width:100%;height:calc(100vh - 180px);min-height:480px;border:1px solid var(--border);border-radius:8px;background:#edf2f3;color-scheme:light}
@media(max-width:1100px){.dec-cols{grid-template-columns:minmax(0,1fr)}.dec-side{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:0 28px}}
@media(max-width:760px){
 .sim,.rep-cols{grid-template-columns:minmax(0,1fr);gap:20px}.rep-list{display:flex;gap:6px;overflow-x:auto}.rep{width:auto;flex:0 0 auto}
 .filters input{max-width:none;flex-basis:100%}.filters .btn-primary{margin-left:0}
 .dec-t thead{display:none}.dec-t tr{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 10px;padding:11px 0;border-bottom:1px solid var(--border)}
 .dec-t td{border:0;padding:0}.dec-t td:nth-child(1){order:2;text-align:right}.dec-t td:nth-child(2){order:1}.dec-t td:nth-child(3){order:3}
 .dec-t td:nth-child(6){order:4;text-align:right}.dec-t td:nth-child(4),.dec-t td:nth-child(5){display:none}
}
"""


JS = r"""
// ── Écran Décisions ──
const DEC=(()=>{
  const src=document.getElementById('dec-data');
  if(!src)return null;
  const D=JSON.parse(src.textContent),$=id=>document.getElementById(id);
  const f={d:7,q:'',v:'',c:''};let shown=15,list=[];
  const esc=s=>String(s).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
  const net=ip=>ip.split('.').slice(0,3).join('.')+'.0/24';
  const plural=(n,a,b)=>n.toLocaleString('fr-FR')+'\u00a0'+(n<2?a:b);
  const when=t=>{const d=new Date(t*1000);return d.toLocaleDateString('fr-FR',{day:'2-digit',month:'2-digit'})+' '+d.toLocaleTimeString('fr-FR',{hour:'2-digit',minute:'2-digit'});};
  const grp=r=>D.verdicts[r[2]][1];
  function filter(){
    const min=Date.now()/1000-f.d*86400,q=f.q.trim().toLowerCase();
    list=D.rows.filter(r=>r[0]>=min&&(!f.v||grp(r)===f.v)&&(!f.c||D.lands[r[5]]===f.c)&&
      (!q||r[1].includes(q)||net(r[1])===q||D.isps[r[6]].toLowerCase().includes(q)));
  }
  function bars(el,items,pick){
    const top=Math.max(1,...items.map(i=>i.n));
    el.innerHTML=items.map((i,k)=>`<button class="bar" data-k="${k}"><span><b>${esc(i.t)}</b><span>${i.n}</span></span>${i.s?`<small>${esc(i.s)}</small>`:''}<i></i></button>`).join('')||'<p class="empty">Rien sur cette période.</p>';
    el.querySelectorAll('.bar').forEach(b=>{const i=items[b.dataset.k];b.querySelector('i').style.width=i.n/top*100+'%';b.onclick=()=>pick(i);});
  }
  function count(rows,key){const m=new Map();rows.forEach(r=>{const k=key(r);m.set(k,(m.get(k)||0)+1);});return m;}
  function render(){
    filter();
    const bans=list.filter(r=>grp(r)==='ban'),ips=new Set(bans.map(r=>r[1])).size;
    $('dec-sum').textContent=`${plural(list.length,'décision','décisions')}, dont ${plural(bans.length,'ban','bans')} sur ${plural(ips,'adresse','adresses')}.`;
    $('dec-b').innerHTML=list.slice(0,shown).map(r=>`<tr><td><time>${when(r[0])}</time></td><td><button class="ip" data-ip="${esc(r[1])}">${esc(r[1])}</button></td><td>${esc(D.lands[r[5]])}<small>${esc(D.isps[r[6]])}</small></td><td class="r">${r[3]}</td><td class="r">${r[4]||''}</td><td><span class="v v-${grp(r)}">${esc(D.verdicts[r[2]][0])}</span></td></tr>`).join('');
    $('dec-empty').hidden=list.length>0;
    const left=list.length-shown;$('dec-more').hidden=left<=0;$('dec-more').textContent=`Afficher ${Math.min(50,left)} de plus`;
    $('dec-reset').hidden=!(f.q||f.v||f.c);
    // Bans par jour
    const n=Math.max(7,f.d),day=t=>new Date(t*1000).toDateString(),per=count(bans,r=>day(r[0])),days=[];
    for(let i=n-1;i>=0;i--){const d=new Date();d.setDate(d.getDate()-i);days.push([d,per.get(d.toDateString())||0]);}
    const top=Math.max(1,...days.map(d=>d[1]));
    $('dec-days').innerHTML=days.map(d=>`<div title="${d[0].toLocaleDateString('fr-FR',{weekday:'short',day:'numeric',month:'short'})} : ${plural(d[1],'ban','bans')}"></div>`).join('');
    [...$('dec-days').children].forEach((e,i)=>e.style.height=days[i][1]/top*100+'%');
    // Réseaux : au moins 2 adresses différentes
    const nets=new Map();bans.forEach(r=>{const k=net(r[1]);if(!nets.has(k))nets.set(k,{t:k,s:D.isps[r[6]]||'Opérateur inconnu',set:new Set()});nets.get(k).set.add(r[1]);});
    bars($('dec-nets'),[...nets.values()].map(x=>({...x,n:x.set.size})).filter(x=>x.n>1).sort((a,b)=>b.n-a.n).slice(0,6),i=>{f.q=i.t;$('dec-q').value=i.t;go();});
    bars($('dec-lands'),[...count(bans,r=>D.lands[r[5]])].map(([t,n])=>({t,n})).sort((a,b)=>b.n-a.n).slice(0,6),i=>{f.c=i.t;$('dec-c').value=i.t;go();});
  }
  const go=()=>{shown=15;render();};
  $('dec-q').oninput=e=>{f.q=e.target.value;go();};
  $('dec-v').onchange=e=>{f.v=e.target.value;go();};
  $('dec-c').onchange=e=>{f.c=e.target.value;go();};
  document.querySelectorAll('#screen-decisions .seg button').forEach(b=>b.onclick=()=>{
    document.querySelectorAll('#screen-decisions .seg button').forEach(x=>x.classList.toggle('on',x===b));f.d=+b.dataset.d;go();});
  $('dec-reset').onclick=()=>{f.q=f.v=f.c='';$('dec-q').value=$('dec-v').value=$('dec-c').value='';go();};
  $('dec-more').onclick=()=>{shown+=50;render();};
  $('dec-b').onclick=e=>{const b=e.target.closest('button.ip');if(b)openWorkbench(b.dataset.ip);};
  $('dec-csv').onclick=()=>{
    const q=v=>{v=String(v);if(/^[=+\-@]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"';};
    const csv='\ufeff'+[['Date','Adresse','Pays','Opérateur','Score','Essais','Décision'],...list.map(r=>[when(r[0]),r[1],D.lands[r[5]],D.isps[r[6]],r[3],r[4],D.verdicts[r[2]][0]])].map(l=>l.map(q).join(';')).join('\r\n');
    const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download='decisions-soc.csv';a.click();URL.revokeObjectURL(a.href);
  };
  // Essai de la règle
  function sim(){
    const n=+$('sim-n').value,p=$('sim-p').checked,t=$('sim-t').checked;
    const run=(n,p,t)=>D.grey.filter(g=>g[0]>=n||(p&&g[1])||(t&&g[2])).length;
    const b=run(n,p,t),cur=run(3,true,true),all=D.grey.length;
    $('sim-nv').textContent=n===1?'1 essai':n+' essais';
    $('sim-big').textContent=plural(b,'adresse bannie','adresses bannies')+' sur '+all;
    $('sim-i').style.width=(all?b/all*100:0)+'%';
    $('sim-txt').textContent=(b===cur?'Même résultat que la règle en service. ':`${Math.abs(b-cur)} de ${b>cur?'plus':'moins'} que la règle en service. `)+plural(all-b,'autre serait surveillée.','autres seraient surveillées.');
  }
  ['sim-n','sim-p','sim-t'].forEach(i=>$(i).oninput=sim);
  render();sim();
  return {data:D,when,esc,grp};
})();

// ── Écran Rapports ──
document.querySelectorAll('.rep').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('.rep').forEach(x=>x.classList.toggle('on',x===b));
  document.getElementById('rep-f').src='rapports/'+b.dataset.f;
});

// ── Fiche d'une adresse : complétée avec 30 jours de décisions ──
const _wbBase=openWorkbench;
openWorkbench=function(ip){
  if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip))return;
  _wbHash='ip='+ip;
  _wbBase(ip);
  if(!DEC)return;
  const D=DEC.data,rows=D.rows.filter(r=>r[1]===ip),pre=ip.split('.').slice(0,3).join('.')+'.';
  if(!rows.length){document.getElementById('wb-geo').textContent='Aucune décision sur cette adresse en 30 jours.';return;}
  document.getElementById('wb-history').innerHTML=rows.slice(0,30).map(r=>`<tr><td>${DEC.when(r[0])}</td><td><span class="v v-${DEC.grp(r)}">${DEC.esc(D.verdicts[r[2]][0])}</span></td><td>${r[3]}</td></tr>`).join('');
  const near=new Set(D.rows.filter(r=>r[1].startsWith(pre)&&r[1]!==ip&&DEC.grp(r)==='ban').map(r=>r[1])).size;
  document.getElementById('wb-geo').textContent=D.lands[rows[0][5]]+', '+(D.isps[rows[0][6]]||'opérateur inconnu').replace(/[.,]+$/,'')+'. '+
    (near?`${near} autre${near>1?'s':''} adresse${near>1?'s':''} du même réseau bannie${near>1?'s':''} en 30 jours.`:'Aucune autre adresse de ce réseau bannie en 30 jours.');
  const last=DEC.grp(rows[0]),sEl=document.getElementById('wb-status');
  document.getElementById('wb-score').textContent=rows[0][3]+'/100';
  sEl.textContent=D.verdicts[rows[0][2]][0];sEl.style.color=last==='ban'?'var(--crit-text)':'';
  if(last==='ban'){
    const old=document.querySelector('#wb-actions .btn-danger');
    if(old){old.textContent='Débannir';old.className='btn-success';old.onclick=()=>unbanIP(ip);}
  }
  if(document.getElementById('wb-attempts').textContent==='N/A')document.getElementById('wb-attempts').textContent=rows[0][4]||'0';
};

// ── Adresse de page par écran : liens depuis les mails, bouton Précédent ──
let _wbHash='',_fromPop=false;
const _ssBase=showScreen;
showScreen=function(id){
  if(!document.getElementById('screen-'+id))return;
  _ssBase(id);
  if(id==='rapports'){const fr=document.getElementById('rep-f');if(fr&&!fr.src)fr.src=fr.dataset.src;}
  const h='#'+(id==='workbench'?_wbHash:id);
  if(!_fromPop&&h!=='#'&&location.hash!==h)history.pushState(null,'',h);
  if(!_fromPop)window.scrollTo(0,0);
};
function openHash(){
  const h=decodeURIComponent(location.hash.slice(1));
  _fromPop=true;
  try{if(h.startsWith('ip='))openWorkbench(h.slice(3));else showScreen(h||'overview');}finally{_fromPop=false;}
}
window.addEventListener('popstate',openHash);
if(location.hash)setTimeout(openHash,0);
"""
