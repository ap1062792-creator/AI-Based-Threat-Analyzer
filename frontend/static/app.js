const $=id=>document.getElementById(id);
const tok=localStorage.token; if(!tok) location='/';
const H={Authorization:'Bearer '+tok,'Content-Type':'application/json'};
const COL={Safe:'#16a36a',Suspicious:'#e8a317',Dangerous:'#d62839'};
const CATCOL={benign:'#16a36a',phishing:'#d62839',malware:'#7b2cbf',defacement:'#e8a317','suspicious-pattern':'#0d4c80',unknown:'#6b7c8f'};
let charts={};
async function api(p,o={}){const r=await fetch('/api/'+p,{headers:H,...o});if(r.status==401){localStorage.clear();location='/'}const d=await r.json();if(!r.ok)throw new Error(d.detail?.[0]?.msg||d.detail||'Error');return d}
const u=JSON.parse(localStorage.user||'{}');$('uname').textContent=u.name||'';$('uemail').textContent=u.email||'';
function logout(){fetch('/api/logout',{method:'POST',headers:H}).finally(()=>{localStorage.clear();location='/'})}
function show(v){['dash','hist'].forEach(x=>{$('v-'+x).classList.toggle('hide',x!=v)});
 document.querySelectorAll('aside nav a').forEach(a=>a.classList.toggle('on',a.dataset.v==v));
 $('h1').textContent=v=='dash'?'Security Dashboard':'Scan History'; if(v=='hist')loadHist()}
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmt=d=>new Date(d).toLocaleString([], {dateStyle:'medium',timeStyle:'short'});
function mk(id,cfg){charts[id]?.destroy();charts[id]=new Chart($(id),cfg)}
Chart.defaults.font.family="'Plus Jakarta Sans',sans-serif";Chart.defaults.color='#6b7c8f';

function rows(list){return `<table><tr><th>URL</th><th>Verdict</th><th>Score</th><th>Category</th><th>Scanned</th></tr>`+list.map(r=>
 `<tr class="click" onclick="openScan(${r.id})"><td class="u mono">${esc(r.url)}</td><td><span class="pill p-${r.verdict}">${r.verdict}</span></td>
 <td><span class="bar"><i style="width:${r.safety_score}%;background:${COL[r.verdict]}"></i></span>${r.safety_score}</td><td>${r.category}</td><td>${fmt(r.created_at)}</td></tr>`).join('')+`</table>`||''}
async function loadHist(){const h=await api('history');$('histT').innerHTML=h.length?rows(h):'<p style="color:var(--mute)">No scans yet.</p>'}

async function loadStats(){
 const s=await api('stats');
 $('mnote').innerHTML=s.model_ready?'':'<div class="note">⚠ ML model not trained yet — using rule-based analysis only. Run <b>python backend/train_model.py</b> for full accuracy.</div>';
 $('k1').textContent=s.total;$('k2').textContent=s.verdicts.Safe;$('k3').textContent=s.verdicts.Suspicious;$('k4').textContent=s.verdicts.Dangerous;
 $('avg').textContent=s.total?'avg '+s.avg_score:'';
 mk('c1',{type:'doughnut',data:{labels:['Safe','Suspicious','Dangerous'],datasets:[{data:Object.values(s.verdicts),backgroundColor:Object.values(COL),borderWidth:3,borderColor:'#fff'}]},
  options:{maintainAspectRatio:false,cutout:'66%',plugins:{legend:{position:'bottom',labels:{usePointStyle:true}}}}});
 mk('c2',{type:'line',data:{labels:s.recent_scores.map((_,i)=>'#'+(i+1)),datasets:[{label:'Safety score',data:s.recent_scores.map(x=>x.score),borderColor:'#07385f',backgroundColor:'#07385f22',fill:true,tension:.35,pointBackgroundColor:s.recent_scores.map(x=>x.score>=75?COL.Safe:x.score>=45?COL.Suspicious:COL.Dangerous),pointRadius:5}]},
  options:{maintainAspectRatio:false,scales:{y:{min:0,max:100,grid:{color:'#eef2f6'}},x:{grid:{display:false}}},plugins:{legend:{display:false}}}});
 const cats=Object.keys(s.categories);
 mk('c3',{type:'bar',data:{labels:cats,datasets:[{data:cats.map(c=>s.categories[c]),backgroundColor:cats.map(c=>CATCOL[c]||'#888'),borderRadius:8}]},
  options:{indexAxis:'y',maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{grid:{color:'#eef2f6'},ticks:{precision:0}},y:{grid:{display:false}}}}});
 const h=await api('history');$('recent').innerHTML=h.length?rows(h.slice(0,6)):'<p style="color:var(--mute)">No scans yet — paste a URL above to get started.</p>';
}

async function doScan(){
 const v=$('url').value.trim();if(!v)return;$('serr').textContent='';
 $('sb').innerHTML='<span class="spin"></span> &nbsp;Scanning';$('sb').disabled=true;
 try{const r=await api('scan',{method:'POST',body:JSON.stringify({url:v})});render(r);loadStats()}
 catch(e){$('serr').textContent=e.message}
 $('sb').textContent='Scan now';$('sb').disabled=false}
async function openScan(id){const r=await api('scans/'+id);show('dash');render(r);window.scrollTo({top:0,behavior:'smooth'})}

function render(r){
 const c=COL[r.verdict],probs=r.ml.probabilities||{},vt=r.threat_intel.virustotal,gs=r.threat_intel.safe_browsing;
 const intel=(n,o,txt)=>`<div><b>${n}</b><br>${o.enabled?txt:'<small>Not configured — add API key in .env</small>'}</div>`;
 $('report').innerHTML=`<div class="report grid g2">
 <div class="card"><h3>Threat report <span class="noprint"><button class="btn ghost" style="padding:6px 12px" onclick="window.print()">🖨 Print / PDF</button></span></h3>
  <div class="rhead"><div class="gauge"><canvas id="cg"></canvas><div class="n"><b style="color:${c}">${r.safety_score}</b><span>SAFETY SCORE / 100</span></div></div>
  <div style="flex:1;min-width:220px"><span class="pill p-${r.verdict}">${r.verdict==='Safe'?'✔':'⚠'} ${r.verdict.toUpperCase()}</span>
   <div class="url mono">${esc(r.url)}</div><small style="color:var(--mute)">Category: <b>${r.category}</b> · Risk ${r.risk_percent}% · Rule-based risk ${r.heuristic_risk}%${r.scanned_at?' · '+fmt(r.scanned_at):''}</small></div></div>
  <h3 style="margin-top:22px">Recommendations</h3><ul class="rec">${r.recommendations.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>
  <h3 style="margin-top:18px">Threat intelligence</h3><div class="intel">
   ${intel('VirusTotal',vt,vt.status==='ok'?`${vt.malicious} malicious · ${vt.suspicious} suspicious · ${vt.harmless} harmless engines`:vt.status)}
   ${intel('Google Safe Browsing',gs,gs.status==='ok'?(gs.flagged?'⚠ Flagged: '+gs.threats.join(', '):'✔ No threats listed'):gs.status)}</div></div>
 <div class="grid"><div class="card"><h3>ML class probabilities</h3>${r.ml.available?'<div style="height:190px"><canvas id="cp"></canvas></div>':'<p style="color:var(--mute)">Model not trained yet.</p>'}</div>
 <div class="card"><h3>Security checks</h3><div class="checks">${r.checks.map(k=>`<div class="chk"><span class="d ${k.status}"></span><div><b>${k.name}</b><small>${esc(k.detail)}</small></div></div>`).join('')}</div></div></div></div>`;
 mk('cg',{type:'doughnut',data:{datasets:[{data:[r.safety_score,100-r.safety_score],backgroundColor:[c,'#e9eef4'],borderWidth:0}]},
  options:{rotation:-110,circumference:220,cutout:'80%',plugins:{legend:{display:false},tooltip:{enabled:false}},events:[]}});
 if(r.ml.available){const k=Object.keys(probs);mk('cp',{type:'bar',data:{labels:k,datasets:[{data:k.map(x=>+(probs[x]*100).toFixed(1)),backgroundColor:k.map(x=>CATCOL[x]),borderRadius:8}]},
  options:{indexAxis:'y',maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{x:{max:100,grid:{color:'#eef2f6'},ticks:{callback:v=>v+'%'}},y:{grid:{display:false}}}}})}
}
loadStats();
