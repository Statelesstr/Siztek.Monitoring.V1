let monitor=null,customers=[],collectors=[],page=(location.hash||'#overview').slice(1);const $=s=>document.querySelector(s);const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=d=>d?new Date(d).toLocaleString('en-US'):'—'; const sev=s=>/critical|failed|error/i.test(s||'')?'crit':/warn/i.test(s||'')?'warn':'ok';
async function api(url,opt){const r=await fetch(url,{cache:'no-store',...opt});if(!r.ok)throw new Error(url+': HTTP '+r.status+' '+(await r.text()).slice(0,250));const body=await r.text();if(!body.trim())throw new Error(url+': HTTP '+r.status+' ama API bos yanit dondu');try{return JSON.parse(body)}catch(e){throw new Error(url+': Gecersiz JSON yaniti ('+e.message+')')}}
// V3: refresh only the visible screen and avoid duplicate dashboard requests.
let loadInProgress=false;
async function load(){
 if(loadInProgress)return;
 loadInProgress=true;
 try{
  const result=await Promise.allSettled([api('/api/central/customers'),api('/api/central/collectors')]);
  customers=result[0].status==='fulfilled'?result[0].value:[];
  collectors=result[1].status==='fulfilled'?result[1].value:[];
  if(!selectedCustomer && customers.length)selectedCustomer=customers[0].CustomerId;
  if(selectedCustomer && !customers.some(c=>String(c.CustomerId)===String(selectedCustomer)))selectedCustomer=customers[0]?.CustomerId||null;
  errors=result.map((r,i)=>r.status==='rejected'?['Customer','Collector'][i]+': '+r.reason.message:null).filter(Boolean);
  if(page==='overview'){render();await loadOverview();}
  else if(page==='monitoring'||page==='events')await loadCustomerDashboard();
  else render();
 }finally{loadInProgress=false;}
}
let dashboardRequest=0;
let centralOverview=null,overviewRequest=0;
async function loadOverview(){
 const request=++overviewRequest;
 const ids=customers.map(c=>c.CustomerId);
 if(!ids.length){centralOverview={entries:[],errors:[]};if(page==='overview')render();return;}
 const results=[];
 for(let i=0;i<ids.length;i+=4){
  const batch=await Promise.allSettled(ids.slice(i,i+4).map(id=>api('/api/dashboard?customerId='+encodeURIComponent(id))));
  results.push(...batch);
  if(request!==overviewRequest)return;
 }
 centralOverview={entries:customers.map((customer,i)=>({customer,data:results[i].status==='fulfilled'?results[i].value:null,error:results[i].status==='rejected'?results[i].reason.message:null})),errors:results.filter(r=>r.status==='rejected').map(r=>r.reason.message)};
 if(page==='overview')render();
}
function overviewCustomer(id){selectedCustomer=id;monitor=null;window.go('monitoring');loadCustomerDashboard()}

async function loadCustomerDashboard(){
 const request=++dashboardRequest;
 const id=selectedCustomer;
 if(!id){monitor=null;render();return;}
 try{
  const data=await api('/api/dashboard?customerId='+encodeURIComponent(id));
  if(request!==dashboardRequest)return;
  monitor=data;
 }catch(e){
  if(request!==dashboardRequest)return;
  monitor=null;errors.push('Monitoring: '+e.message);
 }
 render();
}

function kpi(t,v,s,k=''){return `<article class="kpi ${k}"><span>${t}</span><strong>${v}</strong><small>${s}</small></article>`}
function status(x){const s=String(x||'Pending'),k=/online|healthy|active/i.test(s)?'ok':/critical|offline|failed/i.test(s)?'crit':'warn';return `<span class="status ${k}"><i></i>${esc(s)}</span>`}
let homeTop=5,homePeriod='24h';
const homeColors=['#f0646b','#ffae57','#6e8cff','#43c8bf','#ae82e8','#e0c46e','#7ca4c5','#e886a9','#73b987','#a2a7bd'];
function homeDate(value){const d=new Date(value||'');return Number.isFinite(d.getTime())?d.getTime():0}
function eventCount(event){return Number(homePeriod==='24h'?event.count24h:homePeriod==='7d'?event.count7d:event.repeatCount)||0;}
function homeWithin(value){const t=homeDate(value);return t>0&&t>=Date.now()-({ '24h':86400000,'7d':604800000,'30d':2592000000}[homePeriod]||86400000)}
function homeGo(customerId,target){selectedCustomer=customerId;monitor=null;if(target==='events'){window.go('events')}else{monitoringSection=target;window.go('monitoring')}loadCustomerDashboard()}
function homeTopChange(n){homeTop=Number(n);render()}
function homePeriodChange(n){homePeriod=n;render()}
function homeRank(kind){return (centralOverview?.entries||[]).filter(x=>x.data).map(x=>{
 const d=x.data,id=x.customer.CustomerId,name=x.customer.CustomerName;
 let value=0;
 if(kind==='events')value=(d.events||[]).filter(e=>homeWithin(e.timestamp)).reduce((n,e)=>n+eventCount(e),0);
 if(kind==='metrics'){
  value+=(d.windows||[]).filter(w=>Math.max(Number(w.cpu)||0,Number(w.ram)||0,...(w.disks||[]).map(y=>Number(y.used)||0))>=90).length;
  value+=(d.hardware||[]).filter(h=>/critical|failed|error|degraded/i.test(h.health||'')).length;
  value+=(d.vmware?.hosts||[]).filter(h=>/red|critical|error|failed/i.test(h.health||h.overallStatus||'')).length;
 }
 if(kind==='backup')value=(d.backups||[]).filter(b=>/fail|error/i.test(b.result||b.state||'')&&homeWithin(b.timestamp||b.lastEnd||b.lastStart)).length;
 return {id,name,value};
 }).filter(x=>x.value>0).sort((a,b)=>b.value-a.value).slice(0,homeTop)}
function homeEmpty(){return '<div class="home-chart-empty">No matching data</div>'}
function homeBars(rows){if(!rows.length)return homeEmpty();const max=Math.max(...rows.map(x=>x.value),1);return `<div class="home-bars">${rows.map((r,i)=>`<button class="home-bar" title="${esc(r.name)}: ${r.value}" onclick="homeGo(${Number(r.id)},'events')"><span class="home-label">${esc(r.name)}</span><span class="home-bartrack"><i style="width:${Math.max(3,r.value/max*100)}%;background:${homeColors[i%homeColors.length]}"></i></span><strong>${r.value.toLocaleString()}</strong></button>`).join('')}</div>`}
function homeColumns(rows){if(!rows.length)return homeEmpty();const max=Math.max(...rows.map(x=>x.value),1);return `<div class="home-columns">${rows.map((r,i)=>`<button class="home-column" title="${esc(r.name)}: ${r.value}" onclick="homeGo(${Number(r.id)},'home')"><strong>${r.value}</strong><span class="home-column-area"><i style="height:${Math.max(6,r.value/max*100)}%;background:${homeColors[(i+2)%homeColors.length]}"></i></span><small>${esc(r.name)}</small></button>`).join('')}</div>`}
function homeLollipop(rows){if(!rows.length)return homeEmpty();const max=Math.max(...rows.map(x=>x.value),1);return `<div class="home-lollipops">${rows.map((r,i)=>`<button class="home-lollipop" onclick="homeGo(${Number(r.id)},'backup')" title="${esc(r.name)}: ${r.value}"><span>${esc(r.name)}</span><span class="home-lollipop-track"><i style="width:${r.value/max*100}%;background:${homeColors[(i+1)%homeColors.length]}"></i><b style="left:${r.value/max*100}%;background:${homeColors[(i+1)%homeColors.length]}"></b></span><strong>${r.value}</strong></button>`).join('')}</div>`}
function homeInvType(x){const c=String(x.category||'').toLowerCase(),os=String(x.os||'').toLowerCase();if(/esxi|vmware host|hypervisor/.test(c)||/esxi/.test(os))return 'VMware ESXi';if(/physical|hardware|bare.?metal/.test(c))return 'Physical Server';if(/linux|ubuntu|debian|centos|red hat|rhel|suse/.test(os))return /virtual|vm/.test(c)?'Linux VM':'Linux Server';if(/windows/.test(os))return /virtual|vm/.test(c)?'Windows VM':'Windows Server';if(/virtual|vm/.test(c))return 'Other VM';return x.category||'Other'}
function homeInventory(data){const counts=new Map();for(const e of data){for(const x of e.data?.inventory||[]){const type=homeInvType(x);counts.set(type,(counts.get(type)||0)+1)}}return [...counts].map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value)}
function homeHealthDistribution(items){const states=['Online','Stale','Error','Unknown'];const counts=new Map(states.map(x=>[x,0]));for(const item of items){const raw=String(item.healthStatus||'Unknown').trim().toLowerCase();const state=states.find(x=>x.toLowerCase()===raw)||'Unknown';counts.set(state,counts.get(state)+1)}return [...counts].filter(([,value])=>value>0).map(([name,value])=>({name,value}))}
function homeDonut(rows,compact=false){const total=rows.reduce((n,r)=>n+r.value,0);if(!total)return homeEmpty();let pos=0;const stops=rows.map((r,i)=>{const start=pos;pos+=r.value/total*100;return `${homeColors[i%homeColors.length]} ${start}% ${pos}%`}).join(',');return `<div class="home-donut-layout ${compact?'compact':''}"><button class="home-donut" style="background:conic-gradient(${stops})" onclick="goPage('inventory')" title="Open Inventory"><span><b>${total.toLocaleString()}</b><small>Systems</small></span></button><div class="home-legend">${rows.slice(0,9).map((r,i)=>`<button onclick="goPage('inventory')" title="Open Inventory"><i style="background:${homeColors[i%homeColors.length]}"></i><span>${esc(r.name)}</span><b>${r.value}</b></button>`).join('')}</div></div>`}
function homeSystemTotals(entries){
 let discovered=0,monitored=0;
 for(const entry of entries){const d=entry.data;if(!d)continue;
  discovered+=(d.inventory||[]).length;
  // Count metric-producing sources, not merely inventory status flags.
  // Windows, iDRAC/physical hardware and ESXi are separate monitoring sources.
  const sourceKeys=new Set();
  const add=(kind,rows,identify)=>{for(const row of rows||[]){
   const id=String(identify(row)||'').trim().toLowerCase();
   if(id)sourceKeys.add(kind+':'+id);
  }};
  add('windows',d.windows,x=>x.deviceId||x.ip||x.hostName);
  add('hardware',d.hardware,x=>x.deviceId||x.ip||x.hostName);
  add('esxi',d.vmware?.hosts,x=>x.endpoint||x.deviceId||x.ip||x.hostName);
  monitored+=sourceKeys.size;
 }
 return {discovered,monitored};
}
function homeGoBackup(){monitoringSection='backup';goPage('monitoring')}
function homeCriticalBackupFailures(entries){
 let count=0;
 for(const entry of entries){const d=entry.data;if(!d)continue;
  count+=(d.backups||[]).filter(b=>/fail|error/i.test(String(b.result||b.state||''))&&homeWithin(b.lastEnd||b.timestamp||b.lastStart)).length;
 }
 return count;
}
function homeHealth(entries){let total=0,eventHosts=new Set(),metricHosts=new Set();for(const x of entries){const d=x.data;if(!d)continue;total+=Number(d.summary?.inventory)||0;const id=x.customer.CustomerId;
 for(const e of d.events||[]){if(homeWithin(e.timestamp)&&sev(e.level)==='crit')eventHosts.add(id+':'+String(e.deviceId||e.hostName||e.source||'unknown'))}
 for(const w of d.windows||[]){if(Math.max(Number(w.cpu)||0,Number(w.ram)||0,...(w.disks||[]).map(z=>Number(z.used)||0))>=90)metricHosts.add(id+':'+String(w.deviceId||w.hostName||'unknown'))}
 for(const h of d.hardware||[]){if(/critical|failed|error|degraded/i.test(h.health||''))metricHosts.add(id+':'+String(h.deviceId||h.hostName||'unknown'))}
 for(const h of d.vmware?.hosts||[]){if(/red|critical|error|failed/i.test(h.health||h.overallStatus||''))metricHosts.add(id+':'+String(h.deviceId||h.hostName||'unknown'))}
 }return {total,events:eventHosts.size,metrics:metricHosts.size}}
function uptimeValues(entries){
 const groups={os:[],vmware:[]};
 for(const entry of entries){const d=entry.data;if(!d)continue;
  const seenWindows=new Set(),seenHosts=new Set();
  for(const w of d.windows||[]){const key=String(w.deviceId||w.ip||w.hostName||'').toLowerCase();if(!key||seenWindows.has(key))continue;seenWindows.add(key);const n=Number(w.uptime);if(w.uptime!=null&&Number.isFinite(n)&&n>=0)groups.os.push(n/24)}
  for(const h of d.vmware?.hosts||[]){const key=String(h.endpoint||h.deviceId||h.hostName||'').toLowerCase();if(!key||seenHosts.has(key))continue;seenHosts.add(key);const n=Number(h.uptimeSeconds);if(h.uptimeSeconds!=null&&Number.isFinite(n)&&n>=0)groups.vmware.push(n/86400)}
 }
 return groups;
}
function uptimeGauges(entries,scope='central',inline=false){
 const values=uptimeValues(entries);
 const specs=[['os','Windows O/S','#3989e5','windows'],['vmware','VMware ESXi','#18b8a7','vmware']];
 return `${inline?'':`<section class="home-uptime"><div class="home-chart-head"><h3>Infrastructure Uptime</h3><span>Last collected uptime · ${scope==='central'?'All Customers':'Selected Customer'} · Metric sources only</span></div><div class="home-uptime-grid">`}${specs.map(([key,name,color,target])=>{const a=values[key],avg=a.length?a.reduce((x,y)=>x+y,0)/a.length:null;const value=avg===null?'N/A':avg.toFixed(1)+' gün';return `<button class="home-uptime-gauge" onclick="${scope==='central'?`goPage('monitoring')`:`goPage('${target}')`}" title="${name}: ${a.length} monitored sources"><span class="home-uptime-name" style="color:${color}">${name}</span><span class="home-uptime-ring" style="--gauge-color:${color}"><span><strong>${value}</strong><small>Avg uptime</small></span></span><span class="home-uptime-count">${a.length} sources</span></button>`}).join('')}${inline?'':'</div></section>'}`;
}
function overview(){
 const entries=centralOverview?.entries||[],ready=centralOverview!==null,complete=ready&&entries.every(x=>!!x.data);
 const health=homeHealth(entries),systems=homeSystemTotals(entries),backupFailures=homeCriticalBackupFailures(entries),online=collectors.filter(x=>/online/i.test(x.Status)).length;
 const eventRows=homeRank('events'),metricRows=homeRank('metrics'),backupRows=homeRank('backup');
 const totalCritical=entries.reduce((n,x)=>n+(x.data?.events||[]).filter(e=>sev(e.level)==='crit'&&homeWithin(e.timestamp)).length,0);
 const criticalOccurrences=entries.reduce((n,x)=>n+(x.data?.events||[]).filter(e=>sev(e.level)==='crit'&&homeWithin(e.timestamp)).reduce((sum,e)=>sum+eventCount(e),0),0);
 return `<div class="toolbar"><div><h2>Infrastructure Overview</h2><p>All Customers · Central Monitoring</p></div><button class="primary" onclick="openModal()">+ New Customer</button></div>
 <section class="kpis home-kpis home-summary-six">${kpi('CUSTOMERS',customers.length,'Active customers')}${`<article class="kpi home-system-totals"><span>INFRASTRUCTURE SYSTEMS</span><div class="home-system-counts"><div><strong>${ready?systems.discovered:'…'}</strong><small>Discovered Systems</small></div><div><strong>${ready?systems.monitored:'…'}</strong><small>Monitored Systems</small></div></div></article>`}
 <article class="kpi home-kpi-link" onclick="go('collectors')" role="button" tabindex="0" onkeydown="if(event.key==='Enter')go('collectors')"><span>COLLECTORS ONLINE</span><strong>${online} / ${collectors.length}</strong><small>Open Collectors ↗</small></article>${kpi('CRITICAL EVENTS',ready?totalCritical:'…',ready?`${criticalOccurrences.toLocaleString()} occurrences · ${homePeriod}`:homePeriod, totalCritical?'crit':'')}${uptimeGauges(entries,'central',true)}</section>
 ${centralOverview?.errors?.length?'<div class="notice">Some customer data is unavailable. Totals may be incomplete: '+centralOverview.errors.map(esc).join(' | ')+'</div>':''}
 <div class="home-controls"><h2>Customer Rankings</h2><div class="home-control-buttons"><div class="home-toggle">${[5,10].map(n=>`<button class="${homeTop===n?'active':''}" onclick="homeTopChange(${n})">Top ${n}</button>`).join('')}</div><div class="home-toggle">${[['24h','24h'],['7d','7d'],['30d','30d']].map(([v,t])=>`<button class="${homePeriod===v?'active':''}" onclick="homePeriodChange('${v}')">${t}</button>`).join('')}</div></div></div>
 <section class="home-chart-grid"><article class="home-chart-card"><div class="home-chart-head"><h3>Top Events</h3><span>↗ Events</span></div>${ready?homeBars(eventRows):homeEmpty()}</article>
 <article class="home-chart-card"><div class="home-chart-head"><h3>Top Metric Alerts</h3><span>↗ Monitoring</span></div>${ready?homeColumns(metricRows):homeEmpty()}</article>
 <article class="home-chart-card"><div class="home-chart-head"><h3>Top Failed Backups</h3><span>↗ Backup</span></div>${ready?homeLollipop(backupRows):homeEmpty()}</article>
 <article class="home-chart-card"><div class="home-chart-head"><h3>Total Inventory Distribution</h3><span>↗ Inventory</span></div>${ready?homeDonut(homeInventory(entries)):homeEmpty()}</article></section>
 <article class="home-chart-card home-health-card"><div class="home-chart-head"><h2>Systems Health</h2><span>Critical impact · ${esc(homePeriod)}</span></div><div class="home-health-stats"><button onclick="homeGoBackup()"><b class="${backupFailures?'home-red':'home-green'}">${ready?backupFailures:'…'}</b><small>Critical Backup Failures</small></button><button onclick="go('events')"><b class="home-red">${health.events}</b><small>Systems with Critical Events</small></button><button onclick="goPage('home')"><b class="home-amber">${health.metrics}</b><small>Systems with Critical Metrics</small></button></div></article>`;
}
function customerRows(a){return a.length?`<div class="rows">${a.map(x=>{
 const entry=centralOverview?.entries.find(y=>String(y.customer.CustomerId)===String(x.CustomerId));
 const data=entry?.data, online=Number(x.OnlineCollectors)||0, count=Number(x.CollectorCount)||0;
 const alerts=(data?.events||[]).filter(e=>sev(e.level)==='crit').length;
 const state=entry?.error?'Data unavailable':!entry?'Loading':!count?'Not configured':!online?'Offline':alerts?'Critical':'Online';
 return `<button class="row home-customer" onclick="overviewCustomer(${x.CustomerId})"><div><b>${esc(x.CustomerName)}</b><small>${x.SiteCount||0} site · ${count} collector · ${data?(Number(data.summary?.inventory)||0):'—'} systems · ${data?alerts:'—'} critical</small></div><div>${status(state)}<span class="arrow">›</span></div></button>`}).join('')}</div>`:`<div class="empty"><b>No customers found</b><span>Create the first customer to get started.</span></div>`}
function customersPage(){return `<div class="toolbar"><div><h2>Customers</h2><p>Customer, location ve Collector yönetimi</p></div><button class="primary" onclick="openModal()">+ New Customer</button></div><div class="panel"><div class="search"><input id="customerSearch" placeholder="Customer ara..." oninput="filterCustomers()"></div><div id="customerList">${customerTable(customers)}</div></div>`}
function customerTable(a){return a.length?`<div class="tablewrap"><table><thead><tr><th>Customer</th><th>Site</th><th>Collector</th><th>Online</th><th>Created</th><th></th></tr></thead><tbody>${a.map(x=>`<tr><td><b>${esc(x.CustomerName)}</b><small>${esc(x.Notes||'')}</small></td><td>${x.SiteCount||0}</td><td>${x.CollectorCount||0}</td><td>${x.OnlineCollectors||0}</td><td>${fmt(x.CreatedAt)}</td><td><button class="link" onclick="customerDetail(${x.CustomerId})">Details ›</button></td></tr>`).join('')}</tbody></table></div>`:'<div class="empty"><b>No customers found</b></div>'}
window.filterCustomers=()=>{const q=$('#customerSearch').value.toLowerCase();$('#customerList').innerHTML=customerTable(customers.filter(x=>String(x.CustomerName).toLowerCase().includes(q)))};
async function customerDetail(id){const d=await api('/api/central/customers/'+id);page='customer-detail';location.hash='customer-detail';$('#pageTitle').textContent=d.customer.CustomerName;$('#crumb').textContent='Customers / '+d.customer.CustomerName;$('#content').innerHTML=`<div class="toolbar"><div><button class="back" onclick="go('admin')">‹ Customers</button><h2>${esc(d.customer.CustomerName)}</h2><p>${esc(d.customer.Notes||'Customer altyapısı ve locationları')}</p></div><button class="primary" disabled title="Sonraki adım">+ Site / Collector Ekle</button></div><section class="kpis">${kpi('LOKASYON',new Set(d.sites.map(x=>x.SiteId)).size,'Active sites')}${kpi('COLLECTOR',d.sites.filter(x=>x.CollectorId).length,'Registered')}${kpi('ONLINE',d.sites.filter(x=>/online/i.test(x.Status||'')).length,'Collector')}${kpi('ALARM','—','After site mapping')}</section><div class="panel"><div class="panelhead"><div><h3>Sites</h3><p>Site → Collector → sistemler</p></div></div><div class="sitecards">${d.sites.map(x=>`<article class="site"><div class="sitehead"><div><h3>${esc(x.SiteName)}</h3><span>${esc(x.CollectorName||'No collector')}</span></div>${status(x.Status||'Pending')}</div><dl><div><dt>Collector ID</dt><dd>${esc(x.CollectorId||'—')}</dd></div><div><dt>Last connection</dt><dd>${fmt(x.LastHeartbeat)}</dd></div></dl><div class="siteactions">${x.CollectorId?`<a class="ghostbtn" href="/api/central/collectors/${x.CollectorId}/config">Collector TXT</a>`:''}<button class="primary small" onclick="siteMonitor('${esc(x.SiteName)}')">Open Site ›</button></div></article>`).join('')}</div></div>`}
function collectorsPage(){return `<div class="toolbar"><div><h2>Collectors</h2><p>All registered collectors</p></div></div><div class="panel">${collectors.length?`<div class="tablewrap"><table><thead><tr><th>Collector</th><th>Customer</th><th>Site</th><th>Status</th><th>Last Heartbeat</th><th>Setup</th></tr></thead><tbody>${collectors.map(x=>`<tr><td><b>${esc(x.CollectorName)}</b><small>${esc(x.CollectorId)}</small></td><td>${esc(x.CustomerName)}</td><td>${esc(x.SiteName)}</td><td>${status(x.Status)}</td><td>${fmt(x.LastHeartbeat)}</td><td><a class="link" href="/api/central/collectors/${x.CollectorId}/config">Download TXT</a></td></tr>`).join('')}</tbody></table></div>`:'<div class="empty"><b>No collectors found</b></div>'}</div>`}
function alarmRows(a){return a.length?`<div class="rows">${a.map(x=>`<div class="alarm"><i class="${sev(x.level)}"></i><div><b>${esc(x.hostName||x.deviceId||x.source||'System')}</b>${x.ip?`<small>Main IP: ${esc(x.ip)}</small>`:''}<small>${esc(x.message||x.source||x.logName||'Event')} • ${fmt(x.timestamp)}</small></div><span class="status ${sev(x.level)}">${esc(x.level||'Warning')}</span></div>`).join('')}</div>`:'<div class="empty compact"><b>No active alerts</b></div>'}
function alarms(){return `<div class="toolbar"><div><h2>Alarmlar</h2><p>Central critical events and warnings</p></div></div><div class="panel">${alarmRows((monitor?.events||[]).filter(x=>sev(x.level)!=='ok'))}</div>`}
function systems(){const s=monitor?.summary||{};return `<div class="toolbar"><div><h2>Systemler</h2><p>Central tarafından görülen toplam altyapı</p></div></div><section class="kpis">${kpi('ENVANTER',s.inventory||0,'Toplam')}${kpi('WINDOWS',monitor?.windows?.length||0,'Server')}${kpi('HARDWARE',monitor?.hardware?.length||0,'Fiziksel')}${kpi('BACKUP',monitor?.backups?.length||0,'Job / Object')}</section><div class="panel"><div class="empty"><b>System görünümü müşteri/location eşlemesiyle tamamlanacak</b><span>Mevcut monitoring datasetleri korunuyor.</span></div></div>`}
function admin(){return `<div class="toolbar"><div><h2>Management</h2><p>Central Platform settings</p></div></div><div class="panel settings"><h3>Provisioning</h3><p>V1: Central stores unique Customer / Site / Collector identifiers in SQL and generates the Collector setup TXT.</p><div class="rule"><b>Setup requirement</b><span>Collector installation requires a valid Central TXT configuration file.</span></div></div>`}
function siteMonitor(name){$('#pageTitle').textContent=name;$('#crumb').textContent='Customer / Site / Monitoring';$('#content').innerHTML=`<div class="toolbar"><div><button class="back" onclick="history.back()">‹ Back to Site</button><h2>${esc(name)}</h2><p>Monitoring detayları</p></div></div><div class="tabs"><button class="active">Genel</button><button>ESXi / vCenter</button><button>Windows</button><button>Veeam</button><button>Alarmlar</button><button>Collector</button></div><section class="kpis">${kpi('WINDOWS',monitor?.windows?.length||0,'Server')}${kpi('HARDWARE',monitor?.hardware?.length||0,'Server')}${kpi('VMWARE',Array.isArray(monitor?.vmware)?monitor.vmware.length:0,'Object')}${kpi('BACKUP',monitor?.backups?.length||0,'Job')}</section><div class="panel"><div class="empty"><b>Monitoring veri ekranları burada yaşayacak</b><span>Eski Windows / Hardware / VMware / Backup ekranları bu location bağlamına taşınacak.</span></div></div>`}
window.go=p=>{page=p;location.hash=p;render();if(p==='overview')loadOverview();else if((p==='monitoring'||p==='events')&&!monitor)loadCustomerDashboard()};document.querySelectorAll('#nav button').forEach(b=>b.onclick=()=>go(b.dataset.page));window.addEventListener('hashchange',()=>{const p=location.hash.slice(1);if(p&&p!==page&&p!=='customer-detail'){window.go(p)}});$('#refresh').onclick=load;
window.openModal=()=>{$('#modal').classList.remove('hidden');$('#created').classList.add('hidden');$('#customerForm').classList.remove('hidden')};window.closeModal=()=>$('#modal').classList.add('hidden');
$('#customerForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target),body=Object.fromEntries(f.entries());try{const r=await api('/api/central/customers',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});$('#customerForm').classList.add('hidden');$('#created').classList.remove('hidden');$('#created').innerHTML=`<div class="success">✓</div><h3>Record created</h3><p><b>${esc(r.customerName)}</b><br>${esc(r.siteName)} • ${esc(r.collectorName)}</p><code>${esc(r.collectorId)}</code><a class="primary download" href="/api/central/collectors/${r.collectorId}/config">Download Collector TXT</a><button class="ghost" onclick="closeModal();load()">Done</button>`}catch(err){alert('Unable to create record: '+err.message)}};

let selectedCustomer=null,monitorTab='health',errors=[];
const pickCustomer=()=>customers.find(c=>String(c.CustomerId)===String(selectedCustomer));
function chooseCustomer(v){selectedCustomer=v;monitor=null;render();loadCustomerDashboard()}
function setMonitorTab(t){monitorTab=t;render()}
let monitoringSection='home';
function monitoringPage(){return `<div class="legacy-section-nav">${[['home','Home'],['inventory','Inventory'],['windows','Windows'],['hardware','Server Hardware'],['vmware','VMware'],['storage','Storage'],['backup','Backup']].map(([key,title])=>`<button class="${monitoringSection===key?'active':''}" onclick="setMonitoringSection('${key}')">${title}</button>`).join('')}</div><div class="legacy-root" id="legacyContent"></div>`;}
window.setMonitoringSection=(tab)=>{monitoringSection=tab;render()};
function eventsPage(){return `<div class="legacy-root" id="legacyContent"></div>`;}
function reportsPage(){return `<div class="panel settings"><h3>Reports</h3><p>Reporting module will be developed in a later phase.</p></div>`}
function render(){
 const pages={overview,monitoring:monitoringPage,events:eventsPage,collectors:collectorsPage,reports:reportsPage,admin};
 if(!pages[page])page='overview';
 document.body.classList.toggle('central-home-compact',page==='overview');
 const titles={overview:'Home',monitoring:'Monitoring',events:'Events',collectors:'Collectors',reports:'Reports',admin:'Management'};
 $('#pageTitle').textContent=titles[page];$('#crumb').textContent=page==='monitoring'?'Infrastructure Health':'Central Operations';
 $('#customerPicker').classList.toggle('hidden',!(page==='monitoring'||page==='events'));
 const sel=$('#activeCustomer');
 sel.innerHTML=customers.length?customers.map(c=>`<option value="${c.CustomerId}" ${String(c.CustomerId)===String(selectedCustomer)?'selected':''}>${esc(c.CustomerName)}</option>`).join(''):`<option value="">Siztek</option>`;
 sel.onchange=()=>chooseCustomer(sel.value);
 $('#content').innerHTML=(errors.length?'<div class="notice" role="alert">API error: '+errors.map(esc).join(' | ')+'</div>':'')+pages[page]();
 if((page==='monitoring'||page==='events')&&typeof LegacyUI!=='undefined'){
   LegacyUI.render($('#legacyContent'),page==='events'?'events':monitoringSection,monitor);
   if(page==='monitoring'&&monitoringSection==='home'&&monitor){const holder=document.createElement('div');holder.innerHTML=uptimeGauges([{data:monitor}],'customer');$('#legacyContent .homeCards')?.after(holder.firstElementChild)}
   if(page==='monitoring'&&monitoringSection==='inventory'&&monitor){const holder=document.createElement('section');holder.className='inventory-distributions';holder.innerHTML='<section class="home-customer-inventory"><h3>Inventory Distribution</h3>'+homeDonut(homeInventory([{data:monitor}]),true)+'</section><section class="home-customer-inventory"><h3>Health Distribution</h3>'+homeDonut(homeHealthDistribution(monitor.inventory||[]),true)+'</section>';$('#legacyContent').prepend(holder)}
 }
 document.querySelectorAll('#nav button').forEach(b=>b.classList.toggle('active',b.dataset.page===page));
}
window.go=p=>{page=p;location.hash=p;render();if(p==='overview')loadOverview();else if((p==='monitoring'||p==='events')&&!monitor)loadCustomerDashboard()};
load();setInterval(load,30000);

window.goPage=p=>{if(p==='events')return window.go('events');monitoringSection=p;window.go('monitoring')};

// Public read-only bridge for the Events report dialog.
window.siztekEventReportCustomerId=()=>selectedCustomer;
window.siztekEventReportCustomerName=()=>pickCustomer()?.CustomerName||'';
