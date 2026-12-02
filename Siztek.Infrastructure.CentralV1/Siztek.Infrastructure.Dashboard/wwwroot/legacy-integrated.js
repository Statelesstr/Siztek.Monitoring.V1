const LegacyUI=(()=>{
let data=null,page='home';const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));const dt=s=>s?new Date(s).toLocaleString('en-US'):'—';const pct=n=>n==null?'—':Number(n).toFixed(1)+'%';
function sev(s=''){s=s.toLowerCase();return s.includes('critical')||s.includes('failed')||s.includes('error')?'crit':s.includes('warn')?'warn':'ok'}
const card=(t,v,s,k='')=>`<article class="card ${k}"><span>${t}</span><strong>${v}</strong><small>${s}</small></article>`;
const isLast24Hours=e=>{const t=new Date(e?.timestamp||'').getTime();return Number.isFinite(t)&&t<=Date.now()&&t>=Date.now()-86400000};

function inventoryIsMonitored(x){
  const d=inventoryDisplay(x);
  const norm=v=>String(v||'').trim().toLowerCase();
  const short=v=>norm(v).split('.')[0];
  const ids=[x.deviceId,x.id,x.ip,x.hostIp,x.hostName,x.fqdn,d._name].filter(Boolean).map(norm);
  const names=[x.hostName,x.fqdn,d._name].filter(Boolean).map(short);

  const match=(row)=>{
    const rowIds=[row.deviceId,row.id,row.ip,row.hostIp,row.hostName,row.fqdn,row.server,row.serverName,row.protectedServer,row.protectedFqdn,row.managementIp]
      .filter(Boolean).map(norm);
    const rowNames=[row.hostName,row.fqdn,row.server,row.serverName,row.protectedServer,row.protectedFqdn]
      .filter(Boolean).map(short);
    return ids.some(v=>rowIds.includes(v)) || names.some(v=>rowNames.includes(v));
  };

  if(d._type==='Virtual Windows Server')
    return (Array.isArray(data.windows)?data.windows:[]).some(match);

  if(d._type==='Physical Server')
    return (Array.isArray(data.hardware)?data.hardware:[]).some(match);

  if(d._type==='VMware Endpoint'){
    const vm=Array.isArray(data.vmware)?data.vmware:(Array.isArray(data.vmware?.items)?data.vmware.items:[]);
    return vm.some(match);
  }

  // Other discovered device types remain Not Monitored until a real monitoring dataset exists.
  return false;
}

function home(){
  const s=data.summary;
  const invItems=Array.isArray(data.inventory)?data.inventory:[];
  const invState=x=>inventoryIsMonitored(x)?'monitored':'notmonitored';
  const invMonitored=invItems.filter(x=>invState(x)==='monitored').length;
  const invNotMonitored=Math.max(0,invItems.length-invMonitored);
  const inventoryHomeCard=`<article class="card inventoryHomeCard"><span>ENVANTER</span><div class="inventoryCardMain"><strong>${s.inventory}</strong><small>Total keşfedilen cihaz</small></div><div class="inventoryStateMini twoState"><span class="monitored"><i></i><b>${invMonitored}</b> Monitored</span><span class="notmonitored"><i></i><b>${invNotMonitored}</b> Not Monitored</span></div></article>`;
  const problemMap=new Map();
  const addProblem=(key,name,category,severity,detail,target)=>{
    const level=sev(severity)==='crit'?'Critical':'Warning';
    if(level!=='Critical') return; // Home Problems: yalnız kritik durumlar
    if(!problemMap.has(key)) problemMap.set(key,{name,category,critical:0,warning:0,details:[],target});
    const p=problemMap.get(key); p.critical++;
    if(detail && p.details.length<3)p.details.push(detail);
  };
  data.windows.forEach(x=>{
    (x.disks||[]).forEach(d=>{const u=d.used||0;if(u>=90)addProblem('win:'+x.deviceId,x.hostName,'Virtual Server','Critical',`${d.drive||'Disk'} kullanım %${u.toFixed(1)}`,'windows');else if(u>=80)addProblem('win:'+x.deviceId,x.hostName,'O/S','Warning',`${d.drive||'Disk'} kullanım %${u.toFixed(1)}`,'windows')});
    if((x.cpu||0)>=90)addProblem('win:'+x.deviceId,x.hostName,'Virtual Server','Critical',`CPU %${Number(x.cpu).toFixed(1)}`,'windows');else if((x.cpu||0)>=80)addProblem('win:'+x.deviceId,x.hostName,'O/S','Warning',`CPU %${Number(x.cpu).toFixed(1)}`,'windows');
    if((x.ram||0)>=90)addProblem('win:'+x.deviceId,x.hostName,'Virtual Server','Critical',`RAM %${Number(x.ram).toFixed(1)}`,'windows');else if((x.ram||0)>=80)addProblem('win:'+x.deviceId,x.hostName,'O/S','Warning',`RAM %${Number(x.ram).toFixed(1)}`,'windows');
  });
  data.hardware.forEach(x=>{
    const key='hw:'+x.deviceId, name=x.model||x.hostName||x.ip;
    const comps=(x.components||[]).filter(c=>{
      const label=(c.component||c.category||'').toLowerCase(), health=c.health||c.state||'';
      return !/collection status/.test(label)&&!/not available/i.test(health);
    });
    const hasOverall=comps.some(c=>/overall health/i.test(c.component||c.category||''));
    comps.forEach(c=>{
      const health=c.health||c.state||'';
      if(sev(health)!=='ok') addProblem(key,name,'Server Hardware',health,`${c.component||c.category}: ${health}`,'hardware');
    });
    // Device health is only a fallback when the collector did not return an Overall Health component.
    if(!hasOverall && sev(x.health)!=='ok') addProblem(key,name,'Server Hardware',x.health,`Overall Health ${x.health}`,'hardware');
  });
  data.backups.forEach(x=>{if(sev(x.result)!=='ok')addProblem('bk:'+(x.deviceId||x.protectedServer||x.jobName),x.protectedServer||x.jobName,'Backup',x.result,`${x.jobName} • ${x.result}`,'backup')});
  // VMware monitoring verisi eklendiğinde aynı alan otomatik olarak Critical VMware durumlarını da gösterecek.
  const vmwareItems=Array.isArray(data.vmware)?data.vmware:(Array.isArray(data.vmware?.items)?data.vmware.items:[]);
  vmwareItems.forEach(v=>{
    const health=v.health||v.status||v.state||'';
    if(sev(health)==='crit') addProblem('vm:'+(v.deviceId||v.hostName||v.ip), v.hostName||v.name||v.ip||'VMware', 'VMware', health, v.message||`VMware ${health}`, 'vmware');
  });
  const categoryOrder={'Virtual Server':0,'Server Hardware':1,'VMware':2,'Backup':3};
  const problems=[...problemMap.values()].filter(p=>p.critical>0 && categoryOrder[p.category]!==undefined).sort((a,b)=>(categoryOrder[a.category]-categoryOrder[b.category])||(b.critical-a.critical)||a.name.localeCompare(b.name));
  const eventCategory=e=>{const c=String(e.category||'').toLowerCase();if(c==='o/s'||c.includes('windows'))return 'Virtual Server';if(c.includes('hardware'))return 'Server Hardware';if(c.includes('vmware'))return 'VMware';if(c.includes('backup'))return 'Backup';return null};
  const criticalEvents=(data.events||[]).filter(e=>isLast24Hours(e)&&sev(e.level)==='crit'&&eventCategory(e)).map(e=>({...e,homeCategory:eventCategory(e)})).sort((a,b)=>String(b.timestamp||'').localeCompare(String(a.timestamp||'')));
  const winCrit=data.windows.filter(x=>Math.max(x.cpu||0,x.ram||0,...(x.disks||[]).map(d=>d.used||0))>=90).length;
  const winWarn=data.windows.filter(x=>{const m=Math.max(x.cpu||0,x.ram||0,...(x.disks||[]).map(d=>d.used||0));return m>=80&&m<90}).length;
  const diskIssues=data.windows.filter(x=>(x.disks||[]).some(d=>(d.used||0)>=80)).length;
  const hwIssues=(data.hardware||[]).flatMap(x=>realComponents(x).filter(c=>componentHealth(c)!=='ok'));
  const hwCrit=hwIssues.filter(c=>componentHealth(c)==='crit').length, hwWarn=hwIssues.filter(c=>componentHealth(c)==='warn').length;
  const bkSuccess=data.backups.filter(x=>/success/i.test(x.result||'')).length, bkWarn=data.backups.filter(x=>/warn/i.test(x.result||'')).length, bkFail=data.backups.filter(x=>/fail|error/i.test(x.result||'')).length;
  const lastBackup=data.backups.map(x=>x.lastEnd).filter(Boolean).sort().at(-1);
  const allEvents=(data.events||[]).filter(isLast24Hours), evErr=allEvents.filter(x=>sev(x.level)==='crit').reduce((n,e)=>n+eventWeight(e,'24h'),0), evWarn=allEvents.filter(x=>sev(x.level)==='warn').reduce((n,e)=>n+eventWeight(e,'24h'),0);
  const latestEvent=allEvents[0];
  const cats=['Virtual Server','Server Hardware','VMware'];
  const catClass=c=>c==='Virtual Server'?'virtual':c==='Server Hardware'?'hardware':c==='VMware'?'vmware':'backup';
  const problemCounts=Object.fromEntries(cats.map(c=>[c,problems.filter(p=>p.category===c).reduce((n,p)=>n+p.critical,0)]));
  const eventCounts=Object.fromEntries(cats.map(c=>[c,criticalEvents.filter(e=>e.homeCategory===c).length]));
  const criticalOccurrenceCount=criticalEvents.reduce((n,e)=>n+eventWeight(e,'24h'),0);
  const totalCount=counts=>cats.reduce((n,c)=>n+(counts[c]||0),0);
  const bar=counts=>{
    const total=totalCount(counts);
    const segments=cats.filter(c=>counts[c]>0).map(c=>`<span class="distSeg ${catClass(c)}" style="width:${(counts[c]/total*100).toFixed(2)}%" title="${esc(c)}: ${counts[c]}"></span>`).join('');
    const legend=cats.map(c=>`<span class="distLegend ${counts[c]?'active':'zero'}"><i class="${catClass(c)}"></i><b>${counts[c]||0}</b> ${esc(c)}</span>`).join('');
    return `<div class="distWrap"><div class="distBar">${total?segments:'<span class="distEmpty"></span>'}</div><div class="distLegendRow">${legend}</div></div>`;
  };
  const problemRows=[];
  problems.forEach(p=>{
    const details=p.details.length?p.details:[`${p.critical} kritik problem`];
    details.forEach((detail,i)=>problemRows.push({name:p.name,category:p.category,detail,target:p.target,index:i}));
  });
  const problemHtml=problemRows.length?problemRows.map(p=>`<div class="criticalRow problemCriticalRow"><span class="criticalDot"></span><div class="criticalMain"><div class="criticalRowTop"><b>${esc(p.name)}</b><span class="criticalCategory">${esc(p.category)}</span></div><div class="criticalDetail">${esc(p.detail)}</div></div><button class="rowDetail" onclick="goPage('${p.target}')">Details ›</button></div>`).join(''):'<div class="criticalListEmpty"><b>No active critical problems</b><span>No Critical / Failed states detected in monitored modules.</span></div>';
  const eventLabel=e=>{const id=e.eventId||e.eventID||e.id||e.recordNumber;const src=e.source||e.logName||'Event';return id?`Event ID ${id} • ${src}`:src};
  const criticalEventHtml=criticalEvents.length?criticalEvents.slice(0,10).map(e=>`<div class="criticalRow eventCriticalRow"><span class="criticalDot"></span><div class="criticalMain"><div class="criticalRowTop"><b>${esc(e.hostName||e.server||e.device||e.source||'Event')}</b>${e.ip?`<small>${esc(e.ip)}</small>`:''}<span class="criticalCategory">${esc(e.homeCategory)}</span></div><div class="eventIdLine">${esc(eventLabel(e))} <span class="repeatBadge">×${eventWeight(e,'24h')}</span></div><div class="criticalDetail">${esc(e.message||'Critical event')}</div></div></div>`).join(''):'<div class="criticalListEmpty"><b>Critical olay yok</b><span>Critical / Error seviyesinde olay bulunmuyor.</span></div>';
  return `<section class="title homeTitle"><h1>Home</h1><p>Siztek Bilişim altyapısının güncel operasyon özeti</p></section>
  <section class="cards homeCards">${inventoryHomeCard}${card('WINDOWS',s.windows,'Monitored Windows Server','ok')}${card('SERVER HARDWARE',s.hardware,'Monitored physical servers',hwCrit?'crit':hwWarn?'warn':'ok')}${card('BACKUP',s.backupObjects,'Protected object',bkFail?'crit':bkWarn?'warn':'ok')}${card('EVENTS · 24H',allEvents.length,'Events in the last 24 hours')}</section><section class="criticalSplit alarmSplit compactCriticalSplit">
    <div class="panel criticalPane criticalOverview"><div class="criticalHeader"><div><h2>Critical Problems <span>${problemRows.length}</span></h2><p>${new Set(problemRows.map(x=>x.name)).size} systems affected</p></div><i class="criticalStatusDot"></i></div>${bar(problemCounts)}<div class="criticalRows">${problemHtml}</div><div class="criticalFooter"><button class="linkbtn" onclick="goPage(problemRows[0]?.target||'windows')">All Critical Problems ›</button></div></div>
    <div class="panel criticalPane criticalOverview"><div class="criticalHeader"><div><h2>Last 24 Hrs Critical Events <span>${criticalEvents.length.toLocaleString('en-US')}</span></h2><p>${criticalOccurrenceCount.toLocaleString('en-US')} occurrences · ${criticalEvents.length} unique event groups • ${new Set(criticalEvents.map(e=>e.hostName||e.server||e.device||e.source).filter(Boolean)).size} sistem</p></div><i class="criticalStatusDot"></i></div>${bar(eventCounts)}<div class="criticalRows">${criticalEventHtml}</div><div class="criticalFooter"><button class="linkbtn" onclick="window.go('events')">All Olaylar Details ›</button></div></div>
  </section>
  <section class="homeGrid">
    <article class="summaryBox"><div class="summaryHead"><h2>Windows</h2><button onclick="goPage('windows')">Details ›</button></div><div class="statrow"><span>Monitored</span><b>${data.windows.length}</b></div><div class="statrow"><span>Critical</span><b class="critText">${winCrit}</b></div><div class="statrow"><span>Warning</span><b class="warnText">${winWarn}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>Server Hardware</h2><button onclick="goPage('hardware')">Details ›</button></div><div class="statrow"><span>Monitored</span><b>${data.hardware.length}</b></div><div class="statrow"><span>Critical Problems</span><b class="critText">${hwCrit}</b></div><div class="statrow"><span>Warning Problems</span><b class="warnText">${hwWarn}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>Backup</h2><button onclick="goPage('backup')">Details ›</button></div><div class="statrow"><span>Protected</span><b>${data.backups.length}</b></div><div class="statrow"><span>Success</span><b class="okText">${bkSuccess}</b></div><div class="statrow"><span>Warning / Failed</span><b class="${bkFail?'critText':bkWarn?'warnText':''}">${bkWarn+bkFail}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>Last 24 Hrs Events</h2><button onclick="window.go('events')">All Events ›</button></div><div class="statrow"><span>Event Groups</span><b>${allEvents.length}</b></div><div class="statrow"><span>Error / Critical Occurrences</span><b class="critText">${evErr.toLocaleString('en-US')}</b></div><div class="statrow"><span>Warning Occurrences</span><b class="warnText">${evWarn.toLocaleString('en-US')}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>VMware</h2><button onclick="goPage('vmware')">Details ›</button></div><div class="statrow"><span>ESXi Hosts</span><b>${data.vmware?.hosts?.length||0}</b></div><div class="statrow"><span>Total VMs</span><b>${data.vmware?.vms?.length||0}</b></div><div class="statrow"><span>Powered On</span><b class="okText">${(data.vmware?.vms||[]).filter(v=>/poweredon/i.test(v.powerState||'')).length}</b></div></article>
    <article class="summaryBox noDataBox"><div class="summaryHead"><h2>Storage</h2><button onclick="goPage('storage')">Details ›</button></div><div class="noDataInner"><strong>NO DATA</strong><span>Monitoring data is not available yet.</span></div></article>
  </section>`
}
function meter(v,label=''){const n=Math.max(0,Math.min(100,Number(v)||0)),k=n>=90?'crit':n>=80?'warn':'ok';return `<div class="metercell"><div class="meterline"><span class="meter"><i class="${k}" style="width:${n}%"></i></span><b class="metervalue ${k}Text">${n.toFixed(1)}%</b></div>${label?`<small>${esc(label)}</small>`:''}</div>`}
function windowsTable(a){return `<div class="tablewrap"><table class="windowsTable"><thead><tr><th>Server</th><th>Durum</th><th>CPU Usage</th><th>RAM Usage</th><th>En Dolu Disk</th><th>Uptime</th></tr></thead><tbody>${a.map(x=>{let disks=x.disks||[],top=disks.sort((a,b)=>(b.used||0)-(a.used||0))[0],d=top?.used||0;return`<tr><td><b>${esc(x.hostName)}</b><small>${esc(x.ip||x.fqdn)}</small></td><td><span class="badge ${x.status==='Active'?'ok':'warn'}">${esc(x.status||'—')}</span></td><td>${meter(x.cpu)}</td><td>${meter(x.ram)}</td><td>${meter(d,top?.drive||'')}</td><td><b>${x.uptime==null?'—':(x.uptime/24).toFixed(1)+' gün'}</b></td></tr>`}).join('')}</tbody></table></div>`}
function legacyUptimeGauge(label,days,count,color){const valid=days!=null&&Number.isFinite(days);return `<article class="card legacyUptimeCard"><span>${label}</span><div class="legacyUptimeRing" style="--legacy-uptime-color:${color}"><div><strong>${valid?days.toFixed(1)+' gün':'N/A'}</strong><small>${count} kaynak</small></div></div></article>`}
function legacyAverageUptime(items,field,divisor){const values=items.map(x=>x[field]).filter(v=>v!=null&&Number.isFinite(Number(v))&&Number(v)>=0).map(Number);return {days:values.length?values.reduce((a,b)=>a+b,0)/values.length/divisor:null,count:values.length}}
function windows(){return `<section class="title"><h1>Windows Server</h1><p>O/S performans, kapasite ve erişilebilirlik metrikleri</p></section><section class="cards fourCards legacyFiveCards">${card('SERVER',data.windows.length,'Monitoring kapsamı')}${card('ACTIVE',data.windows.filter(x=>x.status==='Active').length,'Monitoring active','ok')}${card('DISK ≥ %80',data.windows.filter(x=>(x.disks||[]).some(d=>(d.used||0)>=80)).length,'Kapasite uyarısı','warn')}${card('DISK ≥ %90',data.windows.filter(x=>(x.disks||[]).some(d=>(d.used||0)>=90)).length,'Critical kapasite','crit')}${(()=>{const u=legacyAverageUptime(data.windows,'uptime',24);return legacyUptimeGauge('AVG UPTIME',u.days,u.count,'#3989e5')})()}</section><div class="panel dataPanel"><div class="panelhead simple"><div><h2>Windows Servers</h2><p class="panelhint">CPU, RAM ve en dolu disk kullanım oranları</p></div></div>${windowsTable(data.windows)}</div>`}
function inventoryDisplay(x){
  const hw=(data.hardware||[]).find(h=>h.ip&&x.ip&&h.ip===x.ip);
  const isHw=/hardware|redfish|bmc/i.test(x.category||'');
  const isWin=/windows/i.test(x.category||'');
  const isVm=/vmware|esxi|vcenter/i.test(x.category||'');
  const type=isHw?'Physical Server':isWin?'Virtual Windows Server':isVm?'VMware Endpoint':(x.category||'Unknown');
  const maker=hw?.vendor||x.manufacturer||'';
  const model=hw?.model||x.model||'';
  const name=isHw?(model?`${maker?maker+' ':''}${model}`.trim():`${maker||'Physical'} Server`):(x.hostName||x.fqdn||model||x.ip||'Discovered Device');
  const management=isHw?'iDRAC / Redfish':(x.source||'—');
  return {...x,_type:type,_name:name,_maker:maker,_model:model,_management:management};
}
function inventory(){
  let a=(data.inventory||[]).map(inventoryDisplay);
  const state=x=>inventoryIsMonitored(x)?'monitored':'notmonitored';
  const statusCounts=items=>{
    const monitored=items.filter(x=>state(x)==='monitored').length;
    return {monitored,notmonitored:Math.max(0,items.length-monitored)};
  };
  const statusCard=(title,items,subtitle,extraClass='')=>{
    const c=statusCounts(items);
    return `<article class="card inventoryStatusCard ${extraClass}"><span>${title}</span><div class="inventoryCardMain"><strong>${items.length}</strong><small>${subtitle}</small></div><div class="inventoryStateMini twoState"><span class="monitored"><i></i><b>${c.monitored}</b> Monitored</span><span class="notmonitored"><i></i><b>${c.notmonitored}</b> Not Monitored</span></div></article>`;
  };
  const unidentifiedCard=(items)=>{
    return `<article class="card inventoryStatusCard unidentifiedCard"><span>UNIDENTIFIED</span><div class="inventoryCardMain"><strong>${items.length}</strong><small>Device type could not be identified</small></div><div class="inventoryStateMini unidentifiedState"><span class="notmonitored"><i></i><b>${items.length}</b> Not Monitored</span></div></article>`;
  };

  const windows=a.filter(x=>x._type==='Virtual Windows Server');
  const hardware=a.filter(x=>x._type==='Physical Server');
  const vmware=a.filter(x=>x._type==='VMware Endpoint');
  const identified=new Set([...windows,...hardware,...vmware]);
  const unidentified=a.filter(x=>!identified.has(x));

  return `<section class="title"><h1>Inventory</h1><p>Discovery tarafından bulunan altyapı cihazları ve sistemler</p></section>
  <section class="cards inventoryFiveCards">${statusCard('TOTAL DEVICE',a,'Keşfedilen toplam')}${statusCard('WINDOWS',windows,'Virtual Windows Server')}${statusCard('PHYSICAL SERVER',hardware,'BMC / Redfish')}${statusCard('VMWARE',vmware,'ESXi / vCenter endpoint')}${unidentifiedCard(unidentified)}</section>
  <div class="panel dataPanel"><div class="inventoryToolbar"><div><h2>Infrastructure Inventory</h2><p class="panelhint">Discovered physical, virtual and management endpoints</p></div><div class="inventoryFilters"><select id="invType" onchange="filterInventory()"><option value="">All Types</option>${[...new Set(a.map(x=>x._type).filter(Boolean))].sort().map(x=>`<option>${esc(x)}</option>`).join('')}</select><input id="invSearch" oninput="filterInventory()" placeholder="Search hostname, IP, vendor, model..."></div></div><div id="inventoryTable"></div></div>`;
}
window.filterInventory=()=>{let q=($('#invSearch')?.value||'').toLowerCase(),t=$('#invType')?.value||'',a=(data.inventory||[]).map(inventoryDisplay).filter(x=>(!t||x._type===t)&&(!q||[x._name,x.hostName,x.fqdn,x.ip,x.otherIPAddresses,x._maker,x._model,x.os,x.deviceId].some(v=>String(v||'').toLowerCase().includes(q))));$('#inventoryTable').innerHTML=`<div class="tablewrap"><table class="inventoryTable"><thead><tr><th>Device / Host</th><th>Type</th><th>Main IP</th><th>Other IP Addresses</th><th>Manufacturer / Model</th><th>O/S / Version</th><th>Discovery / Management</th><th>Status</th><th>Health</th><th>Last Seen</th></tr></thead><tbody>${a.map(x=>`<tr><td><b>${esc(x._name)}</b><small>${esc(x.deviceId||x.fqdn||'')}</small></td><td><span class="typepill">${esc(x._type)}</span></td><td>${esc(x.ip||'—')}</td><td>${esc(x.otherIPAddresses||'—')}</td><td><b>${esc(x._maker||'—')}</b><small>${esc(x._model||'')}</small></td><td>${esc(x.os||'—')}<small>${esc(x.version||'')}</small></td><td>${esc(x._management)}</td><td><span class="badge ${/active|monitored/i.test(x.monitoringStatus||'')?'ok':''}">${esc(x.monitoringStatus||'Discovered')}</span></td><td><span class="badge ${String(x.healthStatus||'Unknown').toLowerCase()==='online'?'ok':String(x.healthStatus||'Unknown').toLowerCase()==='error'?'crit':String(x.healthStatus||'Unknown').toLowerCase()==='stale'?'warn':''}">${esc(x.healthStatus||'Unknown')}</span></td><td>${x.lastSeen?dt(x.lastSeen):'—'}</td></tr>`).join('')||'<tr><td colspan="10" class="empty">No matching devices.</td></tr>'}</tbody></table></div><div class="tablecount">${a.length} devices displayed</div>`}
function componentHealth(c){return sev(c.health||c.state||'')}
function realComponents(x){return (x.components||[]).filter(c=>!/collection status/i.test(c.component||'')&&!/not available/i.test(c.health||c.state||''))}
function hwGroup(x,rx){return realComponents(x).filter(c=>rx.test(c.category||''))}
function groupState(a){return a.some(c=>componentHealth(c)==='crit')?'crit':a.some(c=>componentHealth(c)==='warn')?'warn':a.length?'ok':'na'}
function groupBadge(label,a){const st=groupState(a), txt=st==='crit'?'CRITICAL':st==='warn'?'WARNING':st==='ok'?'OK':'N/A';return `<div class="hwMini ${st}"><span>${label}</span><b>${txt}</b><small>${a.length?a.length+' component':'Veri yok'}</small></div>`}
function hardware(){return `<section class="title"><h1>Server Hardware</h1><p>Redfish / BMC physical server health</p></section><section class="cards">${card('PHYSICAL SERVER',data.hardware.length,'Monitored physical servers')}${card('OK',data.hardware.filter(x=>sev(x.health)==='ok').length,'Healthy','ok')}${card('WARNING',data.hardware.filter(x=>sev(x.health)==='warn').length,'Warning','warn')}${card('CRITICAL',data.hardware.filter(x=>sev(x.health)==='crit').length,'Critical','crit')}</section>${data.hardware.map(x=>{const comps=realComponents(x),cpu=hwGroup(x,/cpu|processor/i),mem=hwGroup(x,/memory/i),storage=hwGroup(x,/storage|raid|physical disk/i),power=hwGroup(x,/power/i),thermal=hwGroup(x,/temperature|thermal/i),fans=hwGroup(x,/fan/i);const issues=comps.filter(c=>componentHealth(c)!=='ok');const temps=thermal.filter(c=>/reading=/i.test(c.value||c.message||'')).slice(0,6);const deviceEvents=(data.hardwareEvents||[]).filter(e=>e.deviceId===x.deviceId&&Number(e.count24h)>0).sort((a,b)=>new Date(b.timestamp)-new Date(a.timestamp)).slice(0,5);return `<div class="panel hwDevice"><div class="devicehead"><div><h2>${esc(x.model||x.hostName||x.ip)}</h2><p>${esc(x.vendor)} • ${esc(x.ip)} • Service Tag ${esc(x.serviceTag)}</p></div><div class="hwstatus"><span class="badge big ${sev(x.health)}">${esc(x.health)}</span><small>Collection: ${esc(x.collectionStatus||'—')}</small></div></div><div class="hwSummary">${groupBadge('CPU',cpu)}${groupBadge('Memory',mem)}${groupBadge('RAID / Disks',storage)}${groupBadge('Power',power)}${groupBadge('Fans',fans)}${groupBadge('Temperature',thermal)}</div>${temps.length?`<div class="hwTempSection"><div class="hwTempTitle"><b>Temperatures</b><span>Reading / Critical</span></div><div class="hwTempGrid">${temps.map(renderTempGauge).join('')}</div></div>`:''}<div class="hwIssues"><div class="hwSectionTitle"><b>Current Hardware Health Issues</b><span>${issues.length?issues.length+' active':'No active hardware problem'}</span></div>${issues.length?issues.map(c=>`<div class="hwIssue"><span class="problemdot ${componentHealth(c)}"></span><div><b>${esc(c.component||c.category)}</b><small>${esc(c.category)}${c.value||c.message?' • '+esc(c.value||c.message):''}</small></div><em class="${componentHealth(c)}">${esc(c.health||c.state)}</em></div>`).join(''):'<div class="hwHealthy">All collected hardware components are healthy.</div>'}</div>${`<div class="hwIssues hwEventHistory"><div class="hwSectionTitle"><b>Last 24 Hrs Hardware Events</b><span>${deviceEvents.length} shown</span></div>${deviceEvents.map(e=>`<div class="hwIssue"><span class="problemdot ${sev(e.level)}"></span><div><b>${esc(e.source||e.logName||'Hardware Event')}</b><small>${dt(e.timestamp)}${e.message?' • '+esc(e.message):''}</small></div><em class="${sev(e.level)}">${esc(e.level||'Info')}</em></div>`).join('')||'<div class="hwHealthy">No hardware events in the last 24 hours.</div>'}<div class="hwEventLink"><button onclick="goHardwareEvents()">All Hardware Events (All Dates) ›</button></div></div>`}<div class="hwFooter"><span>Healthy components are summarized. Event history is collected separately.</span><button onclick="toggleComponents(this)">Show All Components</button></div><div class="hwAllComponents">${renderComponentGroups(comps)}</div></div>`}).join('')}`}
window.goHardwareEvents=()=>{window.go('events');eventPeriod='all';const b=[...document.querySelectorAll('.legacy-root .subtabs button')].find(x=>x.textContent==='Hardware');if(b)filterEvents('Hardware',b)};


function tempValues(c){const raw=String(c.value||c.message||'');const r=raw.match(/Reading\s*=\s*([0-9]+(?:[.,][0-9]+)?)\s*C/i);const cr=raw.match(/Critical\s*=\s*([0-9]+(?:[.,][0-9]+)?)\s*C/i);return {reading:r?parseFloat(r[1].replace(',','.')):null,critical:cr?parseFloat(cr[1].replace(',','.')):null}}
function renderTempGauge(c){const v=tempValues(c);if(v.reading==null||v.critical==null||v.critical<=0)return `<div class="tempGauge"><div class="tempGaugeHead"><b>${esc(c.component||'Temperature')}</b><strong>—</strong></div><small>Temperature value unavailable</small></div>`;const warningStart=Math.min(30,v.critical);const greenPct=Math.max(0,Math.min(100,warningStart/v.critical*100));const marker=Math.max(0,Math.min(100,v.reading/v.critical*100));const isCrit=v.reading>=v.critical;return `<div class="tempGauge ${isCrit?'critical':''}"><div class="tempGaugeHead"><b>${esc(c.component||'Temperature')}</b><strong>${v.reading.toFixed(v.reading%1?1:0)}°C</strong></div><div class="tempTrack"><div class="tempGreen" style="width:${greenPct}%"></div><div class="tempYellow" style="left:${greenPct}%;width:${100-greenPct}%"></div>${isCrit?'<div class="tempRed"></div>':''}<i style="left:${marker}%"></i></div><div class="tempScale"><span>0°C</span><span>${warningStart}°C</span><span>Critical ${v.critical}°C</span></div></div>`}
function componentGroupName(c){const t=((c.category||'')+' '+(c.component||'')).toLowerCase();if(/cpu|processor/.test(t))return 'CPU';if(/memory|dimm/.test(t))return 'Memory';if(/raid|storage|physical disk|virtual disk|controller/.test(t))return 'Storage / RAID';if(/power|psu/.test(t))return 'Power Supply';if(/fan/.test(t))return 'Fans';if(/temperature|thermal|temp/.test(t))return 'Temperature';if(/network|nic|ethernet/.test(t))return 'Network';if(/chassis/.test(t))return 'Chassis';if(/management|manager|bmc|idrac|ilo|xcc/.test(t))return 'Management';return c.category||'Other'}
function renderComponentGroups(comps){const order=['CPU','Memory','Storage / RAID','Power Supply','Fans','Network','Chassis','Management','Other'];const groups={};comps.filter(c=>componentGroupName(c)!=='Temperature').forEach(c=>{const g=componentGroupName(c);(groups[g]??=[]).push(c)});return order.filter(g=>groups[g]?.length).map(g=>`<section class="hwCompGroup"><div class="hwCompGroupHead"><b>${esc(g)}</b><span>${groups[g].length} components</span></div><div class="hwCompList">${groups[g].map(c=>`<div class="hwCompRow"><div><b>${esc(c.component||'—')}</b><small>${esc(c.value||c.message||'')}</small></div><em class="${componentHealth(c)}">${esc(c.health||c.state||'—')}</em></div>`).join('')}</div></section>`).join('')}
window.toggleComponents=(btn)=>{const box=btn.closest('.hwDevice').querySelector('.hwAllComponents');const open=box.classList.toggle('open');btn.textContent=open?'Hide Components':'Show All Components'};
function emptyPage(name,desc){return `<section class="title"><h1>${name}</h1><p>${desc}</p></section><div class="emptyPage"><div class="emptyIcon">◇</div><h2>No Data</h2><p>Monitoring data for this module is not collected yet.</p></div>`}
// Backup V2: latest object/task rows + job-level information from Central API.
let backupFilter='All';
const backupResult=x=>{const r=String(x.result||x.state||'').trim();return /fail|error/i.test(r)?'Failed':/warn/i.test(r)?'Warning':/success|succeed/i.test(r)?'Success':'Unknown'};
const backupSize=(bytes)=>{if(bytes===null||bytes===undefined||bytes==='')return '—';const n=Number(bytes);if(!Number.isFinite(n)||n<0)return '—';return n>=1024**4?(n/1024**4).toFixed(2)+' TB':(n/1024**3).toFixed(2)+' GB'};
const backupSum=(rows,field)=>{const vals=rows.map(x=>x[field]).filter(x=>x!==null&&x!==undefined&&x!=='').map(Number).filter(x=>Number.isFinite(x)&&x>=0);return vals.length?backupSize(vals.reduce((a,b)=>a+b,0)):'—'};
const backupObjectRows=()=>Array.isArray(data.backupTasks)&&data.backupTasks.length?data.backupTasks:(data.backups||[]).filter(x=>x.recordLevel!=='Job');
function backupTable(a){return `<div class="tablewrap"><table class="backupResultsTable"><thead><tr><th>Protected Server / Object</th><th>Job</th><th>Last Backup</th><th>Duration</th><th>Result</th><th>Mode</th><th>Total</th><th>Processed</th><th>Read</th><th>Transferred</th><th>Error / Message</th></tr></thead><tbody>${a.map(x=>{const r=backupResult(x);return `<tr><td><b>${esc(x.protectedServer||x.protectedFqdn||x.objectId||'—')}</b><small>${x.inventoryMatched==='True'?'Inventory matched':x.inventoryMatched==='False'?'Not matched':''}</small></td><td>${esc(x.jobName||'—')}<small>${esc(x.backupServer||'')}</small></td><td>${dt(x.lastEnd||x.lastStart||x.timestamp)}</td><td>${x.durationMinutes==null?'—':Number(x.durationMinutes).toFixed(1)+' dk'}</td><td><span class="badge ${r==='Failed'?'crit':r==='Warning'?'warn':r==='Success'?'ok':'warn'}">${esc(r)}</span></td><td>${esc(x.backupMode||'—')}</td><td>${backupSize(x.totalBytes)}</td><td>${backupSize(x.processedBytes)}</td><td>${backupSize(x.readBytes)}</td><td>${backupSize(x.transferredBytes)}</td><td class="message" title="${esc(x.errorMessage||'')}">${esc(x.errorMessage||'—')}</td></tr>`}).join('')||'<tr><td colspan="11" class="empty">No matching backup objects.</td></tr>'}</tbody></table></div>`}
// Backup latest-state presentation: job rows own their task rows. No historical chart.
let backupExpandedJobs=new Set();
const backupKey=j=>String(j.backupJobId||[j.backupServer,j.jobName,j.jobId].join('|'));
const backupStatusClass=r=>r==='Failed'?'crit':r==='Warning'?'warn':r==='Success'?'ok':'warn';
const backupDuration=m=>{if(m===null||m===undefined||m==='')return '—';const n=Math.round(Number(m)*60);return Number.isFinite(n)&&n>=0?`${Math.floor(n/60)} dk ${String(n%60).padStart(2,'0')} sn`:'—'};
const backupLatestTime=x=>x.lastEnd||x.lastStart||x.timestamp;
const backupHealthBar=(counts,total)=>total?`<div class="backupHealthBar" role="img" aria-label="${counts.Success} success, ${counts.Warning} warning, ${counts.Failed} failed, ${counts.Unknown} unknown">${[['Success','ok'],['Warning','warn'],['Failed','crit'],['Unknown','unknown']].map(([key,cls])=>counts[key]?`<span class="${cls}" style="width:${counts[key]/total*100}%"></span>`:'').join('')}</div>`:'<div class="backupHealthBar"></div>';
function backup(){
 const objects=backupObjectRows(),jobs=Array.isArray(data.backupJobs)?data.backupJobs:[];
 const counts={Success:0,Warning:0,Failed:0,Unknown:0};objects.forEach(x=>counts[backupResult(x)]++);
 const taskMap=new Map();objects.forEach(x=>{const k=backupKey(x);if(!taskMap.has(k))taskMap.set(k,[]);taskMap.get(k).push(x)});
 const filters=['All','Success','Warning','Failed','Unknown'];
 const shownJobs=jobs.filter(j=>backupFilter==='All'||(taskMap.get(backupKey(j))||[]).some(t=>backupResult(t)===backupFilter)||(!(taskMap.get(backupKey(j))||[]).length&&backupResult(j)===backupFilter));
 const jobRows=shownJobs.map(j=>{
   const k=backupKey(j),tasks=(taskMap.get(k)||[]).filter(t=>backupFilter==='All'||backupResult(t)===backupFilter);
   const expanded=backupExpandedJobs.has(k),status=backupResult(j);
   const children=expanded?`<tr class="backupChildRow"><td colspan="7"><div class="backupChildWrap">${tasks.length?`<div class="tablewrap"><table class="backupTaskTable"><thead><tr><th>Protected Server / Object</th><th>Last Backup</th><th>Duration</th><th>Result</th><th>Mode</th><th>Total</th><th>Processed</th><th>Read</th><th>Transferred</th><th>Error / Message</th></tr></thead><tbody>${tasks.map(t=>{const r=backupResult(t);return `<tr><td><b>${esc(t.protectedServer||t.protectedFqdn||t.objectId||'—')}</b></td><td>${dt(backupLatestTime(t))}</td><td>${backupDuration(t.durationMinutes)}</td><td><span class="badge ${backupStatusClass(r)}">${esc(r)}</span></td><td>${esc(t.backupMode||'—')}</td><td>${backupSize(t.totalBytes)}</td><td>${backupSize(t.processedBytes)}</td><td>${backupSize(t.readBytes)}</td><td>${backupSize(t.transferredBytes)}</td><td class="message" title="${esc(t.errorMessage||'')}">${esc(t.errorMessage||'—')}</td></tr>`}).join('')}</tbody></table></div>`:'<p class="backupNoTasks">No task data returned for this job.</p>'}</div></td></tr>`:'';
   return `<tr class="backupJobRow" data-backup-key="${esc(k)}"><td><button class="backupExpand" type="button" onclick="toggleBackupJob(this)" aria-expanded="${expanded?'true':'false'}" aria-label="Toggle backup job details">${expanded?'▾':'▸'}</button><b>${esc(j.jobName||'—')}</b><small>${esc(j.backupServer||'')}</small></td><td>${tasks.length||((taskMap.get(k)||[]).length)||'—'}</td><td>${dt(backupLatestTime(j))}</td><td><span class="badge ${backupStatusClass(status)}">${esc(status)}</span></td><td>${backupSize(j.backupSizeBytes)}</td><td>${esc(j.jobType||'—')}</td><td>${esc(j.errorMessage||'—')}</td></tr>${children}`;
 }).join('');
 const countText=Object.values(counts).reduce((a,b)=>a+b,0);
 const rate=countText?(counts.Success/countText*100).toFixed(1)+'%':'—';
 return `<section class="title"><h1>Backup</h1><p>Son bilinen job ve korunan nesne durumları</p></section>
 <section class="backupSummaryGrid">
 <div class="backupSummaryPanel"><h3>Backup Health</h3><div class="backupPrimary"><strong>${rate}</strong><small>Success rate · ${countText} results</small></div>${backupHealthBar(counts,countText)}<div class="backupStatusCounts">${[['Success','ok'],['Warning','warn'],['Failed','crit'],['Unknown','unknown']].map(([name,cls])=>`<button type="button" class="backupStatusCount ${cls}" onclick="setBackupFilter('${name}')"><b>${counts[name]}</b><span>${name}</span></button>`).join('')}</div></div>
 <div class="backupSummaryPanel"><h3>Backup Coverage</h3><div class="backupCoverageNumbers"><div><strong>${jobs.length}</strong><small>Backup Jobs</small></div><div><strong>${objects.length}</strong><small>Protected Objects</small></div></div><p>Son raporlanan job ve nesne sayıları</p></div>
 <div class="backupSummaryPanel"><h3>Data Volume</h3><div class="backupVolumeMain"><strong>${backupSum(objects,'totalBytes')}</strong><small>Total Protected</small></div><div class="backupVolumeGrid"><div><small>Processed</small><b>${backupSum(objects,'processedBytes')}</b></div><div><small>Read</small><b>${backupSum(objects,'readBytes')}</b></div><div><small>Transferred</small><b>${backupSum(objects,'transferredBytes')}</b></div><div><small>Backup Size</small><b>${backupSum(jobs,'backupSizeBytes')}</b></div></div></div>
 </section>
 <div class="panel backupHierarchyPanel"><div class="panelhead"><div><h2>Backup Jobs</h2><p class="panelhint">${shownJobs.length} jobs · Expand a job to view its protected objects · Latest known state</p></div><div class="backupFilters">${filters.map(f=>`<button class="${backupFilter===f?'active':''}" onclick="setBackupFilter('${f}')">${f}</button>`).join('')}</div></div><div class="tablewrap"><table class="backupJobsTable"><thead><tr><th>Job / Backup Server</th><th>Objects</th><th>Last Run</th><th>Result</th><th>Backup Size</th><th>Type</th><th>Error / Message</th></tr></thead><tbody>${jobRows||'<tr><td colspan="7" class="empty">No matching backup jobs.</td></tr>'}</tbody></table></div></div>`;
}
window.setBackupFilter=f=>{backupFilter=f;render()};
window.toggleBackupJob=button=>{const tr=button.closest('tr');if(!tr)return;const k=tr.getAttribute('data-backup-key');if(backupExpandedJobs.has(k))backupExpandedJobs.delete(k);else backupExpandedJobs.add(k);render()};

let selectedVmwareEndpoint=null;
function bytesText(n){n=Number(n)||0;if(!n)return '—';const t=1024**4,g=1024**3;return n>=t?(n/t).toFixed(2)+' TB':(n/g).toFixed(1)+' GB'}
function vmware(){
  const vm=data.vmware||{},hosts=vm.hosts||[];
  if(!vm.hasData||!hosts.length)return emptyPage('VMware ESXi','ESXi / vCenter monitoring alanı');
  if(!selectedVmwareEndpoint||!hosts.some(h=>h.endpoint===selectedVmwareEndpoint))selectedVmwareEndpoint=hosts[0].endpoint;
  const h=hosts.find(x=>x.endpoint===selectedVmwareEndpoint)||hosts[0];
  const vms=(vm.vms||[]).filter(x=>x.endpoint===h.endpoint),ds=(vm.datastores||[]).filter(x=>x.endpoint===h.endpoint),ev=(vm.events||[]).filter(x=>x.endpoint===h.endpoint&&isLast24Hours(x)).slice(0,10);
  const on=vms.filter(x=>/poweredon/i.test(x.powerState||'')).length,off=vms.filter(x=>/poweredoff/i.test(x.powerState||'')).length,susp=vms.filter(x=>/suspend/i.test(x.powerState||'')).length;
  const up=h.uptimeSeconds==null?'—':(Number(h.uptimeSeconds)/86400).toFixed(1)+' gün';
  const tabs=hosts.map((x,i)=>`<button class="${x.endpoint===h.endpoint?'active':''}" onclick="selectVmwareHost('${esc(x.endpoint)}')">ESX${i+1}<small>${esc(x.hostName||x.endpoint)}</small></button>`).join('');
  const dsHtml=ds.map(d=>{const cap=Number(d.capacityBytes)||0,free=Number(d.freeBytes)||0,used=Math.max(0,cap-free),pc=cap?used/cap*100:0;return `<div class="vmDs"><div><b>${esc(d.name)}</b><span>${bytesText(used)} / ${bytesText(cap)}</span></div><div class="vmDsBar"><i style="width:${Math.min(100,pc).toFixed(1)}%"></i></div><small>${pc.toFixed(1)}% used • ${String(d.accessible).toLowerCase()==='true'?'Accessible':'Not accessible'}</small></div>`}).join('')||'<div class="empty">Datastore verisi yok.</div>';
  const vmRows=vms.map(v=>{const ps=String(v.powerState||'').toLowerCase(),k=ps.includes('poweredon')?'ok':ps.includes('suspend')?'warn':'crit',label=ps.includes('poweredon')?'ON':ps.includes('suspend')?'SUSPENDED':'OFF';return `<tr><td><b>${esc(v.name)}</b><small>${esc(v.guestOS||'')}</small></td><td><span class="badge ${k}">${label}</span></td><td>${v.vcpu??'—'}</td><td>${v.assignedMemoryMB==null?'—':Number(v.assignedMemoryMB).toLocaleString('en-US')+' MB'}</td><td>${esc(v.toolsStatus||'—')}</td></tr>`}).join('');
  const evRows=ev.map(e=>`<tr><td>${dt(e.timestamp)}</td><td><span class="badge ${sev(e.severity)}">${esc(e.severity||'Info')}</span></td><td>${esc(e.eventType||'')}</td><td>${esc(e.userName||'')}</td><td class="message">${esc(e.message||'')}</td></tr>`).join('');
  return `<section class="title"><h1>VMware ESXi</h1><p>Hypervisor, virtual machines, datastores and VMware events</p></section><div class="vmHostTabs">${tabs}</div>
  <div class="panel vmHostHead"><div><h2>${esc(h.hostName||h.endpoint)}</h2><p>${esc(h.endpoint)} • ESXi ${esc(h.version||'—')} build ${esc(h.build||'—')}</p></div><span class="badge big ${sev(h.overallStatus)}">${esc(h.overallStatus||'Unknown')}</span></div>
  <section class="cards vmSixCards">${legacyUptimeGauge('ESXi UPTIME',h.uptimeSeconds==null?null:Number(h.uptimeSeconds)/86400,h.uptimeSeconds==null?0:1,'#18b8a7')}${card('CPU',h.cpuUsageMHz==null?'—':Number(h.cpuUsageMHz).toLocaleString('en-US')+' MHz','Current usage')}${card('MEMORY',h.memoryUsageMB==null?'—':Number(h.memoryUsageMB).toLocaleString('en-US')+' MB','Current usage')}${card('MAINTENANCE',String(h.maintenanceMode).toLowerCase()==='true'?'ON':'OFF','Maintenance mode',String(h.maintenanceMode).toLowerCase()==='true'?'warn':'ok')}${`<article class="card vmSummaryCard"><span>VIRTUAL MACHINES</span><strong>${vms.length}</strong><small>${on} Running · ${off} Off${susp?` · ${susp} Suspended`:``}</small></article><article class="card vmDatastoreCard"><span>DATASTORES</span><div class="vmDatastoreBody">${dsHtml}</div></article>`}</section>
  <div class="panel"><h2>Virtual Machines</h2><div class="tablewrap"><table><thead><tr><th>VM</th><th>Status</th><th>vCPU</th><th>Assigned RAM</th><th>VMware Tools</th></tr></thead><tbody>${vmRows||'<tr><td colspan="5" class="empty">No VMs.</td></tr>'}</tbody></table></div></div>
  <div class="panel"><h2>Last 24 Hrs VMware Events</h2><button onclick="window.go('events')">All Events ›</button><div class="tablewrap"><table><thead><tr><th>Time</th><th>Level</th><th>Type</th><th>User</th><th>Message</th></tr></thead><tbody>${evRows||'<tr><td colspan="5" class="empty">No events.</td></tr>'}</tbody></table></div></div>`;
}
window.selectVmwareHost=(ep)=>{selectedVmwareEndpoint=ep;render()};

let selectedEventTab='All',eventPeriod='all';
window.siztekEventReportCategory=()=>selectedEventTab;
const eventPalette=['#3b82f6','#14b8a6','#8b5cf6','#f59e0b','#ec4899','#64748b','#06b6d4','#84cc16','#ef4444','#6366f1'];
const eventCategoryColors={'O/S':'#3b82f6','Hardware':'#f59e0b','VMware':'#8b5cf6','Storage':'#14b8a6'};
// An event group has separate occurrence counts for each selected time window.
// The previous UI filtered the group's last timestamp, but showed its lifetime count.
const eventWeight=(e,period=eventPeriod)=>{
  const field=period==='24h'?'count24h':period==='7d'?'count7d':'repeatCount';
  const count=Number(e[field]);
  return Number.isFinite(count)?Math.max(0,count):0;
};
function eventChartData(rows,key){const map=new Map();rows.forEach(e=>{const name=String(e[key]||'Unknown');map.set(name,(map.get(name)||0)+eventWeight(e))});return [...map].map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value)}
 // Source category remains unchanged for the Events tabs; subcategory is presentation-only.
 const subcategoryColors={
  'Application':'#06b6d4','Database':'#a855f7','Windows Services':'#14b8a6',
  'Security':'#eab308','Exchange':'#3b82f6','Collector':'#ef4444','Other OS':'#64748b',
  'CPU':'#ef4444','Memory':'#8b5cf6','Disk / RAID':'#f59e0b','Fan':'#06b6d4',
  'Power Supply':'#eab308','Temperature':'#f97316','System Board':'#64748b',
  'Firmware / BIOS':'#a855f7','Chassis':'#14b8a6','Network':'#6366f1','Other Hardware':'#94a3b8',
  'ESXi Host':'#8b5cf6','Virtual Machine':'#3b82f6','Datastore / Storage':'#f59e0b',
  'Network / vSwitch':'#06b6d4','vCenter':'#14b8a6','HA / DRS':'#ef4444',
  'vMotion':'#6366f1','Snapshot':'#eab308','Hardware / Sensor':'#f97316',
  'Authentication':'#a855f7','Other VMware':'#94a3b8',
  'Capacity':'#f59e0b','Controller':'#a855f7','Disk / Volume':'#3b82f6',
  'Performance':'#14b8a6','Connectivity':'#06b6d4','Other Storage':'#94a3b8'
 };
 // O/S classification is based on provider identity first, not arbitrary words in a message.
 // Seven fixed buckets; specific service identities are used only when the provider is generic.
 const osRules={
  exchange:/msexchange|microsoft[ ._-]*exchange|exchange[ ._-]*(?:transport|store|repl|mailbox|frontend|back[ ._-]*end|assistants|search|availability|activesync|owa|ews|rpc|dag)/i,
  database:/mssql|sql[ ._-]*server|sqlservr|sqlagent|sqlwriter|sqlbrowser|sql[ ._-]*vss[ ._-]*writer|oracle|ora(?:cle)?[ ._-]*(?:db|database|listener|service)|tnslistener|postgres(?:ql)?|pg_ctl|mysql|mariadb|mongodb|mongod|db2(?:sysc)?|ibm[ ._-]*db2|sqlite|esent|jet[ ._-]*blue|firebird|interbase|redis|couchdb|cassandra|influxdb|clickhouse|sap[ ._-]*hana|sybase|adaptive[ ._-]*server/i,
  security:/security[ ._-]*auditing|microsoft[ ._-]*windows[ ._-]*security|windows[ ._-]*defender|microsoft[ ._-]*antimalware|windows[ ._-]*firewall|windows[ ._-]*filtering[ ._-]*platform|applocker|codeintegrity|deviceguard|credential[ ._-]*guard|lsass|\blsa\b|kerberos|\bkdc\b|netlogon|schannel|ntlm|certificationauthority|certsvc|certificate[ ._-]*services|crypt32|capi2|audit[ ._-]*policy|smartcard|bitlocker|tpm[ ._-]*wmi|windows[ ._-]*hello|aad|entra[ ._-]*id|active[ ._-]*directory[ ._-]*domain[ ._-]*services|directory[ ._-]*service|ntds[ ._-]*(?:general|replication|kcc|database)/i,
  application:/application[ ._-]*error|windows[ ._-]*error[ ._-]*reporting|\.net[ ._-]*runtime|asp\.?net|iis|w3svc|w3wp|iisadmin|http[ ._-]*platform|web[ ._-]*publishing|\bphp\b|\bjava\b|tomcat|apache|nginx|node\.?js|dotnet|jboss|wildfly|weblogic|websphere|sharepoint|biztalk|ssrs|report[ ._-]*server|sap[ ._-]*(?:application|business)|citrix|veeam|fortinet|forticlient|zabbix|prtg|splunk|elastic(?:search)?|kibana|grafana|docker|kubernetes|backup[ ._-]*exec/i,
  windowsService:/service[ ._-]*control[ ._-]*manager|distributedcom|\bdcom\b|winmgmt|\bwmi\b|winrm|task[ ._-]*scheduler|windows[ ._-]*update|windowsupdateclient|bits[ ._-]*client|\bbits\b|dns[ ._-]*server|dns[ ._-]*client|dhcp[ ._-]*server|dhcp[ ._-]*client|print[ ._-]*service|printservice|spooler|group[ ._-]*policy|grouppolicy|user[ ._-]*profile[ ._-]*service|time[ ._-]*service|w32time|terminalservices|remote[ ._-]*desktop[ ._-]*services|termservice|lanmanserver|lanmanworkstation|server[ ._-]*service|workstation[ ._-]*service|eventlog|windows[ ._-]*eventlog|windows[ ._-]*search|searchindexer|windows[ ._-]*installer|msiserver|windows[ ._-]*activation|software[ ._-]*protection|vss|volumesnapshot|hyper[ ._-]*v[ ._-]*(?:vmms|worker|integration)|failoverclustering|cluster[ ._-]*service|network[ ._-]*profile|nlasvc|tcpip|httpservice/i
 };
 const collectorSource=/siztek[\s._-]*(?:infrastructure[\s._-]*)?collector|infrastructure[\s._-]*collector|^collection[\s._-]*(?:failure|failed|error)$|^collector$/i;
 const serviceProvider=/service[ ._-]*control[ ._-]*manager/i;
 function eventSubcategory(e){
   const group=String(e.category||'').toLowerCase();
   const source=String(e.source||'').trim();
   const log=String(e.logName||'').trim();
   const component=String(e.component||e.componentName||e.eventType||'').trim();
   const message=String(e.message||'');
   const identity=[source,component].filter(Boolean).join(' ');
   const detail=[source,component,message].join(' ');
   if(collectorSource.test(source)||collectorSource.test(component))return 'Collector';
   if(group==='o/s'||group.includes('windows')){
     // A service event can explicitly name the affected product; never infer from incidental text.
     if(serviceProvider.test(source)){
       const service=message.match(/(?:the\s+)?([\w.$ -]{2,90}?)\s+(?:service\s+(?:terminated|entered|failed|was|could)|service\s+terminated)|(?:service\s+name\s*[:=]\s*)([\w.$-]+)/i);
       const serviceName=service?(service[1]||service[2]||''):'';
       if(serviceName&&osRules.exchange.test(serviceName))return 'Exchange';
       if(serviceName&&osRules.database.test(serviceName))return 'Database';
       return 'Windows Services';
     }
     if(osRules.exchange.test(identity))return 'Exchange';
     if(osRules.database.test(identity))return 'Database';
     if(osRules.security.test(identity)||/^security$/i.test(log))return 'Security';
     if(osRules.application.test(identity))return 'Application';
     if(osRules.windowsService.test(identity))return 'Windows Services';
     // Known application events may have a generic provider, but an explicit executable/faulting module is meaningful.
     if(/^(?:application|windows logs\/application)$/i.test(log)&&/faulting (?:application|module) name\s*:/i.test(message))return 'Application';
     return 'Other OS';
   }
   if(group.includes('hardware')){
     if(/cpu|processor/.test(detail))return 'CPU';
     if(/memory|dimm|\bram\b/.test(detail))return 'Memory';
     if(/disk|raid|storage|drive|backplane|controller/.test(detail))return 'Disk / RAID';
     if(/fan|blower/.test(detail))return 'Fan';
     if(/power|\bpsu\b|voltage/.test(detail))return 'Power Supply';
     if(/temperature|thermal|overheat/.test(detail))return 'Temperature';
     if(/system board|motherboard|mainboard|\bboard\b/.test(detail))return 'System Board';
     if(/network|ethernet|\bnic\b|\blan\b/.test(detail))return 'Network';
     if(/firmware|\bbios\b|\buefi\b/.test(detail))return 'Firmware / BIOS';
     if(/chassis|intrusion|cover open/.test(detail))return 'Chassis';
     return 'Other Hardware';
   }
   if(group.includes('vmware')){
     if(/datastore|vmfs|storage|\blun\b|\bnfs\b/.test(detail))return 'Datastore / Storage';
     if(/snapshot|consolidat/.test(detail))return 'Snapshot';
     if(/vmotion|migrat/.test(detail))return 'vMotion';
     if(/\bha\b|\bdrs\b|failover|cluster/.test(detail))return 'HA / DRS';
     if(/vswitch|distributed switch|portgroup|network|\bvmnic\b/.test(detail))return 'Network / vSwitch';
     if(/vcenter|vpxd/.test(detail))return 'vCenter';
     if(/virtual machine|\bvm\b|guest|power on|power off/.test(detail))return 'Virtual Machine';
     if(/sensor|hardware|temperature|power supply/.test(detail))return 'Hardware / Sensor';
     if(/auth|login|permission|credential/.test(detail))return 'Authentication';
     if(/esxi|hypervisor|host|hostd/.test(detail))return 'ESXi Host';
     return 'Other VMware';
   }
   if(group.includes('storage')){
     if(/capacity|space|full|usage/.test(detail))return 'Capacity';
     if(/controller|raid/.test(detail))return 'Controller';
     if(/disk|drive|volume/.test(detail))return 'Disk / Volume';
     if(/latency|performance|iops/.test(detail))return 'Performance';
     if(/connect|network|port|link/.test(detail))return 'Connectivity';
     return 'Other Storage';
   }
   return String(e.category||'Other');
 }
function eventCharts(rows){
  const devices=eventChartData(rows,'hostName').slice(0,5);
  const catMap=new Map();
  rows.forEach(e=>{const name=selectedEventTab==='All'?String(e.category||'Other'):eventSubcategory(e);catMap.set(name,(catMap.get(name)||0)+1)});
  const cats=[...catMap].map(([name,value])=>({name,value})).sort((a,b)=>b.value-a.value||a.name.localeCompare(b.name));
  const max=Math.max(1,...devices.map(x=>x.value));
  const deviceHtml=devices.map((x,i)=>`<div class="eventChartBar"><span title="${esc(x.name)}">${esc(x.name)}</span><div class="eventChartTrack"><i style="width:${Math.max(2,100*x.value/max)}%;background:${eventPalette[i%eventPalette.length]}"></i></div><b>${x.value.toLocaleString()}</b></div>`).join('')||'<div class="eventChartEmpty">No matching events</div>';
  const catMax=Math.max(1,...cats.map(x=>x.value));
  const catHtml=cats.map((x,i)=>`<div class="eventVerticalItem" style="flex:0 0 110px;min-width:110px;max-width:110px" title="${esc(x.name)}: ${x.value.toLocaleString()} unique groups"><b>${x.value.toLocaleString()}</b><div class="eventVerticalTrack"><i style="height:${Math.max(2,100*x.value/catMax)}%;background:${selectedEventTab==='All'?(eventCategoryColors[x.name]||eventPalette[i%eventPalette.length]):(subcategoryColors[x.name]||eventPalette[i%eventPalette.length])}"></i></div><span>${esc(x.name)}</span></div>`).join('')||'<div class="eventChartEmpty">No matching events</div>';
  return `<div class="eventAnalyticsHead"><h2>Event Analytics</h2><div class="eventReportTools"><button class="eventReportBtn" type="button" onclick="openEventReportModal()">Last 24 Hrs Event Report</button></div><div class="eventPeriodTabs">${[['all','All'],['24h','24h'],['7d','7d'],['30d','30d']].map(([v,l])=>`<button class="${eventPeriod===v?'active':''}" onclick="setEventPeriod('${v}')">${l}</button>`).join('')}</div></div><div class="eventAnalyticsGrid"><section class="eventAnalyticsCard"><h3>Events by Server / Device <small>Top 5</small></h3><div class="eventChartBars">${deviceHtml}</div></section><section class="eventAnalyticsCard"><h3>${selectedEventTab==='All'?'Events by Category':'Events by Component / Service'} <small>Unique groups</small></h3><div class="eventVerticalBars" style="overflow-x:auto;justify-content:flex-start;min-width:0"><div style="display:flex;align-items:stretch;gap:16px;width:max-content;min-width:min-content;height:100%;margin-left:auto;margin-right:auto">${catHtml}</div></div></section></div>`;
 }

function eventFilteredRows(){
  const all=Array.isArray(data?.events)?data.events:[];
  // SQL's Count24h and Count7d reflect actual occurrences, not merely LastSeen.
  // RepeatCount covers the backend's 30-day event retention/window.
  return all.filter(e=>(selectedEventTab==='All'||e.category===selectedEventTab)&&eventWeight(e)>0);
}
function events(){let tabs=['All','O/S','Hardware','VMware','Storage'];return `<section class="title"><h1>Events</h1><p>Infrastructure events and health alerts</p></section><div class="subtabs">${tabs.map(x=>`<button class="${selectedEventTab===x?'active':''}" onclick="filterEvents('${x}',this)">${x}</button>`).join('')}</div><div id="eventAnalytics"></div><div class="panel"><div id="eventTable"></div></div>`}
window.setEventPeriod=v=>{eventPeriod=v;renderEventTable()};
window.filterEvents=(cat,btn)=>{selectedEventTab=cat;document.querySelectorAll('.legacy-root .subtabs button').forEach(x=>x.classList.remove('active'));if(btn)btn.classList.add('active');renderEventTable()};
function renderEventTable(){const a=eventFilteredRows();const chart=$('#eventAnalytics');if(chart)chart.innerHTML=eventCharts(a);$('#eventTable').innerHTML=`<div class="eventSummaryLine"><b>${a.length}</b> unique event groups <span>•</span> ${a.reduce((n,x)=>n+eventWeight(x),0)} total occurrences</div><div class="tablewrap"><table><thead><tr><th>Last Occurrence</th><th>Category</th><th>Subcategory</th><th>Server / Device</th><th>Level</th><th>Source / Event</th><th>Repeat</th><th>Latest Message</th></tr></thead><tbody>${a.slice(0,200).map(x=>`<tr><td>${dt(x.timestamp)}</td><td>${esc(x.category)}</td><td><span style="display:inline-flex;align-items:center;gap:6px;white-space:nowrap"><i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${esc(subcategoryColors[eventSubcategory(x)]||"#64748b")}"></i>${esc(eventSubcategory(x))}</span></td><td><b>${esc(x.hostName)}</b><small>${esc(x.ip||x.endpoint||'')}${x.logName?' • '+esc(x.logName):''}</small></td><td><span class="badge ${sev(x.level)}">${esc(x.level)}</span></td><td>${esc(x.source)} ${x.eventId?'#'+esc(x.eventId):''}</td><td><span class="repeatBadge">×${eventWeight(x)}</span></td><td class="message">${esc(x.message)}</td></tr>`).join('')||'<tr><td colspan="8" class="empty">No events in this category.</td></tr>'}</tbody></table></div>`}

function legacyRender(target,tab='home',payload){
 if(tab==='events'&&page!=='events'){selectedEventTab='All';eventPeriod='all';}
 data=payload;page=tab;
 if(!data){target.innerHTML='<div class="emptyPage"><h2>Monitoring data unavailable</h2></div>';return;}
 const html=page==='home'?home():page==='inventory'?inventory():page==='windows'?windows():page==='hardware'?hardware():page==='vmware'?vmware():page==='storage'?emptyPage('Storage Hardware','Storage platform monitoring'):page==='backup'?backup():events();
 target.innerHTML=html;
 if(page==='events'){const b=[...target.querySelectorAll('.subtabs button')].find(x=>x.textContent===selectedEventTab)||target.querySelector('.subtabs button');if(b)filterEvents(selectedEventTab,b)}
 if(page==='inventory')filterInventory();
}
return {render:legacyRender};

})();


// Event PDF reporting V1.4: always last 24 hours, regardless of chart time selector.
function eventReportCustomerId(){return window.siztekEventReportCustomerId?.()||null;}
function eventReportEsc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
window.openEventReportModal=()=>{
 const id=eventReportCustomerId();
 const category=window.siztekEventReportCategory?.()||'All';
 if(!id){alert('Select a customer first.');return;}
 document.querySelector('#szEventReportDialog')?.remove();
 const dialog=document.createElement('div');dialog.id='szEventReportDialog';dialog.className='szReportBackdrop';
 dialog.innerHTML=`<div class="szReportPanel" role="dialog" aria-modal="true" aria-labelledby="szReportTitle">
 <div class="szReportHeading"><h3 id="szReportTitle">Last 24 Hrs Event Report</h3><button type="button" onclick="closeEventReportModal()" aria-label="Close">&times;</button></div>
 <p>Last 24 hours only. Customer: <b>${eventReportEsc(window.siztekEventReportCustomerName?.()||'Selected customer')}</b> &nbsp;|&nbsp; Category: <b>${eventReportEsc(category)}</b></p>
 <p class="szReportNote">Includes all matching event groups (not limited to the 200 visible rows). Latest Message is excluded. Repeat counts reflect the last 24 hours.</p>
 <div class="szReportActions"><button class="szReportPrimary" type="button" id="szReportDownload">Save as PDF</button></div>
 <div class="szReportDivider"></div><label class="szReportLabel" for="szReportRecipient">Email recipient (To)</label>
 <input id="szReportRecipient" type="email" autocomplete="email" placeholder="recipient@example.com" />
 <div class="szReportActions"><button class="szReportPrimary" type="button" id="szReportSend">Send PDF attachment</button></div>
 <div id="szReportStatus" role="status" aria-live="polite"></div></div>`;
 dialog.addEventListener('click',e=>{if(e.target===dialog)window.closeEventReportModal()});document.body.appendChild(dialog);
 const endpoint=`/api/reports/events/last24h?customerId=${encodeURIComponent(id)}&category=${encodeURIComponent(category)}`;
 dialog.querySelector('#szReportDownload').onclick=()=>{window.location.href=endpoint;};
 dialog.querySelector('#szReportSend').onclick=async()=>{
   const to=dialog.querySelector('#szReportRecipient').value.trim();const status=dialog.querySelector('#szReportStatus');
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)){status.textContent='Enter a valid recipient email.';return;}
   const button=dialog.querySelector('#szReportSend');button.disabled=true;status.textContent='Preparing report and sending...';
   try{
    const response=await fetch('/api/reports/events/last24h/send',{
      method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({customerId:Number(id),category,to})
    });
    const payload=await response.json().catch(()=>({message:'Unknown response'}));
    if(!response.ok)throw new Error(payload.message||`HTTP ${response.status}`);
    status.textContent='Microsoft Graph accepted the message. Delivery is not yet confirmed.';
   }catch(e){status.textContent='Failed: '+e.message;}finally{button.disabled=false;}
 };
};
window.closeEventReportModal=()=>document.querySelector('#szEventReportDialog')?.remove();

