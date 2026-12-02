let data,page=(location.hash||'#home').slice(1)||'home';const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));const dt=s=>s?new Date(s).toLocaleString('tr-TR'):'—';const pct=n=>n==null?'—':Number(n).toFixed(1)+'%';
function sev(s=''){s=s.toLowerCase();return s.includes('critical')||s.includes('failed')||s.includes('error')?'crit':s.includes('warn')?'warn':'ok'}
let lastPayload='';
async function load(force=false){
  try{
    const next=await(await fetch('/api/dashboard',{cache:'no-store'})).json();
    const payload=JSON.stringify(next),changed=payload!==lastPayload;
    data=next;
    $('#updated').textContent='Son güncelleme '+new Date(data.generatedAt).toLocaleTimeString('tr-TR');
    $('#path').textContent=data.dataPath;
    if(force||changed){
      const sx=window.scrollX,sy=window.scrollY;
      lastPayload=payload; render();
      requestAnimationFrame(()=>window.scrollTo(sx,sy));
    }
  }catch(e){if(!data)$('#content').innerHTML='<div class="emptyPage"><h2>Veri okunamadı</h2><p>'+esc(e)+'</p></div>'}
}
const card=(t,v,s,k='')=>`<article class="card ${k}"><span>${t}</span><strong>${v}</strong><small>${s}</small></article>`;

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
  const inventoryHomeCard=`<article class="card inventoryHomeCard"><span>ENVANTER</span><div class="inventoryCardMain"><strong>${s.inventory}</strong><small>Toplam keşfedilen cihaz</small></div><div class="inventoryStateMini twoState"><span class="monitored"><i></i><b>${invMonitored}</b> Monitored</span><span class="notmonitored"><i></i><b>${invNotMonitored}</b> Not Monitored</span></div></article>`;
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
  const criticalEvents=(data.events||[]).filter(e=>sev(e.level)==='crit'&&eventCategory(e)).map(e=>({...e,homeCategory:eventCategory(e)})).sort((a,b)=>(categoryOrder[a.homeCategory]-categoryOrder[b.homeCategory])||String(b.timestamp||'').localeCompare(String(a.timestamp||'')));
  const winCrit=data.windows.filter(x=>Math.max(x.cpu||0,x.ram||0,...(x.disks||[]).map(d=>d.used||0))>=90).length;
  const winWarn=data.windows.filter(x=>{const m=Math.max(x.cpu||0,x.ram||0,...(x.disks||[]).map(d=>d.used||0));return m>=80&&m<90}).length;
  const diskIssues=data.windows.filter(x=>(x.disks||[]).some(d=>(d.used||0)>=80)).length;
  const hwIssues=(data.hardware||[]).flatMap(x=>realComponents(x).filter(c=>componentHealth(c)!=='ok'));
  const hwCrit=hwIssues.filter(c=>componentHealth(c)==='crit').length, hwWarn=hwIssues.filter(c=>componentHealth(c)==='warn').length;
  const bkSuccess=data.backups.filter(x=>/success/i.test(x.result||'')).length, bkWarn=data.backups.filter(x=>/warn/i.test(x.result||'')).length, bkFail=data.backups.filter(x=>/fail|error/i.test(x.result||'')).length;
  const lastBackup=data.backups.map(x=>x.lastEnd).filter(Boolean).sort().at(-1);
  const allEvents=data.events||[], evErr=allEvents.filter(x=>sev(x.level)==='crit').length, evWarn=allEvents.filter(x=>sev(x.level)==='warn').length;
  const latestEvent=allEvents[0];
  const cats=['Virtual Server','Server Hardware','VMware'];
  const catClass=c=>c==='Virtual Server'?'virtual':c==='Server Hardware'?'hardware':c==='VMware'?'vmware':'backup';
  const problemCounts=Object.fromEntries(cats.map(c=>[c,problems.filter(p=>p.category===c).reduce((n,p)=>n+p.critical,0)]));
  const eventCounts=Object.fromEntries(cats.map(c=>[c,criticalEvents.filter(e=>e.homeCategory===c).length]));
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
  const problemHtml=problemRows.length?problemRows.map(p=>`<div class="criticalRow problemCriticalRow"><span class="criticalDot"></span><div class="criticalMain"><div class="criticalRowTop"><b>${esc(p.name)}</b><span class="criticalCategory">${esc(p.category)}</span></div><div class="criticalDetail">${esc(p.detail)}</div></div><button class="rowDetail" onclick="goPage('${p.target}')">Detay ›</button></div>`).join(''):'<div class="criticalListEmpty"><b>Aktif kritik problem yok</b><span>İzlenen modüllerde Critical / Failed durum bulunmuyor.</span></div>';
  const eventLabel=e=>{const id=e.eventId||e.eventID||e.id||e.recordNumber;const src=e.source||e.logName||'Event';return id?`Event ID ${id} • ${src}`:src};
  const criticalEventHtml=criticalEvents.length?criticalEvents.map(e=>`<div class="criticalRow eventCriticalRow"><span class="criticalDot"></span><div class="criticalMain"><div class="criticalRowTop"><b>${esc(e.hostName||e.server||e.device||e.source||'Event')}</b><span class="criticalCategory">${esc(e.homeCategory)}</span></div><div class="eventIdLine">${esc(eventLabel(e))}</div><div class="criticalDetail">${esc(e.message||'Critical event')}</div></div></div>`).join(''):'<div class="criticalListEmpty"><b>Kritik olay yok</b><span>Critical / Error seviyesinde olay bulunmuyor.</span></div>';
  return `<section class="title homeTitle"><h1>Home</h1><p>Siztek Bilişim altyapısının güncel operasyon özeti</p></section>
  <section class="cards homeCards">${inventoryHomeCard}${card('WINDOWS',s.windows,'İzlenen Windows Server','ok')}${card('SERVER HARDWARE',s.hardware,'İzlenen fiziksel sunucu',hwCrit?'crit':hwWarn?'warn':'ok')}${card('BACKUP',s.backupObjects,'Protected object',bkFail?'crit':bkWarn?'warn':'ok')}${card('EVENTS',s.events,'Tüm kaynaklardan event')}</section><section class="criticalSplit alarmSplit compactCriticalSplit">
    <div class="panel criticalPane criticalOverview"><div class="criticalHeader"><div><h2>Kritik Problemler <span>${problemRows.length}</span></h2><p>${new Set(problemRows.map(x=>x.name)).size} sistem etkileniyor</p></div><i class="criticalStatusDot"></i></div>${bar(problemCounts)}<div class="criticalRows">${problemHtml}</div><div class="criticalFooter"><button class="linkbtn" onclick="goPage(problems[0]?.target||'windows')">Tüm Kritik Problemler ›</button></div></div>
    <div class="panel criticalPane criticalOverview"><div class="criticalHeader"><div><h2>Kritik Olaylar <span>${criticalEvents.length}</span></h2><p>${new Set(criticalEvents.map(e=>e.hostName||e.server||e.device||e.source).filter(Boolean)).size} sistemden Critical / Error</p></div><i class="criticalStatusDot"></i></div>${bar(eventCounts)}<div class="criticalRows">${criticalEventHtml}</div><div class="criticalFooter"><button class="linkbtn" onclick="goPage('events')">Tüm Olaylar Detay ›</button></div></div>
  </section>
  <section class="homeGrid">
    <article class="summaryBox"><div class="summaryHead"><h2>Windows</h2><button onclick="goPage('windows')">Detay ›</button></div><div class="statrow"><span>Monitored</span><b>${data.windows.length}</b></div><div class="statrow"><span>Critical</span><b class="critText">${winCrit}</b></div><div class="statrow"><span>Warning</span><b class="warnText">${winWarn}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>Server Hardware</h2><button onclick="goPage('hardware')">Detay ›</button></div><div class="statrow"><span>Monitored</span><b>${data.hardware.length}</b></div><div class="statrow"><span>Critical Problems</span><b class="critText">${hwCrit}</b></div><div class="statrow"><span>Warning Problems</span><b class="warnText">${hwWarn}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>Backup</h2><button onclick="goPage('backup')">Detay ›</button></div><div class="statrow"><span>Protected</span><b>${data.backups.length}</b></div><div class="statrow"><span>Success</span><b class="okText">${bkSuccess}</b></div><div class="statrow"><span>Warning / Failed</span><b class="${bkFail?'critText':bkWarn?'warnText':''}">${bkWarn+bkFail}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>Events</h2><button onclick="goPage('events')">Detay ›</button></div><div class="statrow"><span>Event Groups</span><b>${allEvents.length}</b></div><div class="statrow"><span>Error / Critical</span><b class="critText">${evErr}</b></div><div class="statrow"><span>Warning</span><b class="warnText">${evWarn}</b></div></article>
    <article class="summaryBox"><div class="summaryHead"><h2>VMware</h2><button onclick="goPage('vmware')">Detay ›</button></div><div class="statrow"><span>ESXi Hosts</span><b>${data.vmware?.hosts?.length||0}</b></div><div class="statrow"><span>Total VMs</span><b>${data.vmware?.vms?.length||0}</b></div><div class="statrow"><span>Powered On</span><b class="okText">${(data.vmware?.vms||[]).filter(v=>/poweredon/i.test(v.powerState||'')).length}</b></div></article>
    <article class="summaryBox noDataBox"><div class="summaryHead"><h2>Storage</h2><button onclick="goPage('storage')">Detay ›</button></div><div class="noDataInner"><strong>NO DATA</strong><span>Monitoring verisi henüz toplanmıyor.</span></div></article>
  </section>`
}
function meter(v,label=''){const n=Math.max(0,Math.min(100,Number(v)||0)),k=n>=90?'crit':n>=80?'warn':'ok';return `<div class="metercell"><div class="meterline"><span class="meter"><i class="${k}" style="width:${n}%"></i></span><b class="metervalue ${k}Text">${n.toFixed(1)}%</b></div>${label?`<small>${esc(label)}</small>`:''}</div>`}
function windowsTable(a){return `<div class="tablewrap"><table class="windowsTable"><thead><tr><th>Server</th><th>Durum</th><th>CPU Usage</th><th>RAM Usage</th><th>En Dolu Disk</th><th>Uptime</th></tr></thead><tbody>${a.map(x=>{let disks=x.disks||[],top=disks.sort((a,b)=>(b.used||0)-(a.used||0))[0],d=top?.used||0;return`<tr><td><b>${esc(x.hostName)}</b><small>${esc(x.ip||x.fqdn)}</small></td><td><span class="badge ${x.status==='Active'?'ok':'warn'}">${esc(x.status||'—')}</span></td><td>${meter(x.cpu)}</td><td>${meter(x.ram)}</td><td>${meter(d,top?.drive||'')}</td><td><b>${x.uptime==null?'—':(x.uptime/24).toFixed(1)+' gün'}</b></td></tr>`}).join('')}</tbody></table></div>`}
function legacyUptimeGauge(label,days,count,color){const valid=days!=null&&Number.isFinite(days);return `<article class="card legacyUptimeCard"><span>${label}</span><div class="legacyUptimeRing" style="--legacy-uptime-color:${color}"><div><strong>${valid?days.toFixed(1)+' gün':'N/A'}</strong><small>${count} kaynak</small></div></div></article>`}
function legacyAverageUptime(items,field,divisor){const values=items.map(x=>x[field]).filter(v=>v!=null&&Number.isFinite(Number(v))&&Number(v)>=0).map(Number);return {days:values.length?values.reduce((a,b)=>a+b,0)/values.length/divisor:null,count:values.length}}
function windows(){return `<section class="title"><h1>Windows Server</h1><p>O/S performans, kapasite ve erişilebilirlik metrikleri</p></section><section class="cards fourCards legacyFiveCards">${card('SERVER',data.windows.length,'Monitoring kapsamı')}${card('ACTIVE',data.windows.filter(x=>x.status==='Active').length,'Monitoring active','ok')}${card('DISK ≥ %80',data.windows.filter(x=>(x.disks||[]).some(d=>(d.used||0)>=80)).length,'Kapasite uyarısı','warn')}${card('DISK ≥ %90',data.windows.filter(x=>(x.disks||[]).some(d=>(d.used||0)>=90)).length,'Kritik kapasite','crit')}${(()=>{const u=legacyAverageUptime(data.windows,'uptime',24);return legacyUptimeGauge('AVG UPTIME',u.days,u.count,'#3989e5')})()}</section><div class="panel dataPanel"><div class="panelhead simple"><div><h2>Windows Servers</h2><p class="panelhint">CPU, RAM ve en dolu disk kullanım oranları</p></div></div>${windowsTable(data.windows)}</div>`}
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
  <div class="panel dataPanel"><div class="inventoryToolbar"><div><h2>Infrastructure Inventory</h2><p class="panelhint">Fiziksel, sanal ve yönetim endpoint'lerinin keşif listesi</p></div><div class="inventoryFilters"><select id="invType" onchange="filterInventory()"><option value="">Tüm Tipler</option>${[...new Set(a.map(x=>x._type).filter(Boolean))].sort().map(x=>`<option>${esc(x)}</option>`).join('')}</select><input id="invSearch" oninput="filterInventory()" placeholder="Hostname, IP, üretici, model ara..."></div></div><div id="inventoryTable"></div></div>`;
}
window.filterInventory=()=>{let q=($('#invSearch')?.value||'').toLowerCase(),t=$('#invType')?.value||'',a=(data.inventory||[]).map(inventoryDisplay).filter(x=>(!t||x._type===t)&&(!q||[x._name,x.hostName,x.fqdn,x.ip,x._maker,x._model,x.os,x.deviceId].some(v=>String(v||'').toLowerCase().includes(q))));$('#inventoryTable').innerHTML=`<div class="tablewrap"><table class="inventoryTable"><thead><tr><th>Device / Host</th><th>Type</th><th>IP Address</th><th>Manufacturer / Model</th><th>O/S / Version</th><th>Discovery / Management</th><th>Status</th><th>Last Seen</th></tr></thead><tbody>${a.map(x=>`<tr><td><b>${esc(x._name)}</b><small>${esc(x.deviceId||x.fqdn||'')}</small></td><td><span class="typepill">${esc(x._type)}</span></td><td>${esc(x.ip||'—')}</td><td><b>${esc(x._maker||'—')}</b><small>${esc(x._model||'')}</small></td><td>${esc(x.os||'—')}<small>${esc(x.version||'')}</small></td><td>${esc(x._management)}</td><td><span class="badge ${/active|monitored/i.test(x.monitoringStatus||'')?'ok':''}">${esc(x.monitoringStatus||'Discovered')}</span></td><td>${x.lastSeen?dt(x.lastSeen):'—'}</td></tr>`).join('')||'<tr><td colspan="8" class="empty">Filtreye uygun cihaz bulunamadı.</td></tr>'}</tbody></table></div><div class="tablecount">${a.length} cihaz gösteriliyor</div>`}
function componentHealth(c){return sev(c.health||c.state||'')}
function realComponents(x){return (x.components||[]).filter(c=>!/collection status/i.test(c.component||'')&&!/not available/i.test(c.health||c.state||''))}
function hwGroup(x,rx){return realComponents(x).filter(c=>rx.test(c.category||''))}
function groupState(a){return a.some(c=>componentHealth(c)==='crit')?'crit':a.some(c=>componentHealth(c)==='warn')?'warn':a.length?'ok':'na'}
function groupBadge(label,a){const st=groupState(a), txt=st==='crit'?'CRITICAL':st==='warn'?'WARNING':st==='ok'?'OK':'N/A';return `<div class="hwMini ${st}"><span>${label}</span><b>${txt}</b><small>${a.length?a.length+' component':'Veri yok'}</small></div>`}
function hardware(){return `<section class="title"><h1>Server Hardware</h1><p>Redfish / BMC fiziksel sunucu sağlık görünümü</p></section><section class="cards">${card('PHYSICAL SERVER',data.hardware.length,'İzlenen fiziksel sunucu')}${card('OK',data.hardware.filter(x=>sev(x.health)==='ok').length,'Sağlıklı','ok')}${card('WARNING',data.hardware.filter(x=>sev(x.health)==='warn').length,'Uyarı','warn')}${card('CRITICAL',data.hardware.filter(x=>sev(x.health)==='crit').length,'Kritik','crit')}</section>${data.hardware.map(x=>{const comps=realComponents(x),cpu=hwGroup(x,/cpu|processor/i),mem=hwGroup(x,/memory/i),storage=hwGroup(x,/storage|raid|physical disk/i),power=hwGroup(x,/power/i),thermal=hwGroup(x,/temperature|thermal/i),fans=hwGroup(x,/fan/i);const issues=comps.filter(c=>componentHealth(c)!=='ok');const temps=thermal.filter(c=>/reading=/i.test(c.value||c.message||'')).slice(0,6);const deviceEvents=(data.hardwareEvents||[]).filter(e=>e.deviceId===x.deviceId).slice(0,5);return `<div class="panel hwDevice"><div class="devicehead"><div><h2>${esc(x.model||x.hostName||x.ip)}</h2><p>${esc(x.vendor)} • ${esc(x.ip)} • Service Tag ${esc(x.serviceTag)}</p></div><div class="hwstatus"><span class="badge big ${sev(x.health)}">${esc(x.health)}</span><small>Collection: ${esc(x.collectionStatus||'—')}</small></div></div><div class="hwSummary">${groupBadge('CPU',cpu)}${groupBadge('Memory',mem)}${groupBadge('RAID / Disks',storage)}${groupBadge('Power',power)}${groupBadge('Fans',fans)}${groupBadge('Temperature',thermal)}</div>${temps.length?`<div class="hwTempSection"><div class="hwTempTitle"><b>Temperatures</b><span>Reading / Critical</span></div><div class="hwTempGrid">${temps.map(renderTempGauge).join('')}</div></div>`:''}<div class="hwIssues"><div class="hwSectionTitle"><b>Current Problems</b><span>${issues.length?issues.length+' active':'No active hardware problem'}</span></div>${issues.length?issues.map(c=>`<div class="hwIssue"><span class="problemdot ${componentHealth(c)}"></span><div><b>${esc(c.component||c.category)}</b><small>${esc(c.category)}${c.value||c.message?' • '+esc(c.value||c.message):''}</small></div><em class="${componentHealth(c)}">${esc(c.health||c.state)}</em></div>`).join(''):'<div class="hwHealthy">Tüm toplanabilen hardware bileşenleri normal.</div>'}</div>${deviceEvents.length?`<div class="hwIssues hwEventHistory"><div class="hwSectionTitle"><b>Recent Hardware Events</b><span>${deviceEvents.length} gösteriliyor</span></div>${deviceEvents.map(e=>`<div class="hwIssue"><span class="problemdot ${sev(e.level)}"></span><div><b>${esc(e.source||e.logName||'Hardware Event')}</b><small>${dt(e.timestamp)}${e.message?' • '+esc(e.message):''}</small></div><em class="${sev(e.level)}">${esc(e.level||'Info')}</em></div>`).join('')}<div class="hwEventLink"><button onclick="goHardwareEvents()">Tüm Hardware Eventlerini Gör ›</button></div></div>`:''}<div class="hwFooter"><span>Normal bileşenler özetlenmiştir. Event geçmişi ayrı kaynaktan okunur.</span><button onclick="toggleComponents(this)">Tüm Bileşenleri Gör</button></div><div class="hwAllComponents">${renderComponentGroups(comps)}</div></div>`}).join('')}`}
window.goHardwareEvents=()=>{goPage('events');setTimeout(()=>{const b=[...document.querySelectorAll('.subtabs button')].find(x=>x.textContent==='Hardware');if(b)filterEvents('Hardware',b)},0)};


function tempValues(c){const raw=String(c.value||c.message||'');const r=raw.match(/Reading\s*=\s*([0-9]+(?:[.,][0-9]+)?)\s*C/i);const cr=raw.match(/Critical\s*=\s*([0-9]+(?:[.,][0-9]+)?)\s*C/i);return {reading:r?parseFloat(r[1].replace(',','.')):null,critical:cr?parseFloat(cr[1].replace(',','.')):null}}
function renderTempGauge(c){const v=tempValues(c);if(v.reading==null||v.critical==null||v.critical<=0)return `<div class="tempGauge"><div class="tempGaugeHead"><b>${esc(c.component||'Temperature')}</b><strong>—</strong></div><small>Temperature value unavailable</small></div>`;const warningStart=Math.min(30,v.critical);const greenPct=Math.max(0,Math.min(100,warningStart/v.critical*100));const marker=Math.max(0,Math.min(100,v.reading/v.critical*100));const isCrit=v.reading>=v.critical;return `<div class="tempGauge ${isCrit?'critical':''}"><div class="tempGaugeHead"><b>${esc(c.component||'Temperature')}</b><strong>${v.reading.toFixed(v.reading%1?1:0)}°C</strong></div><div class="tempTrack"><div class="tempGreen" style="width:${greenPct}%"></div><div class="tempYellow" style="left:${greenPct}%;width:${100-greenPct}%"></div>${isCrit?'<div class="tempRed"></div>':''}<i style="left:${marker}%"></i></div><div class="tempScale"><span>0°C</span><span>${warningStart}°C</span><span>Critical ${v.critical}°C</span></div></div>`}
function componentGroupName(c){const t=((c.category||'')+' '+(c.component||'')).toLowerCase();if(/cpu|processor/.test(t))return 'CPU';if(/memory|dimm/.test(t))return 'Memory';if(/raid|storage|physical disk|virtual disk|controller/.test(t))return 'Storage / RAID';if(/power|psu/.test(t))return 'Power Supply';if(/fan/.test(t))return 'Fans';if(/temperature|thermal|temp/.test(t))return 'Temperature';if(/network|nic|ethernet/.test(t))return 'Network';if(/chassis/.test(t))return 'Chassis';if(/management|manager|bmc|idrac|ilo|xcc/.test(t))return 'Management';return c.category||'Other'}
function renderComponentGroups(comps){const order=['CPU','Memory','Storage / RAID','Power Supply','Fans','Network','Chassis','Management','Other'];const groups={};comps.filter(c=>componentGroupName(c)!=='Temperature').forEach(c=>{const g=componentGroupName(c);(groups[g]??=[]).push(c)});return order.filter(g=>groups[g]?.length).map(g=>`<section class="hwCompGroup"><div class="hwCompGroupHead"><b>${esc(g)}</b><span>${groups[g].length} bileşen</span></div><div class="hwCompList">${groups[g].map(c=>`<div class="hwCompRow"><div><b>${esc(c.component||'—')}</b><small>${esc(c.value||c.message||'')}</small></div><em class="${componentHealth(c)}">${esc(c.health||c.state||'—')}</em></div>`).join('')}</div></section>`).join('')}
window.toggleComponents=(btn)=>{const box=btn.closest('.hwDevice').querySelector('.hwAllComponents');const open=box.classList.toggle('open');btn.textContent=open?'Bileşenleri Gizle':'Tüm Bileşenleri Gör'};
function emptyPage(name,desc){return `<section class="title"><h1>${name}</h1><p>${desc}</p></section><div class="emptyPage"><div class="emptyIcon">◇</div><h2>No Data</h2><p>Bu modül için monitoring verisi henüz toplanmıyor. Alan sonraki Collector modülü için hazır.</p></div>`}
function backupTable(a){return `<div class="tablewrap"><table><thead><tr><th>Protected Server</th><th>Job</th><th>Last Backup</th><th>Duration</th><th>Result</th></tr></thead><tbody>${a.map(x=>`<tr><td><b>${esc(x.protectedServer||x.protectedFqdn||'—')}</b><small>${x.inventoryMatched==='True'?'Inventory matched':'Not matched'}</small></td><td>${esc(x.jobName)}</td><td>${dt(x.lastEnd)}</td><td>${x.durationMinutes??'—'} dk</td><td><span class="badge ${sev(x.result)}">${esc(x.result)}</span></td></tr>`).join('')}</tbody></table></div>`}
function backup(){return `<section class="title"><h1>Backup</h1><p>Protected server / object bazlı yedekleme görünümü</p></section><section class="cards">${card('PROTECTED OBJECT',data.backups.length,'Toplam')}${card('SUCCESS',data.backups.filter(x=>/success/i.test(x.result)).length,'Başarılı','ok')}${card('WARNING',data.backups.filter(x=>/warn/i.test(x.result)).length,'Uyarı','warn')}${card('FAILED',data.backups.filter(x=>/fail/i.test(x.result)).length,'Başarısız','crit')}</section><div class="panel"><h2>Backup Results</h2>${backupTable(data.backups)}</div>`}

let selectedVmwareEndpoint=null;
function bytesText(n){n=Number(n)||0;if(!n)return '—';const t=1024**4,g=1024**3;return n>=t?(n/t).toFixed(2)+' TB':(n/g).toFixed(1)+' GB'}
function vmware(){
  const vm=data.vmware||{},hosts=vm.hosts||[];
  if(!vm.hasData||!hosts.length)return emptyPage('VMware ESXi','ESXi / vCenter monitoring alanı');
  if(!selectedVmwareEndpoint||!hosts.some(h=>h.endpoint===selectedVmwareEndpoint))selectedVmwareEndpoint=hosts[0].endpoint;
  const h=hosts.find(x=>x.endpoint===selectedVmwareEndpoint)||hosts[0];
  const vms=(vm.vms||[]).filter(x=>x.endpoint===h.endpoint),ds=(vm.datastores||[]).filter(x=>x.endpoint===h.endpoint),ev=(vm.events||[]).filter(x=>x.endpoint===h.endpoint).slice(0,10);
  const on=vms.filter(x=>/poweredon/i.test(x.powerState||'')).length,off=vms.filter(x=>/poweredoff/i.test(x.powerState||'')).length,susp=vms.filter(x=>/suspend/i.test(x.powerState||'')).length;
  const up=h.uptimeSeconds==null?'—':(Number(h.uptimeSeconds)/86400).toFixed(1)+' gün';
  const tabs=hosts.map((x,i)=>`<button class="${x.endpoint===h.endpoint?'active':''}" onclick="selectVmwareHost('${esc(x.endpoint)}')">ESX${i+1}<small>${esc(x.hostName||x.endpoint)}</small></button>`).join('');
  const dsHtml=ds.map(d=>{const cap=Number(d.capacityBytes)||0,free=Number(d.freeBytes)||0,used=Math.max(0,cap-free),pc=cap?used/cap*100:0;return `<div class="vmDs"><div><b>${esc(d.name)}</b><span>${bytesText(used)} / ${bytesText(cap)}</span></div><div class="vmDsBar"><i style="width:${Math.min(100,pc).toFixed(1)}%"></i></div><small>${pc.toFixed(1)}% used • ${String(d.accessible).toLowerCase()==='true'?'Accessible':'Not accessible'}</small></div>`}).join('')||'<div class="empty">Datastore verisi yok.</div>';
  const vmRows=vms.map(v=>{const ps=String(v.powerState||'').toLowerCase(),k=ps.includes('poweredon')?'ok':ps.includes('suspend')?'warn':'crit',label=ps.includes('poweredon')?'ON':ps.includes('suspend')?'SUSPENDED':'OFF';return `<tr><td><b>${esc(v.name)}</b><small>${esc(v.guestOS||'')}</small></td><td><span class="badge ${k}">${label}</span></td><td>${v.vcpu??'—'}</td><td>${v.assignedMemoryMB==null?'—':Number(v.assignedMemoryMB).toLocaleString('tr-TR')+' MB'}</td><td>${esc(v.toolsStatus||'—')}</td></tr>`}).join('');
  const evRows=ev.map(e=>`<tr><td>${dt(e.timestamp)}</td><td><span class="badge ${sev(e.severity)}">${esc(e.severity||'Info')}</span></td><td>${esc(e.eventType||'')}</td><td>${esc(e.userName||'')}</td><td class="message">${esc(e.message||'')}</td></tr>`).join('');
  return `<section class="title"><h1>VMware ESXi</h1><p>Hypervisor, sanal makineler, datastore ve VMware event görünümü</p></section><div class="vmHostTabs">${tabs}</div>
  <div class="panel vmHostHead"><div><h2>${esc(h.hostName||h.endpoint)}</h2><p>${esc(h.endpoint)} • ESXi ${esc(h.version||'—')} build ${esc(h.build||'—')}</p></div><span class="badge big ${sev(h.overallStatus)}">${esc(h.overallStatus||'Unknown')}</span></div>
  <section class="cards vmSixCards">${legacyUptimeGauge('ESXi UPTIME',h.uptimeSeconds==null?null:Number(h.uptimeSeconds)/86400,h.uptimeSeconds==null?0:1,'#18b8a7')}${card('CPU',h.cpuUsageMHz==null?'—':Number(h.cpuUsageMHz).toLocaleString('tr-TR')+' MHz','Current usage')}${card('MEMORY',h.memoryUsageMB==null?'—':Number(h.memoryUsageMB).toLocaleString('tr-TR')+' MB','Current usage')}${card('MAINTENANCE',String(h.maintenanceMode).toLowerCase()==='true'?'ON':'OFF','Maintenance mode',String(h.maintenanceMode).toLowerCase()==='true'?'warn':'ok')}${`<article class="card vmSummaryCard"><span>VIRTUAL MACHINES</span><strong>${vms.length}</strong><small>${on} Running · ${off} Off${susp?` · ${susp} Suspended`:``}</small></article><article class="card vmDatastoreCard"><span>DATASTORES</span><div class="vmDatastoreBody">${dsHtml}</div></article>`}</section>
  <div class="panel"><h2>Virtual Machines</h2><div class="tablewrap"><table><thead><tr><th>VM</th><th>Status</th><th>vCPU</th><th>Assigned RAM</th><th>VMware Tools</th></tr></thead><tbody>${vmRows||'<tr><td colspan="5" class="empty">VM yok.</td></tr>'}</tbody></table></div></div>
  <div class="panel"><h2>Recent VMware Events</h2><div class="tablewrap"><table><thead><tr><th>Time</th><th>Level</th><th>Type</th><th>User</th><th>Message</th></tr></thead><tbody>${evRows||'<tr><td colspan="5" class="empty">Event yok.</td></tr>'}</tbody></table></div></div>`;
}
window.selectVmwareHost=(ep)=>{selectedVmwareEndpoint=ep;render()};

let selectedEventTab='All';
function events(){let tabs=['All','O/S','Hardware','VMware','Storage'];return `<section class="title"><h1>Events</h1><p>Altyapı olayları ve sağlık uyarıları</p></section><div class="subtabs">${tabs.map((x,i)=>`<button class="${i?'':'active'}" onclick="filterEvents('${x}',this)">${x}</button>`).join('')}</div><div class="panel"><div id="eventTable"></div></div>`}
window.filterEvents=(cat,btn)=>{selectedEventTab=cat;document.querySelectorAll('.subtabs button').forEach(x=>x.classList.remove('active'));btn.classList.add('active');let a=cat==='All'?data.events:data.events.filter(x=>x.category===cat);$('#eventTable').innerHTML=`<div class="eventSummaryLine"><b>${a.length}</b> benzersiz event grubu <span>•</span> ${a.reduce((n,x)=>n+(Number(x.repeatCount)||1),0)} toplam occurrence</div><div class="tablewrap"><table><thead><tr><th>Last Occurrence</th><th>Category</th><th>Server / Device</th><th>Level</th><th>Source / Event</th><th>Repeat</th><th>Latest Message</th></tr></thead><tbody>${a.slice(0,200).map(x=>`<tr><td>${dt(x.timestamp)}</td><td>${esc(x.category)}</td><td><b>${esc(x.hostName)}</b><small>${esc(x.logName)}</small></td><td><span class="badge ${sev(x.level)}">${esc(x.level)}</span></td><td>${esc(x.source)} ${x.eventId?'#'+esc(x.eventId):''}</td><td><span class="repeatBadge">×${Number(x.repeatCount)||1}</span></td><td class="message">${esc(x.message)}</td></tr>`).join('')||'<tr><td colspan="7" class="empty">Bu kategori için veri yok.</td></tr>'}</tbody></table></div>`}
window.goPage=(p)=>{page=p;document.querySelectorAll('#nav button').forEach(x=>x.classList.toggle('active',x.dataset.page===p));location.hash=p;render();};
function render(){let html=page==='home'?home():page==='inventory'?inventory():page==='windows'?windows():page==='hardware'?hardware():page==='vmware'?vmware():page==='storage'?emptyPage('Storage Hardware','Storage platform monitoring alanı'):page==='backup'?backup():events();$('#content').innerHTML=html;document.querySelectorAll('#nav button').forEach(x=>x.classList.toggle('active',x.dataset.page===page));if(page==='events'){const b=[...document.querySelectorAll('.subtabs button')].find(x=>x.textContent===selectedEventTab)||document.querySelector('.subtabs button');filterEvents(selectedEventTab,b)}if(page==='inventory')filterInventory()}
document.querySelectorAll('#nav button').forEach(b=>b.onclick=()=>{document.querySelectorAll('#nav button').forEach(x=>x.classList.remove('active'));b.classList.add('active');page=b.dataset.page;location.hash=page;render()});window.addEventListener('hashchange',()=>{const p=(location.hash||'#home').slice(1)||'home';if(p!==page){page=p;render()}});$('#refresh').onclick=()=>load(true);load(true);setInterval(()=>load(false),30000);
