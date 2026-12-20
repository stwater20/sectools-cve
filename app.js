'use strict';
(() => {
const $=id=>document.getElementById(id);
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num=value=>value.toLocaleString('en-US');
const paths={
  bookmark:'<path d="M6 3h12v18l-6-4-6 4z"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 7.5v.2"/>',
  paste:'<rect x="8" y="3" width="8" height="4" rx="1"/><path d="M8 5H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V6a1 1 0 0 0-1-1h-3M8 12h8M8 16h5"/>',
  down:'<path d="M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5"/>',
  search:'<circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/>',
  sort:'<path d="M7 4v16m-4-4 4 4 4-4m5 4V4l-4 4m4-4 4 4"/>',
  tune:'<path d="M3 7h6m4 0h8M3 17h10m4 0h4"/><circle cx="11" cy="7" r="2"/><circle cx="15" cy="17" r="2"/>',
  star:'<path d="m12 2.8 2.8 5.8 6.4.9-4.6 4.5 1.1 6.4-5.7-3-5.7 3 1.1-6.4-4.6-4.5 6.4-.9z"/>',
  check:'<path d="m4 12 5 5L20 6"/>',
  close:'<path d="m6 6 12 12M18 6 6 18"/>',
  lock:'<rect x="4.5" y="10" width="15" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/>',
  right:'<path d="m9 5 7 7-7 7"/>', left:'<path d="m15 5-7 7 7 7"/>',
  data:'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14a8 3 0 0 0 16 0V5m-16 7a8 3 0 0 0 16 0"/>',
  alert:'<path d="M12 2 2 20h20L12 2Zm0 7v4m0 3v.1"/>',
  copy:'<rect x="8" y="8" width="12" height="13" rx="2"/><path d="M15 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>'
};
const icon=(name)=>`<svg aria-hidden="true" class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${paths[name]}</svg>`;
document.querySelectorAll('[data-icon]').forEach(i=>i.outerHTML=icon(i.dataset.icon));
let all=[], meta, byId, entries=[], vendors=[], page=1, period=30, timer, openedId='', memoryOnly=false;
const pageSize=20;
const defaults=()=>({query:'',vendor:'',severity:'',epss:'',ransom:false,mode:'all',batch:null,day:'',from:'',order:'recent'});
let f=defaults();
const state={stars:new Set(),vendors:new Set(),done:new Set()};
const key='sectools.radar.1';
let views=[];
const viewsKey=key+'.views';
const selectorKeys=['query','vendor','severity','epss','order'];
const label={critical:'嚴重',high:'高',medium:'中',low:'低／無',none:'無評分'};
const dateLabel=d=>d.slice(5).replace('-','/');
const score=i=>`<span class="score ${Radar.severity(i.cvss)}" title="CVSS ${esc(i.version)}　${label[Radar.severity(i.cvss)]}">${i.cvss==null?'—':i.cvss.toFixed(1)}</span>`;
const toPercent=Radar.percent;
const icoLabel=(name,txt)=>icon(name)+' '+esc(txt);
function readState(){
  try {
    const obj=JSON.parse(localStorage.getItem(key)||'{}');
    for(const k of Object.keys(state)){
      if(Array.isArray(obj[k])) state[k]=new Set(obj[k].filter(s=>k==='vendors'?vendors.includes(s):byId.has(s)));
    }
  } catch {memoryOnly=true;}
}
function loadViews(){
  try{
    const saved=JSON.parse(localStorage.getItem(viewsKey)||'[]');
    if(Array.isArray(saved))for(const v of saved.slice(0,10)){
      const config=Radar.viewConfig(v?.config);
      if(config&&typeof v.name==='string'&&v.name.length<=24&&(!config.vendor||vendors.includes(config.vendor)))views.push({name:v.name,config});
    }
  }catch{memoryOnly=true;}
}
function saveViews(){
  try{localStorage.setItem(viewsKey,JSON.stringify(views));}
  catch{notice('無法儲存常用篩選，設定只在此分頁生效。');}
  renderViews();
}
function renderViews(){
  const bar=$('saved');
  bar.hidden=!views.length;
  const config=JSON.stringify(Radar.viewConfig(f));
  bar.innerHTML=views.map((v,j)=>`<button data-view="${j}" aria-pressed="${JSON.stringify(v.config)===config}">${esc(v.name)}</button>`).join('');
}
function manageViews(){
  const config=Radar.viewConfig(f);
  const hint=[f.query,f.vendor,f.severity&&label[f.severity],f.epss&&'EPSS ≥ '+Number(f.epss)*100+'%',f.ransom&&'勒索關聯',f.day,f.from&&f.from+' 起',{watch:'我的追蹤',done:'已處理',all:'全部漏洞'}[f.mode],$('order').selectedOptions[0].textContent].filter(Boolean).join(' · ');
  show('常用篩選',`<p>將目前的搜尋、篩選日期及排序存到這個瀏覽器。最多 10 組，點選名稱即可套用。</p>
   ${!config?'<p>批次比對清單不會儲存。請先移除批次條件。</p>':views.length>=10?'<p>已達上限，請先移除一組。</p>':`<p class="hint">${esc(hint)}</p><div class="saveForm"><input id="viewName" autocomplete="off" spellcheck="false" maxlength="24" aria-label="篩選名稱" placeholder="例如 每週修補清單"><button class="primary" id="storeView">儲存篩選</button></div>`}
   ${views.map((v,j)=>`<div class="viewRow"><button class="flat" data-view="${j}">${esc(v.name)}</button><button class="flat" data-remove="${j}" aria-label="刪除 ${esc(v.name)}">刪除</button></div>`).join('')}`);
  const input=$('viewName');
  if(!input)return;
  input.focus();
  input.oninput=()=>input.setCustomValidity('');
  input.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing)$('storeView').click();};
  $('storeView').onclick=()=>{
    const name=input.value.trim();
    if(!name||views.some(v=>v.name===name)){
      input.setCustomValidity(name?'請改用其他名稱':'請輸入名稱');input.reportValidity();return;
    }
    views.push({name,config});saveViews();close();toast('已加入常用篩選');
  };
}
function save(){
  try{localStorage.setItem(key,JSON.stringify(Object.fromEntries(Object.entries(state).map(([k,s])=>[k,[...s]]))));}
  catch{memoryOnly=true;notice('瀏覽器封鎖儲存，設定只保留至本頁關閉。');}
}
function notice(txt){
  $('warn').textContent=txt;$('warn').hidden=false;
}
function toast(txt){
  clearTimeout(timer);$('toast').hidden=false;$('toast').textContent=txt;
  timer=setTimeout(()=>$('toast').hidden=true,2400);
}
function pressed(el,b){el.setAttribute('aria-pressed',String(b));}
function setFilter(fields,move=false){
  Object.assign(f,fields);page=1;
  selectorKeys.forEach(k=>{if($(k).value!==f[k]) $(k).value=f[k];});
  render();
  if(move)$('catalog').scrollIntoView({block:'start'});
}
function reset(fields={},move=false){setFilter({...defaults(),...fields},move);}
function toggle(set,value){if(set.has(value))set.delete(value);else set.add(value);save();}
function favorite(id,restore=false){
  toggle(state.stars,id);render();
  toast(state.stars.has(id)?'已追蹤 '+id:'已移除單筆追蹤'+(state.vendors.has(byId.get(id).vendor)?'，仍在廠商追蹤中':''));
  if(restore)document.querySelector('[data-star="'+id+'"]')?.focus({preventScroll:true});
}
function summary(){
  const totals=[
    ['all','收錄總數',all.length,'data','涵蓋 '+num(vendors.length)+' 家廠商'],
    ['critical','嚴重漏洞',all.filter(i=>i.cvss>=9).length,'alert','CVSS 9.0 至 10.0'],
    ['ransom','勒索軟體關聯',all.filter(i=>i.ransom).length,'lock','CISA 已確認關聯']
  ];
  $('totals').innerHTML=totals.map(([id,name,n,ic,sub])=>`<button class="metric ${id}" data-focus="${id}" aria-label="只看${name}，共 ${n} 筆"><span class="metricHead">${icon(ic)}${name}</span><strong>${num(n)}</strong><span class="sub">${sub}</span><svg class="ratio" aria-hidden="true" viewBox="0 0 100 4" preserveAspectRatio="none"><rect width="100" height="4" rx="2"/><rect width="${n/all.length*100}" height="4" rx="2"/></svg></button>`).join('');
  $('allCount').textContent=num(all.length);
  $('vendor').insertAdjacentHTML('beforeend',vendors.map(v=>`<option value="${esc(v)}">${esc(v)}</option>`).join(''));
  $('updated').textContent='資料更新 '+meta.asOf+'　·　已確認遭實際利用的 CVE';
  if(Date.now()-Date.parse(meta.asOf)>4*86400000)notice('目前顯示保存的資料，請至 CISA 與 FIRST 核對最新資訊。');
  chart();
}
function chart(){
  const data=Radar.series(all,meta.asOf,period);
  const max=Math.max(1,...data.map(([,n])=>n));
  const peak=data.find(([,n])=>n===max);
  const stats=Radar.comparePeriods(all,meta.asOf,period);
  $('countPeriod').textContent=num(stats.current);
  $('delta').textContent='較前 '+period+' 天'+(stats.change?' '+(stats.change>0?'多 ':'少 ')+Math.abs(stats.change)+' 筆':'持平');
  $('delta').title='前一期新增 '+stats.previous+' 筆';
  $('periodName').textContent='近 '+period+' 天新增';
  $('firstDate').textContent=dateLabel(data[0][0]);
  $('lastDate').textContent=dateLabel(meta.asOf);
  const chartTip=peak?'最高 '+dateLabel(peak[0])+' · '+peak[1]+' 筆':'此期間沒有新增';
  $('chartLabel').textContent=chartTip;
  document.querySelectorAll('[data-days]').forEach(b=>pressed(b,+b.dataset.days===period));
  $('chart').innerHTML=data.map(([d,n])=>{
    const h=n?Math.max(n/max*98,7):3;
    const title=d+' 新增 '+n+' 筆';
    return `<button data-date="${d}" class="${n===max?'peak':''}" aria-label="${title}" title="${title}" ${n?'':'disabled'}><svg viewBox="0 0 20 100" preserveAspectRatio="none" aria-hidden="true"><rect x="2" y="${100-h}" width="16" height="${h}" rx="1.4"/></svg></button>`;
  }).join('');
  const show=e=>{const b=e.target.closest('button');if(b)$('chartLabel').textContent=b.title;};
  const hide=()=>$('chartLabel').textContent=chartTip;
  $('chart').onmouseover=show;$('chart').onfocusin=show;
  $('chart').onmouseleave=hide;$('chart').onfocusout=hide;
}
function row(i){
  const starred=state.stars.has(i.id),done=state.done.has(i.id);
  const name=esc(i.vendor),product=esc(i.product);
  const trackingVendor=state.vendors.has(i.vendor);
  return `<tr data-id="${i.id}">
    <td class="star"><button class="icon" aria-pressed="${starred}" data-star="${i.id}" aria-label="追蹤 ${i.id}" title="${starred?'取消單筆追蹤':'追蹤這筆漏洞'}">${icon('star')}</button></td>
    <td class="id"><button data-detail="${i.id}">${i.id}</button><span>${done?`<b>${icon('check')}已處理</b> `:''}${i.added}</span></td>
    <td class="product"><strong title="${name}">${trackingVendor?icon('star'):''}${name}</strong><span title="${product}">${product}</span></td>
    <td class="category"><span>${esc(i.category)}</span></td>
    <td class="cv"><span class="mobile">CVSS </span>${score(i)}</td>
    <td class="prob"><span class="mobile">EPSS </span>${esc(toPercent(i.epss))}<svg aria-hidden="true" viewBox="0 0 100 4"><rect width="100" height="4" rx="2"/><rect width="${(i.epss||0)*100}" height="4" rx="2"/></svg></td>
    <td class="flag">${i.ransom?`<span>${icoLabel('lock','已知')}<span class="mobile">關聯</span></span>`:'<span class="unknown">未知</span>'}</td>
    <td class="arrow">${icon('right')}</td>
  </tr>`;
}
function render(){
  renderViews();
  $('rationale').hidden=f.order!=='priority';
  pressed($('priority'),f.order==='priority');
  entries=Radar.select(all,f,state);
  const count=Math.ceil(entries.length/pageSize);
  page=Math.min(page,count||1);
  const start=(page-1)*pageSize,end=Math.min(page*pageSize,entries.length);
  $('result').textContent='共 '+num(entries.length)+' 筆';
  $('rows').innerHTML=entries.slice(start,end).map(row).join('');
  $('empty').hidden=!!entries.length;
  $('empty').innerHTML=entries.length?'':f.mode==='watch'&&!state.stars.size&&!state.vendors.size?
    '<h3>建立你的追蹤清單</h3><p>點選漏洞旁的星號，或追蹤整個廠商。</p><button data-action="manage">選擇廠商</button>':
    f.mode==='done'&&!state.done.size?'<h3>還沒有已處理項目</h3><p>在漏洞詳情中標記處理進度。</p><button data-mode="all">查看全部</button>':
    '<h3>找不到符合條件的漏洞</h3><p>本目錄僅收錄 CISA KEV，沒有結果不代表產品安全。</p><button data-reset>清除篩選</button>';
  if(!entries.length&&f.query.trim()&&feeds){
    const n=Radar.findAlerts(alerts,'all',f.query).length;
    if(n)$('empty').insertAdjacentHTML('beforeend',` <button class="primary" data-feed="all" data-search>查看 ${num(n)} 筆相關公告</button>`);
  }
  $('export').disabled=!entries.length;
  $('watchCount').textContent=num(all.filter(i=>Radar.isWatched(i,state)).length);
  $('doneCount').textContent=num(state.done.size);
  for(const b of document.querySelectorAll('[data-mode]'))pressed(b,b.dataset.mode===f.mode);
  pressed($('ransom'),f.ransom);
  for(const k of ['score','prob'])$(k+'Head').setAttribute('aria-sort',k===f.order?'descending':'none');
  for(const b of $('chart').querySelectorAll('button'))pressed(b,b.dataset.date===f.day);
  const tags=[];
  if(f.batch)tags.push(['batch','批次比對 '+f.batch.size+' 筆']);
  if(f.day)tags.push(['day',f.day+' 收錄']);
  if(f.from)tags.push(['from',f.from+' 起']);
  if(f.severity)tags.push(['severity','CVSS '+label[f.severity]]);
  if(f.vendor)tags.push(['vendor',f.vendor]);
  if(f.epss)tags.push(['epss','EPSS ≥ '+Number(f.epss)*100+'%']);
  if(f.ransom)tags.push(['ransom','有勒索關聯']);
  $('tags').innerHTML=tags.map(([k,v])=>`<button data-drop="${k}" aria-label="取消${esc(v)}">${esc(v)} ${icon('close')}</button>`).join('')+
    (tags.length||f.query?'<button class="flat" data-reset>重設篩選</button>':'');
  $('pages').innerHTML=entries.length?
    `<span>${num(start+1)}–${num(end)} / ${num(entries.length)} 筆</span><div>
    <button data-page="1" ${page===1?'disabled':''}>首頁</button>
    <button aria-label="上一頁" data-page="${page-1}" ${page===1?'disabled':''}>${icon('left')}</button>
    <strong>${page} / ${count}</strong>
    <button aria-label="下一頁" data-page="${page+1}" ${page===count?'disabled':''}>${icon('right')}</button>
    <button data-page="${count}" ${page===count?'disabled':''}>末頁</button></div>`:'';
}
function show(title,html){
  $('dialogTitle').textContent=title;
  $('content').innerHTML=html;
  if(!$('sheet').open)$('sheet').showModal();
  $('sheet').scrollTop=0;
}
function close(){
  if(openedId)history.replaceState(null,'',location.pathname+location.search);
  openedId='';$('sheet').close();$('content').replaceChildren();
}
let alerts=new Map(),feeds=null,scope='recent',limit=15;
const twBase='https://www.nics.nat.gov.tw/core_business/information_security_information_sharing/Vulnerability_Alert_Announcements/';
const outLink=(url,label)=>`<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
function delayed(key){
  return !feeds[key].ok||Date.now()-Date.parse(feeds[key].asOf)>4*86400000;
}
function feedDate(key){
  return feeds[key].asOf+(delayed(key)?'（沿用舊資料）':'');
}
function related(id){
  const row=alerts.get(id);
  if(!row)return '';
  const {tw,recent}=row;
  return `<section class="also">
    ${tw?`<h3>資安院警訊 · ${tw.date}</h3><p>${outLink(twBase+tw.path,tw.title)}</p>`:''}
    ${recent?`<h3>NVD · ${recent.date} 公開</h3>
    <p>${esc(row.category)}　${recent.cvss==null?'尚未評分':'CVSS '+esc(recent.version)+' '+score(recent)}</p>
    <p lang="en">${esc(recent.title)}</p>`:''}
    <p class="hint">同步日　${tw?'資安院 '+feedDate('tw')+'　':''}${recent?'NVD '+feedDate('recent'):''}</p>
    </section>`;
}
function browse(kind,q=''){
  if(!feeds)return;
  scope=kind;
  show('漏洞公告查詢',`
    <div class="detailActions" id="feedTabs">
      <button data-scope="all">全部</button><button data-scope="tw">台灣警訊</button>
      <button data-scope="recent">NVD 近期</button><button data-scope="wp">WordPress</button>
    </div>
    <label class="search">${icon('search')}<input id="alertSearch" type="search" maxlength="200" placeholder="搜尋產品、弱點類型或 CVE" aria-label="搜尋漏洞公告" autocomplete="off" spellcheck="false" data-gramm="false"></label>
    <p class="hint" id="alertHelp"></p>
    <div id="alertCount" role="status"></div><div id="advisories"></div>
    <button id="moreAlerts" hidden>顯示更多</button>`);
  $('alertSearch').value=q;
  $('alertSearch').oninput=()=>showAlerts();
  $('moreAlerts').onclick=()=>showAlerts(true);
  showAlerts();
}
function showAlerts(more=false){
  for(const btn of $('feedTabs').children)btn.setAttribute('aria-pressed',btn.dataset.scope===scope);
  const notes={all:'兩份公告按 CVE 編號合併。',tw:'依資安院公告標題提及的 CVE 整理，每個編號顯示最近一次公告。',recent:'NVD 近期資料涵蓋約 8 天，排除已撤回的編號。',wp:'NVD 近期說明提及 WordPress 的項目，可能涉及外掛、佈景主題或核心。'};
  $('alertHelp').textContent=notes[scope]+'只有標記 KEV 的項目已列入 CISA 目錄。';
  const list=Radar.findAlerts(alerts,scope,$('alertSearch').value);
  const from=more?limit:0;
  limit=from+15;
  const updated=[scope!=='recent'&&scope!=='wp'?'資安院 '+feedDate('tw'):'',scope!=='tw'?'NVD '+feedDate('recent'):''].filter(Boolean);
  $('alertCount').textContent=num(list.length)+' 筆 CVE　同步日 '+updated.join(' · ');
  if(!more)$('advisories').replaceChildren();
  const html=list.slice(from,limit).map(row=>{
    const {id,recent,tw}=row;
    const focus=scope==='tw'?tw:recent||tw;
    return `<article class="alertRow">
      <header>${outLink('./#'+id,id)}
      ${byId.has(id)?'<b>KEV</b>':''}${tw?'<span>台灣警訊</span>':''}
      <time>${focus.date}</time></header>
      <p>${esc(focus.title||'請查閱原始公告')}</p>
      <div>${recent?`${esc(row.category)}　${recent.cvss==null?'尚未評分':'CVSS '+esc(recent.version)+' '+score(recent)}`:''}
      ${tw?outLink(twBase+tw.path,'資安院原文'):''} ${outLink('https://nvd.nist.gov/vuln/detail/'+id,'NVD')}</div>
    </article>`;
  }).join('');
  $('advisories').insertAdjacentHTML('beforeend',html||'<p>沒有符合的公告，請試試較短的產品名稱或其他來源。</p>');
  $('moreAlerts').hidden=list.length<=limit;
  if(more)$('advisories').children[from]?.querySelector('a')?.focus({preventScroll:true});
}
async function loadAlerts(){
  try{
    const response=await fetch('./data/alerts.json',{cache:'no-cache'});
    if(!response.ok)throw Error('Feed request failed');
    const data=await response.json();
    alerts=Radar.alertIndex(data);feeds=data;
    $('twN').textContent=num(data.tw.items.length);
    $('recentN').textContent=num(data.recent.items.length);
    $('wpN').textContent=num(data.recent.items.filter(i=>i.wp).length);
    $('feedNote').textContent=['tw','recent'].some(delayed)?'部分公告沿用舊資料':'按 CVE 計數，含未列入 KEV 的項目';
    for(const el of document.querySelectorAll('button[data-feed]'))el.disabled=false;
    if(meta){
      render();
      if($('extraRecord')&&openedId)$('extraRecord').innerHTML=related(openedId);
      if($('comparison')?.textContent)compare();
    }
  }catch{
    $('feedNote').textContent='公告暫時無法載入，仍可查詢 KEV';
  }
}
function detail(id){
  const i=byId.get(id); if(!i)return;
  openedId=id;
  history.replaceState(null,'','#'+id);
  const watched=state.stars.has(id),vendorWatched=state.vendors.has(i.vendor),done=state.done.has(id);
  show(id,`
    <div class="detailActions">
      <button data-action="fav" aria-pressed="${watched}">${icoLabel('star',watched?'已追蹤':'追蹤編號')}</button>
      <button data-action="done" aria-pressed="${done}">${icoLabel('check',done?'已處理':'標記已處理')}</button>
      <button data-action="copy">${icoLabel('copy','複製連結')}</button>
    </div>
    <h3>${esc(i.vendor)} · ${esc(i.product)}</h3><p class="issue">${esc(i.category)}</p>
    <p lang="en">${esc(i.title)}</p>
    <div class="facts">
      <div><span>CVSS ${esc(i.version)}</span><strong>${score(i)} ${label[Radar.severity(i.cvss)]}</strong></div>
      <div><span>EPSS 機率</span><strong>${esc(toPercent(i.epss))}</strong></div>
      <div><span>勒索軟體關聯</span><strong>${i.ransom?'已確認':'未知'}</strong></div>
    </div>
    <p class="hint">EPSS 為未來 30 天觀察到利用活動的預估機率。即使分數低，這筆漏洞仍已有實際利用紀錄。</p>
    <dl>
      <dt>收錄日期</dt><dd>${i.added}</dd>
      <dt>弱點類型</dt><dd>${i.cwe.map(esc).join('、')||'未提供'}</dd>
      <dt>美國聯邦修補期限</dt><dd>${i.due}</dd>
    </dl>
    <p class="hint">期限針對美國聯邦民政行政部門機關。請向原廠核對實際部署版本與安全更新，依組織政策安排處理。</p>
    <div class="detailActions"><button data-action="vendor" aria-pressed="${vendorWatched}">${icoLabel('star',(vendorWatched?'取消追蹤 ':'追蹤廠商 ')+i.vendor)}</button>
    <button data-action="narrow">查看同廠商</button></div>
    <div id="extraRecord">${related(id)}</div>
    <h3>核對原始資料</h3>
    <div class="links"><a href="https://www.cve.org/CVERecord?id=${id}" target="_blank" rel="noopener noreferrer">CVE.org</a>
    <a href="https://nvd.nist.gov/vuln/detail/${id}" target="_blank" rel="noopener noreferrer">NVD</a>
    <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${id}" target="_blank" rel="noopener noreferrer">CISA KEV</a></div>`);
}
function manage(){
  show('追蹤設定',`
    <p>追蹤廠商後，其已收錄和日後新增的漏洞都會出現在「我的追蹤」。星號可單獨追蹤特定 CVE。</p>
    <p class="hint">${memoryOnly?'瀏覽器目前無法儲存，關閉分頁後設定會消失。':'設定只存於這台裝置的瀏覽器，不需帳號，沒有郵件通知。'}</p>
    <h3>已追蹤廠商</h3><div id="watchTags"></div>
    <h3>選擇廠商</h3>
    <label class="search">${icon('search')}<input id="find" type="search" aria-label="搜尋廠商" placeholder="搜尋廠商" autocomplete="off" data-gramm="false" data-gramm_editor="false" data-enable-grammarly="false" spellcheck="false"></label>
    <div id="companies"></div><button class="primary" data-action="viewWatch">查看我的追蹤</button>`);
  $('find').oninput=companies;companies();
}
function companies(){
  const q=$('find').value.toLowerCase().trim();
  $('companies').innerHTML=vendors.filter(v=>v.toLowerCase().includes(q)).map(v=>
    `<button data-track="${esc(v)}" aria-pressed="${state.vendors.has(v)}">${esc(v)}${icon('star')}</button>`).join('')||'<p>沒有符合的廠商。</p>';
  $('watchTags').innerHTML=[...state.vendors].map(v=>`<button data-track="${esc(v)}" aria-label="取消追蹤 ${esc(v)}">${esc(v)} ${icon('close')}</button>`).join('')||'尚未追蹤任何廠商';
}
function batch(){
  show('批次比對 CVE',`
    <p>從修補清單或通報中貼上編號，比對 CISA KEV、台灣警訊與 NVD 近期公告。系統會自動擷取、去除重複，只在本機運算，不上傳也不儲存貼上的文字。</p>
    <label for="paste">CVE 清單或純文字（上限 20 萬字元）</label>
    <textarea id="paste" rows="6" placeholder="CVE-2021-44228&#10;CVE-2023-34362" maxlength="200000" spellcheck="false" autocomplete="off" data-gramm="false" data-gramm_editor="false" data-enable-grammarly="false"></textarea>
    <div class="detailActions"><button class="primary" data-action="compare">比對清單</button><button data-action="example">填入範例</button></div>
    <div id="comparison" aria-live="polite"></div>`);
  $('paste').oninput=()=>$('comparison').replaceChildren();
  $('paste').focus();
}
function compare(){
  const ids=Radar.extract($('paste').value);
  const result=$('comparison');
  if(!ids.length){result.textContent='找不到有效 CVE 編號，請確認格式或試用範例。';return;}
  const {confirmed,supplemental,absent:misses}=Radar.compareAlerts(ids,byId,alerts),count=confirmed.length;
  const also=confirmed.filter(id=>alerts.get(id)?.tw);
  const links=group=>group.slice(0,40).map(id=>outLink('./#'+id,id)+(alerts.get(id)?.tw?'（台灣警訊）':'')).join('、')+(group.length>40?' …':'');
  result.innerHTML=`<h3>共 ${num(ids.length)} 筆，${num(count)} 筆在 KEV 中</h3>
    ${feeds?'':'<p class="hint">其他公告尚未載入，目前只比對 KEV。</p>'}
    ${also.length?`<details><summary>其中 ${num(also.length)} 筆也有台灣警訊</summary><p>${links(also)}</p></details>`:''}
    ${supplemental.length?`<h3>另有 ${num(supplemental.length)} 筆僅符合其他公告</h3><p>${links(supplemental)}</p>
      ${supplemental.length>40?`<details><summary>所有符合其他公告的編號</summary><pre>${supplemental.join('\n')}</pre></details>`:''}`:''}
    ${misses.length?`<details><summary>目前資料未收錄 ${num(misses.length)} 筆</summary><pre>${misses.join('\n')}</pre></details>`:''}
    <p class="hint">未收錄不等於沒有風險。本次只比對 CVE 編號，不判斷你的系統是否受影響。</p>
    ${count?'<button class="primary" data-action="applyBatch">查看 KEV 項目</button>':''}`;
  result.scrollIntoView({block:'nearest'});
}
function about(){
  show('資料與判讀方式',`
    <h3>CISA KEV · 已遭利用漏洞</h3>
    <p>只收錄 CISA 確認有實際利用紀錄的漏洞。收錄日可能晚於 CVE 公告日。「勒索關聯未知」代表尚無確認資訊。</p>
    <h3>台灣警訊與 NVD 近期公告</h3>
    <p>國家資通安全研究院 RSS 標題中的 CVE 與 NVD 近期約八天的公開資料，可在其他漏洞公告和批次比對中查詢。WordPress 是 NVD 說明的關鍵字篩選。各分類可能重疊，分開計數。是否已遭利用僅依 KEV 標示。追蹤、趨勢、修補清單與 CSV 僅涵蓋 KEV。</p>
    <p class="hint">${feeds?'資安院同步日 '+feedDate('tw')+'，NVD 近期同步日 '+feedDate('recent')+'。':'其他公告尚未載入。'}公告摘要僅供辨識，請以原始公告為準。<a href="./data/NOTICE.txt" target="_blank" rel="noopener noreferrer">CVE 授權與資料出處</a></p>
    <h3>CVSS · 技術嚴重度</h3>
    <p>取自 NVD 提供的基本分數，依序採用 4.0、3.1、3.0，同版優先選用 Primary。不同版本的分數不宜直接等同。點選編號可查看版本。</p>
    <h3>EPSS · 未來 30 天利用機率</h3>
    <p>FIRST 每日模型估計觀察到利用活動的機率。機率不代表受害程度，低分也無法推翻過往已遭利用的紀錄。</p>
    <h3>修補優先序</h3><p>未處理的項目優先，接著比較勒索關聯、EPSS、CVSS 與收錄日。未評分排在有分數之後，這份排序未計入你的資產暴露程度。</p><h3>資料範圍與更新時間</h3>
    <p>${meta?`共 ${num(all.length)} 筆。KEV 發布日 ${meta.kevDate}，EPSS 評估日 ${meta.epssDate}，NVD 同步日 ${meta.asOf}。資料日期以 UTC 計。每天台北時間 00:43 排程彙整，更新失敗會保留上次成功的版本。`:'請查看頁尾原始資料連結。'}「—」表示資料尚未提供。中文弱點類型依 CWE 或原始標題整理。${outLink('https://github.com/stwater20/sectools-cve/actions/workflows/refresh.yml','查看自動更新紀錄')}</p>
    <p>趨勢和概覽均以完整目錄計算，點選摘要可重設其他條件並檢視相符項目。CSV 匯出所有符合條件的頁面。</p>
    <h3>隱私</h3>
    <p>搜尋及批次清單都在瀏覽器內處理。常用篩選（含搜尋字詞）、追蹤和已處理狀態存於本機，清除網站資料會移除這些紀錄。匯出檔含追蹤和處理狀態，請妥善保管。</p>
    <p lang="en">This product uses the NVD API but is not endorsed or certified by the NVD.</p>`);
}
function exportCsv(){
  const url=URL.createObjectURL(new Blob([Radar.csv(entries,state)],{type:'text/csv;charset=utf-8'}));
  const a=document.createElement('a');a.href=url;a.download='sectools-kev-'+meta.asOf+'.csv';a.click();
  setTimeout(()=>URL.revokeObjectURL(url),5000);
  toast('已匯出 '+num(entries.length)+' 筆');
}
function onAction(action,btn){
  const i=byId?.get(openedId);
  switch(action){
    case 'copy': if(!navigator.clipboard){btn.textContent='請複製網址列';break;} navigator.clipboard.writeText(location.href).then(()=>{btn.textContent='已複製';},()=>{btn.textContent='請複製網址列';}); break;
    case 'fav': favorite(i.id);detail(i.id);break;
    case 'done': toggle(state.done,i.id);render();detail(i.id);break;
    case 'vendor': toggle(state.vendors,i.vendor);render();detail(i.id);break;
    case 'narrow': close();reset({vendor:i.vendor},true);break;
    case 'manage': manage();break;
    case 'viewWatch':close();reset({mode:'watch'},true);break;
    case 'example':$('paste').value='CVE-2021-44228\nCVE-2023-34362\nCVE-2021-44228';compare();break;
    case 'compare':compare();break;
    case 'applyBatch': {
      const matches=Radar.extract($('paste').value).filter(id=>byId.has(id));close();reset({batch:new Set(matches)},true);break;
    }
  }
}
function listClick(e){
  const btn=e.target.closest('button');
  if(!btn){
    const tr=e.target.closest('[data-id]');
    if(tr&&!window.getSelection()?.toString())detail(tr.dataset.id);
    return;
  }
  const d=btn.dataset;
  if(d.feed){browse(d.feed,d.search!==undefined?f.query:'');return;}
  if(d.scope){scope=d.scope;showAlerts();return;}
  if(d.view!=null){
    const v=views[Number(d.view)];
    if($('sheet').open)close();
    reset(v.config,true);return;
  }
  if(d.remove!=null){views.splice(Number(d.remove),1);saveViews();manageViews();return;}
  if(d.action){onAction(d.action,btn);return;}
  if(d.track){
    const top=$('companies').scrollTop;
    toggle(state.vendors,d.track);companies();render();$('companies').scrollTop=top;
    const label=[...$('companies').children].find(el=>el.dataset.track===d.track);label?.focus({preventScroll:true});return;
  }
  if(d.detail)detail(d.detail);
  else if(d.star)favorite(d.star,true);
  else if(d.mode)reset({mode:d.mode});
  else if(d.date)reset({day:d.date},true);
  else if(d.focus)reset(d.focus==='ransom'?{ransom:true}:d.focus==='critical'?{severity:'critical'}:{},true);
  else if(d.days){period=Number(d.days);chart();if(f.from)setFilter({from:Radar.shift(meta.asOf,1-period)});}
  else if(d.sort)setFilter({order:f.order===d.sort?'recent':d.sort});
  else if(d.page){page=Number(d.page);render();$('catalog').scrollIntoView({block:'start'});}
  else if(d.drop)setFilter({[d.drop]:defaults()[d.drop]});
  else if('reset' in d)reset({mode:f.mode});
}
$('about').onclick=about;
$('close').onclick=close;
$('sheet').oncancel=e=>{e.preventDefault();close();};
$('sheet').addEventListener('click',e=>{
  if(e.target!==$('sheet'))return;
  const r=$('sheet').getBoundingClientRect();
  if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)close();
});
function start(data){
  if(![data.asOf,data.kevDate,data.epssDate].every(d=>/^\d{4}-\d\d-\d\d$/.test(d))||!Array.isArray(data.items)||!data.items.length||!data.items.every(i=>/^CVE-\d{4}-\d{4,19}$/.test(i.id)&&[i.added,i.due].every(d=>/^\d{4}-\d\d-\d\d$/.test(d))))throw Error('Bad data');
  all=data.items.map(Radar.enrich);
  meta=data;
  vendors=[...new Set(all.map(i=>i.vendor))].sort((a,b)=>a.localeCompare(b));
  byId=new Map(all.map(i=>[i.id,i]));
  readState();loadViews();$('views').onclick=manageViews;summary();render();$('ready').hidden=false;
  $('batch').disabled=false;
  $('manage').onclick=manage;
  $('priority').onclick=()=>setFilter({order:f.order==='priority'?'recent':'priority'});
  $('period').onclick=()=>reset({from:Radar.shift(meta.asOf,1-period)},true);
  $('ransom').onclick=()=>setFilter({ransom:!f.ransom});
  $('batch').onclick=batch;$('export').onclick=exportCsv;
  selectorKeys.forEach(k=>$(k).addEventListener(k==='query'?'input':'change',()=>setFilter({[k]:$(k).value})));
  document.addEventListener('click',listClick);
  document.addEventListener('keydown',e=>{
    if(e.key==='/'&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&!$('sheet').open&&!e.target.matches('input,textarea,select')){
      e.preventDefault();$('query').focus();
    }
  });
  function hash(){
    const id=Radar.hashId(location.hash);
    if(id&&byId.has(id)){detail(id);return;}
    if(id){
      openedId=id;
      reset({query:id});
      show(id,`
        <div id="extraRecord">${related(id)}</div>
        <h3>目前未列入 CISA KEV</h3>
        <p>截至 ${meta.asOf}，本站的已遭利用漏洞目錄未收錄這個編號。這不代表漏洞不存在或沒有風險，新公開的資訊也可能尚未同步。</p>
        <p>請查閱原始紀錄與供應商公告，核對版本、影響範圍及修補方式。</p>
        <div class="links">
          <a href="https://www.cve.org/CVERecord?id=${id}" target="_blank" rel="noopener noreferrer">CVE.org</a>
          <a href="https://nvd.nist.gov/vuln/detail/${id}" target="_blank" rel="noopener noreferrer">NVD</a>
        </div>`);
      return;
    }
    if(openedId)close();
  }
  window.addEventListener('hashchange',hash);hash();
}
loadAlerts();
fetch('./data/kev.json',{cache:'no-cache'}).then(res=>{if(!res.ok)throw Error('Request failed');return res.json();}).then(start).catch(err=>{
  console.error('KEV load failed',err);
  $('updated').innerHTML='暫時無法載入目錄，請檢查連線。 <a href="./">重新整理</a>';
});
})();
