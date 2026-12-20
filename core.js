/* Pure catalogue operations, shared with the Node tests. */
'use strict';
const Radar = (() => {
  const types = {
    20:'輸入驗證不當',22:'目錄穿越',23:'相對路徑穿越',59:'連結解析不當',73:'檔案路徑控制不當',74:'注入弱點',
    77:'命令注入',78:'作業系統命令注入',79:'跨站腳本',89:'SQL 注入',94:'程式碼注入',95:'動態程式碼注入',
    116:'輸出編碼不當',119:'記憶體界限控制不當',120:'緩衝區溢位',121:'堆疊緩衝區溢位',122:'堆積緩衝區溢位',
    125:'越界讀取',134:'格式字串控制不當',138:'特殊元素處理不當',190:'整數溢位',191:'整數下溢',200:'敏感資訊洩漏',
    250:'過度授權執行',264:'權限與存取控制',269:'權限管理不當',276:'預設權限不當',284:'存取控制不當',285:'授權不當',
    287:'身分驗證不當',288:'驗證繞過',290:'身分冒用',295:'憑證驗證不當',306:'缺少身分驗證',312:'敏感資訊明文儲存',
    319:'敏感資訊明文傳輸',347:'簽章驗證不當',352:'跨站請求偽造',362:'競爭條件',367:'檢查與使用的時差',
    399:'資源管理錯誤',400:'資源消耗失控',415:'重複釋放記憶體',416:'釋放後使用記憶體',426:'不受信任的搜尋路徑',
    427:'搜尋路徑控制不當',434:'檔案上傳限制不足',470:'反射操作控制不當',476:'空指標解參照',494:'下載缺少完整性檢查',
    502:'不安全的反序列化',506:'內嵌惡意程式碼',522:'憑證保護不足',601:'開放重新導向',611:'XML 外部實體處理不當',
    639:'授權繞過',668:'資源存取暴露',693:'保護機制失效',732:'權限設定錯誤',787:'越界寫入',798:'硬編碼憑證',
    829:'引入不受信任的功能',843:'型別混淆',862:'缺少授權檢查',863:'授權檢查不當',908:'使用未初始化資源',
    918:'伺服器端請求偽造',917:'運算式語言注入',943:'查詢邏輯注入',1188:'不安全的預設設定',1336:'範本注入'
  };
  const fallback = [
    [/privilege escalation|elevation of privilege/i,'權限提升'],[/code execution/i,'程式碼執行'],
    [/denial.of.service/i,'阻斷服務'],[/bypass/i,'安全機制繞過'],[/information disclosure/i,'資訊洩漏'],
    [/memory corruption/i,'記憶體損毀'],[/buffer overflow/i,'緩衝區溢位'],[/spoofing/i,'身分偽冒'],
    [/arbitrary file read/i,'任意檔案讀取'],[/command injection/i,'命令注入']
  ];
  function classify(item) {
    const type = item.cwe.map(c => types[c.slice(4)]).find(Boolean);
    return type || fallback.find(([pattern]) => pattern.test(item.title))?.[1] || item.cwe[0] || '未分類';
  }
  function enrich(item) {
    const category = classify(item);
    const index = [item.id,item.vendor,item.product,item.title,category,...item.cwe].join(' ').toLowerCase();
    return {...item,category,index};
  }
  function severity(score) {
    if (score == null) return 'none';
    return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  }
  function percent(score) {
    if (score == null) return '—';
    if (score > 0 && score < .0001) return '<0.01%';
    if (score > .9999 && score < 1) return '>99.99%';
    return (score*100).toFixed(2)+'%';
  }
  function shift(day, n) {
    return new Date(Date.parse(day+'T00:00:00Z') + 86400000*n).toISOString().slice(0,10);
  }
  function series(data, end, n) {
    const buckets = new Map();
    for(let i=n-1;i>=0;i--) buckets.set(shift(end,-i),0);
    for(const row of data) if(buckets.has(row.added)) buckets.set(row.added,buckets.get(row.added)+1);
    return [...buckets.entries()];
  }
  function hashId(hash) {
    if (typeof hash !== 'string' || !/^#CVE-\d{4}-\d{4,19}$/i.test(hash)) return null;
    return hash.slice(1).toUpperCase();
  }
  function extract(text) {
    return [...new Set((text.match(/\bCVE-\d{4}-\d{4,19}\b/gi)||[]).map(v=>v.toUpperCase()))];
  }
  function isWatched(item,state) {
    return state.stars.has(item.id)||state.vendors.has(item.vendor);
  }
  function select(items,f,state) {
    const terms=f.query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const out = items.filter(i=>
      (f.mode!=='watch'||isWatched(i,state)) && (f.mode!=='done'||state.done.has(i.id)) &&
      (!f.vendor||i.vendor===f.vendor) && (!f.severity||severity(i.cvss)===f.severity) &&
      (!f.epss||(i.epss!=null && i.epss>=Number(f.epss))) && (!f.ransom||i.ransom) &&
      (!f.batch||f.batch.has(i.id)) && (!f.day||i.added===f.day) &&
      (!f.from||i.added>=f.from) && terms.every(term=>i.index.includes(term)));
    const priority=(a,b)=>Number(state.done.has(a.id))-Number(state.done.has(b.id))||
      Number(!!b.ransom)-Number(!!a.ransom)||(b.epss??-1)-(a.epss??-1)||(b.cvss??-1)-(a.cvss??-1)||
      b.added.localeCompare(a.added)||a.id.localeCompare(b.id);
    const compare = {priority,score:(a,b)=>(b.cvss??-1)-(a.cvss??-1),prob:(a,b)=>(b.epss??-1)-(a.epss??-1),
      oldest:(a,b)=>a.added.localeCompare(b.added),recent:(a,b)=>b.added.localeCompare(a.added)};
    return out.sort(compare[f.order]||compare.recent);
  }
  function csvCell(value) {
    let str=String(value??'').replace(/[\r\n\t]+/g,' ');
    if (/^\s*[=+@\-＝＋－＠]/.test(str)) str="'"+str;
    return '"'+str.replaceAll('"','""')+'"';
  }
  function csv(items,state) {
    const rows = [['CVE','收錄日','廠商','產品','名稱','分類','CWE','CVSS','版本','EPSS (0–1)','勒索軟體關聯','美國聯邦民政機關期限','追蹤','已處理']];
    for (const i of items) rows.push([i.id,i.added,i.vendor,i.product,i.title,i.category,i.cwe.join(' '),i.cvss,i.version,i.epss,
      i.ransom?'已知':'未知',i.due,isWatched(i,state)?'是':'否',state.done.has(i.id)?'是':'否']);
    return '\uFEFF'+rows.map(r=>r.map(csvCell).join(',')).join('\r\n');
  }
  // Never persist batch data or arbitrary keys from a previous storage version.
  function viewConfig(f){
    if(!f||f.batch||typeof f.query!=='string'||f.query.length>300)return null;
    if(!['all','watch','done'].includes(f.mode)||!['recent','oldest','score','prob','priority'].includes(f.order))return null;
    if(!['','critical','high','medium','low','none'].includes(f.severity)||!['','.9','.5','.1','.01'].includes(f.epss))return null;
    if(typeof f.vendor!=='string'||![f.from,f.day].every(d=>d===''||/^\d{4}-\d\d-\d\d$/.test(d)))return null;
    const {query,mode,vendor,order,ransom,severity,epss,from,day}=f;
    return {query,mode,vendor,order,ransom:!!ransom,severity,epss,from,day};
  }
  function comparePeriods(data,end,days){
    const first=shift(end,1-days),prior=shift(first,-days);
    let current=0,previous=0;
    for(const item of data){
      if(item.added>=first&&item.added<=end)current++;
      else if(item.added>=prior&&item.added<first)previous++;
    }
    return {current,previous,change:current-previous};
  }
  function alertIndex(data){
    const byId=new Map();
    for(const name of ['tw','recent']){
      const feed=data[name];
      if(!Array.isArray(feed?.items)||!/^\d{4}-\d\d-\d\d$/.test(feed.asOf))throw Error('Bad feed');
      for(const i of feed.items){
        if(typeof i.id!=='string'||hashId('#'+i.id)!==i.id||typeof i.title!=='string'||!/^\d{4}-\d\d-\d\d$/.test(i.date))throw Error('Bad alert');
        if(name==='tw'&&(typeof i.path!=='string'||!/^[A-Za-z0-9_-]{1,120}$/.test(i.path)))throw Error('Bad advisory path');
        if(name==='recent'&&i.cvss!=null&&(!Number.isFinite(i.cvss)||i.cvss<0||i.cvss>10))throw Error('Bad score');
        const row=byId.get(i.id)||{id:i.id,index:i.id.toLowerCase()};
        if(row[name])throw Error('Duplicate alert');
        row[name]=i;
        if(name==='recent'){
          row.category=classify(i);
          row.index+=' '+[row.category,...i.cwe,i.wp?'wordpress':''].join(' ').toLowerCase();
        }
        row.index+=' '+i.title.toLowerCase();
        byId.set(i.id,row);
      }
    }
    return byId;
  }
  function findAlerts(index,kind,query){
    const terms=query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const match=kind==='wp'?r=>r.recent?.wp:kind==='tw'?r=>r.tw:kind==='recent'?r=>r.recent:()=>true;
    const day=r=>kind==='tw'?r.tw.date:r.recent?.date||r.tw.date;
    return Array.from(index.values()).filter(r=>match(r)&&terms.every(t=>r.index.includes(t)))
      .sort((a,b)=>day(b).localeCompare(day(a))||b.id.localeCompare(a.id));
  }
  function compareAlerts(ids,kev,index){
    const result={confirmed:[],supplemental:[],absent:[]};
    for(const id of new Set(ids)){
      if(kev.has(id))result.confirmed.push(id);
      else if(index.has(id))result.supplemental.push(id);
      else result.absent.push(id);
    }
    return result;
  }
  return {alertIndex,findAlerts,compareAlerts,viewConfig,comparePeriods,enrich, severity, percent, shift, series, extract, hashId, select, isWatched, csv, csvCell};
})();
if(typeof module!=='undefined') module.exports=Radar;
