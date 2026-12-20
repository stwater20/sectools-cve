'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const R=require('../core.js');
const data=require('../data/kev.json');
const rows=data.items.map(R.enrich);
const state={stars:new Set(),vendors:new Set(),done:new Set()};
const empty={query:'',order:'recent'};
test('published data passes schema and chronology checks',()=>{
  assert.ok(rows.length>=1000);
  assert.equal(new Set(rows.map(r=>r.id)).size,rows.length);
  for(const i of rows){
    assert.match(i.id,/^CVE-\d{4}-\d{4,19}$/);
    assert.ok(i.added<=data.asOf);
    assert.ok(i.title && i.vendor && i.product && i.category);
    assert.ok(i.cvss===null||(i.cvss<=10&&i.cvss>=0));
    assert.ok(i.epss===null||(i.epss<=1&&i.epss>=0));
  }
});
test('extract IDs from notes, ignore malformed IDs and deduplicate',()=>{
  assert.deepEqual(R.extract('CVE-2021-44228;cve-2021-44228 CVE-123  CVE-2025-12345xx'),['CVE-2021-44228']);
  assert.deepEqual(R.extract('NO-IDs'),[]);
});
test('severity and probability boundaries distinguish low scores from missing scores',()=>{
  assert.deepEqual([null,0,3.9,4,6.9,7,8.9,9,10].map(R.severity),['none','low','low','medium','medium','high','high','critical','critical']);
  assert.equal(R.percent(.00001),'<0.01%');assert.equal(R.percent(null),'—');assert.equal(R.percent(.91234),'91.23%');
});
test('watchlist is a union of companies and individual selections',()=>{
  const a=rows[0],b=rows.find(i=>i.vendor!==a.vendor);
  const w={stars:new Set([a.id,b.id]),vendors:new Set([a.vendor]),done:new Set([a.id])};
  const result=R.select(rows,{...empty,mode:'watch'},w);
  assert.equal(result.length,rows.filter(i=>i.vendor===a.vendor).length+1);
  assert.deepEqual(R.select(rows,{...empty,mode:'done'},w),[a]);
});
test('multiple filters intersect and ranking handles nulls',()=>{
  const r=R.select(rows,{...empty,query:'cve-2021-44228 apache',severity:'critical',batch:new Set(['CVE-2021-44228'])},state);
  assert.equal(r.length,1);
  const s=R.select(rows,{...empty,order:'prob',epss:'.5',ransom:true},state);
  assert.ok(s.length>0&&s.every((x,i)=>x.epss>=.5&&x.ransom&&(!i||s[i-1].epss>=x.epss)));
  assert.ok(R.select(rows,{...empty,query:'目錄穿越'},state).length>0);
});
test('date filtering uses inclusive dates even across leap day',()=>{
  const series=R.series([{added:'2024-02-29'},{added:'2024-02-28'},{added:'2024-03-02'}],'2024-03-01',2);
  assert.deepEqual(series,[['2024-02-29',1],['2024-03-01',0]]);
  for(const n of [30,90]){
    const sum=R.series(rows,data.asOf,n).reduce((sum,p)=>sum+p[1],0);
    assert.equal(sum,R.select(rows,{...empty,from:R.shift(data.asOf,1-n)},state).length);
  }
});
test('CSV quotes delimiters, preserves Chinese and mitigates spreadsheet formulas',()=>{
  assert.equal(R.csvCell('a"b,c'),'"a""b,c"');
  assert.equal(R.csvCell('=1+2'),'"\'=1+2"');
  assert.equal(R.csvCell('  @evil'),'"\'  @evil"');
  assert.equal(R.csvCell(null),'""');
  const csv=R.csv(rows,state);assert.ok(csv.startsWith('\uFEFF"CVE"'));assert.equal(csv.split('\r\n').length,rows.length+1);
});
test('deep links only accept complete ASCII CVE identifiers, including IDs outside KEV',()=>{
  assert.equal(R.hashId('#cve-2021-44228'),'CVE-2021-44228');
  assert.equal(R.hashId('#CVE-2026-100000001'),'CVE-2026-100000001');
  for(const invalid of ['#CVE-2021-44228?x', '#CVE-2024-121', '#cve-2022-1234/attack', '#CVE-2022-1234%3Ctest%3E', '#CVE-2022-1234"><img>', '#CVE-2022-1234\n', '', null]){
    assert.equal(R.hashId(invalid),null);
  }
});

test('priority respects completion, known ransomware, probability and missing data',()=>{
  const list=[['A',false,1],['B',true,null],['C',true,.2],['D',true,.9]].map(([id,ransom,epss])=>({id,ransom,epss,added:'2025-01-01'}));
  const result=R.select(list,{...empty,order:'priority'},{...state,done:new Set(['D'])});
  assert.deepEqual(result.map(i=>i.id),['C','B','A','D']);
});
test('named filters reject batches and do not retain arbitrary fields',()=>{
  const f={query:'test',mode:'watch',order:'priority',day:'',from:'',epss:'',vendor:'',severity:'',raw:'sensitive'};
  assert.equal(R.viewConfig({...f,batch:new Set()}),null);
  assert.equal(R.viewConfig(f).raw,undefined);
  assert.equal(R.viewConfig(f).order,'priority');
});
test('two consecutive windows do not overlap',()=>{
  const data=[1,2,3,4,4,5].map(n=>({added:'2026-01-0'+n}));
  assert.deepEqual(R.comparePeriods(data,'2026-01-04',2),{current:3,previous:2,change:1});
});

test('published alert sources keep their counts after cross-reference',()=>{
  const data=require('../data/alerts.json');
  const ix=R.alertIndex(data);
  for(const key of ['tw','recent'])assert.equal(R.findAlerts(ix,key,'').length,data[key].items.length);
  assert.equal(R.findAlerts(ix,'wp','').length,data.recent.items.filter(i=>i.wp).length);
  assert.equal(R.findAlerts(ix,'all','').length,ix.size);
});
test('one CVE can match two bulletins without double counting KEV',()=>{
  const date='2025-01-02',id='CVE-2025-1234';
  const tw={asOf:date,items:[{date,id,title:'更新',path:'nics_002'}]};
  const recent={asOf:date,items:[{date,id,title:'WordPress',wp:true,cwe:['CWE-79'],cvss:0}]};
  const ix=R.alertIndex({tw,recent});
  assert.equal(ix.size,1);
  assert.equal(R.findAlerts(ix,'all','wordpress 跨站腳本 更新')[0].id,id);
  assert.deepEqual(R.compareAlerts([id,id,'other'],new Set([id]),ix),{confirmed:[id],supplemental:[],absent:['other']});
  assert.deepEqual(R.compareAlerts([id],new Set(),ix).supplemental,[id]);
  tw.items[0].path='../spoof';
  assert.throws(()=>R.alertIndex({tw,recent}));
});
