import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {resolve,join} from 'node:path';
import {createHash} from 'node:crypto';
import {overlap,counts,compareBootstrap} from './expanded-evaluation.mjs';
const sha = data => createHash('sha256').update(data).digest('hex');
const option=(n,f)=>process.argv.find(a=>a.startsWith(n+'='))?.slice(n.length+1)??f;
const root=option('--root','benchmarks/secbench-expanded'),out=option('--output','reports/code-comparison-expanded');
const read=async p=>JSON.parse(await readFile(p,'utf8'));
const manifest=await read(root+'/manifest.json'),labels=await read(root+'/labels.json'),protocol=await read(option('--protocol',root+'/protocol.json'));
for(const [p,h]of Object.entries(protocol.detectorHashes))if(sha(await readFile(p))!==h)throw Error('Frozen detector changed: '+p);
for(const [name,codes]of [['semgrep-community',[0,1]],['semgrep-noderg',[0,1]],['codeql-create',[0]],['codeql',[0]],['snyk',[0,1]]]){
 const receipt=await read(out+'/'+name+'-run.json');if(!codes.includes(receipt.exitCode))throw Error(name+' did not complete successfully; refusing to score an infrastructure failure as a clean scan.');
}
const normalize=p=>{let v;try{v=decodeURIComponent(String(p));}catch{v=String(p);}return v.replace(/^file:\/\//i,'').replace(/\\/g,'/').replace(/^\/([A-Z]:)/i,'$1');};
const base=normalize(manifest.source).replace(/\/$/,'')+'/';
const path=p=>{const n=normalize(p);return n.toLowerCase().startsWith(base.toLowerCase())?n.slice(base.length):n.replace(/^\.\//,'');};
const cwes=v=>[...String(v??'').matchAll(/(?:CWE[-/]|cwe-)(\d+)/gi)].map(m=>Number(m[1]));
const convert=f=>({file:path(f.file),region:{startLine:f.line,startColumn:f.column??1,endLine:f.endLine??f.line,endColumn:f.endColumn??((f.column??1)+1)},cwes:cwes([f.cwe,...(f.cwes??[])]),rule:f.ruleId,engine:f.engine??'ast'});
const core=await read(out+'/raw/noderg-core.json'),eslint=await read(out+'/raw/eslint-standalone.json'),engines={};
engines['NodeRG AST']=core.findings.filter(f=>(f.engine??'ast')==='ast').map(f=>({...convert(f),cwes:cwes(f.cwe)}));
engines['ESLint Security']=eslint.findings.map(convert);
const skipped={},toolDiagnostics={},scanned={};
for(const [name,file]of [['Semgrep CE community','semgrep-community.stdout'],['NodeRG Semgrep rules','semgrep-noderg.stdout']]){
 const data=await read(out+'/raw/'+file);
 engines[name]=data.results.map(f=>({file:path(f.path),region:{startLine:f.start.line,startColumn:f.start.col,endLine:f.end.line,endColumn:f.end.col},cwes:cwes(f.extra.metadata?.cwe),rule:f.check_id}));
 skipped[name]=(data.errors??[]).filter(e=>e.path&&/pars|syntax|timeout/i.test(String(e.type))).map(e=>path(e.path));
 scanned[name]=new Set((data.paths?.scanned??[]).map(path));
 toolDiagnostics[name]={scannedFiles:scanned[name].size,errors:(data.errors??[]).map(e=>({type:typeof e.type==='string'?e.type:e.type?.[0],file:e.path?path(e.path):null,rule:e.rule_id??null}))};
}
for(const [name,file]of [['CodeQL security-extended','codeql.sarif'],['Snyk Code','snyk.sarif']]){
 const data=await read(out+'/raw/'+file);engines[name]=[];
 toolDiagnostics[name]={coverage:data.runs.flatMap(r=>r.properties?.coverage??[]),notifications:data.runs.flatMap(r=>(r.invocations??[]).flatMap(i=>i.toolExecutionNotifications??[])).map(n=>({level:n.level,message:n.message?.text}))};
 for(const run of data.runs){
  const rules=new Map([...(run.tool.driver.rules??[]),...(run.tool.extensions??[]).flatMap(e=>e.rules??[])].map(r=>[r.id,r]));
  for(const result of run.results??[]){
   const rule=rules.get(result.ruleId),cw=cwes([...(rule?.properties?.tags??[]),...(rule?.properties?.cwe??[]),...(result.properties?.tags??[]),...(result.properties?.cwe??[])]);
   for(const loc of result.locations??[]){const physical=loc.physicalLocation,artifact=physical?.artifactLocation,uri=artifact?.uri??run.artifacts?.[artifact?.index]?.location?.uri;if(!uri)continue;const r=physical.region??{};
    engines[name].push({file:path(uri),region:{startLine:r.startLine??1,startColumn:r.startColumn??1,endLine:r.endLine??r.startLine??1,endColumn:r.endColumn??((r.startColumn??1)+1)},cwes:cw,rule:result.ruleId});
   }
  }
 }
}
engines['NodeRG core (AST + ESLint)']=core.findings.map(convert);
for(const name of ['local','integrated']){const report=await read(out+'/raw/noderg-'+name+'.json');engines['NodeRG '+name]=report.findings.map(convert);}
const codeFailed=new Set(core.diagnostics.filter(d=>d.code!=='ESLINT_ERROR').map(d=>path(d.file))),eslintFailed=new Set(eslint.diagnostics.map(d=>path(d.file)));
const indexes=Object.fromEntries(Object.entries(engines).map(([n,fs])=>{const by=new Map();for(const f of fs){const a=by.get(f.file)??[];a.push(f);by.set(f.file,a);}return[n,by];}));
const rows=[];
for(const target of labels.targets)for(const variant of ['vulnerable','fixed']){
 const file=target.directoryName+'/'+variant+'/'+target.file,regions=target.matchRegions[variant];
 const row={caseKey:target.caseKey,id:target.id,canonicalId:target.canonicalId,package:target.package,family:target.family,variant,expected:variant==='vulnerable',file,regions,predictions:{},available:{},evidence:{},primaryFunctionOnly:{}};
 for(const [name,index]of Object.entries(indexes)){
  const hits=(index.get(file)??[]).filter(f=>f.cwes.some(c=>target.cwes.includes(c))&&regions.some(r=>overlap(f.region,r)));
  row.predictions[name]=hits.length>0;row.evidence[name]=hits;
  row.primaryFunctionOnly[name]=hits.some(f=>overlap(f.region,target.regions[variant]));
  row.available[name]=name==='NodeRG AST'?!codeFailed.has(file):name==='ESLint Security'?!eslintFailed.has(file):name==='NodeRG core (AST + ESLint)'?!(codeFailed.has(file)&&eslintFailed.has(file)):!(skipped[name]??[]).includes(file)&&(!scanned[name]||scanned[name].has(file));
 }
 const union=['Semgrep CE community','CodeQL security-extended','Snyk Code'];
 row.predictions['External union']=union.some(n=>row.predictions[n]);row.available['External union']=union.some(n=>row.available[n]);
 row.evidence['External union']=union.flatMap(n=>row.evidence[n].map(f=>({...f,engine:n})));
 row.primaryFunctionOnly['External union']=union.some(n=>row.primaryFunctionOnly[n]);
 rows.push(row);
}
const names=[...Object.keys(engines),'External union'];
const metrics=Object.fromEntries(names.map(n=>[n,{...counts(rows.map(r=>({expected:r.expected,prediction:r.predictions[n],available:r.available[n]}))),totalAlerts:engines[n]?.length??null}]));
const byFamily=Object.fromEntries(Object.keys(protocol.cweFamilies).map(f=>[f,Object.fromEntries(names.map(n=>[n,counts(rows.filter(r=>r.family===f).map(r=>({expected:r.expected,prediction:r.predictions[n],available:r.available[n]})))]))]));
const representedFamilies=Object.entries(byFamily).filter(([family])=>labels.targets.some(t=>t.family===family)).map(([,metrics])=>metrics);
const macroF1=Object.fromEntries(names.map(n=>[n,representedFamilies.reduce((sum,m)=>sum+(m[n].f1??0),0)/representedFamilies.length]));
const functionOnly=Object.fromEntries(names.map(n=>[n,counts(rows.map(r=>({expected:r.expected,prediction:r.primaryFunctionOnly[n],available:r.available[n]})))]));
const bootstrap=compareBootstrap(rows,'External union','NodeRG integrated');
const result={measuredAt:new Date().toISOString(),protocolVersion:protocol.version,manifestSha256:sha(await readFile(root+'/manifest.json')),labelsSha256:sha(await readFile(root+'/labels.json')),unit:labels.unit,matching:labels.matching,annotation:labels.annotation,counts:{targets:labels.targets.length,distinctPackages:new Set(labels.targets.map(t=>t.package)).size,observations:rows.length,cveLinkedTargets:labels.targets.filter(t=>t.aliases.some(a=>a.startsWith('CVE-'))).length,files:manifest.cases.reduce((n,c)=>n+c.files.length,0),families:Object.fromEntries(Object.keys(protocol.cweFamilies).map(f=>[f,labels.targets.filter(t=>t.family===f).length]))},metrics,byFamily,macroF1,comparison:{baseline:'External union',full:'NodeRG integrated',differencePercentagePoints:(metrics['NodeRG integrated'].f1-metrics['External union'].f1)*100,pairedClusterBootstrap:bootstrap},sensitivityPrimaryFunctionOnly:functionOnly,limitations:['Nonrandom historical npm corpus; a general population claim is not established.','OSV membership validates affected and fixed releases; exploitability was not executed.','Function and statically bound regex localization is a target-level protocol, not complete alert-level correctness.','One source-assisted annotation review, no independent second expert.','Positive parser abstentions are counted as missed targets; negative abstentions are separately reported, not clean TN.','The CVE/GHSA split is determined by the frozen manifest, not by detector success.'],rows};
result.toolDiagnostics=toolDiagnostics;
result.limitations=result.limitations.filter(t=>!t.startsWith('The 94/6'));
if(manifest.sourceDOI){
 result.limitations=result.limitations.filter(t=>!t.startsWith('OSV membership'));
 result.limitations.push('OSV corroborates advisory identity and npm ecosystem. JsVul supplies paired function labels; this study validates localization in original source commits, not exploitability.');
 result.limitations.push('Only the original changed source file is scanned, not the entire project; cross-file analysis has incomplete context. The original temporal partitions are not retained as a new temporal forecasting experiment.');
 result.counts.distinctProjects=new Set(labels.targets.map(t=>t.package)).size;
}
const failedParsing=(toolDiagnostics['Snyk Code']?.coverage??[]).filter(c=>c.type==='FAILED_PARSING').reduce((n,c)=>n+(c.files??0),0);
if(failedParsing)result.limitations.push('Snyk SARIF reports '+failedParsing+' failed-to-parse files in aggregate without their names; target-specific availability cannot be independently resolved from this receipt. F1 still treats absent positive alerts as FN.');
await mkdir(out,{recursive:true});await writeFile(out+'/metrics.json',JSON.stringify(result,null,2));
console.log(JSON.stringify({counts:result.counts,metrics,macroF1,comparison:result.comparison},null,2));
