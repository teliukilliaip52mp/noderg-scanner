// Public source data only. No target installation, build, require/import or execution.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {resolve,join,sep} from 'node:path';
import traverse from '@babel/traverse';
import {parseSource} from '../dist/parse-source.js';
import {sha,compatible as baseCompatible,associatedRegexRegions} from './expanded-benchmark-utils.mjs';
const root='benchmarks/jsvul-broad-20261206',cache=root+'/cache',seed='20261206',wanted=500;
await mkdir(cache,{recursive:true});
const read=async p=>JSON.parse(await readFile(p,'utf8'));
const old=await read('benchmarks/secbench-expanded/labels.json');
const jsPrior=await read('benchmarks/jsvul-confirmatory/labels.json');
const prior=new Set([...old.targets,...jsPrior.targets].flatMap(t=>t.aliases));
const priorCommits=new Set(jsPrior.targets.map(t=>t.package+'@'+t.fixedVersion));
const pilot=await read('benchmarks/secbench-pilot/manifest.json');for(const c of pilot.cases)prior.add(c.id??c.metadata?.id);
const rows=[];for(const split of ['train','val','test'])for(const line of(await readFile('benchmarks/jsvul-confirmatory/'+split+'.jsonl','utf8')).split(/\r?\n/)){if(line.trim())rows.push({...JSON.parse(line),originalSplit:split});}
const compatible={...baseCompatible};for(const r of rows)for(const c of r.cwe??[]){const n=Number(c.replace('CWE-',''));if(Number.isInteger(n))compatible['cwe-'+n]=[n];}
const protocol={version:'jsvul-broad-20261206-v1',createdAt:new Date().toISOString(),targetAdvisories:wanted,minimumAdvisories:200,seed,source:'JsVul paired-only, Zenodo 18195839; all original partitions used as an externally sourced assessment corpus, not as a new temporal train/test split.',selection:'All npm-linked CWE categories in the paired-only JsVul source, including unsupported categories; no removal based on detector ability. Keep five earlier compatible CWE families and exact CWE matching for additional categories. Exclude all previous 304 and pilot advisory identities and previous JsVul fixing commits. Seeded SHA-256 order, interleaved families, one advisory and one fix commit per target, prefer one project, cap two per project. At most one annotated function per target, chosen without detector output. Full original files must contain exactly one syntax-equivalent vulnerable and fixed function; no fabricated wrappers are scanned.',matching:'Same CWE-family + source-region overlap protocol as the 100-advisory study; referenced regex regions are added before scans. Only the selected function is a target, not all alerts in the full file.',validation:'OSV corroborates advisory identity and npm scope. JsVul authors provide paired function labels and commit provenance; whole-file syntax matching validates localization, not exploitability. No exploit execution or independent second expert.',detectorHashes:{},cweFamilies:compatible};
for(const f of ['src/security-rules.ts','src/ast-helpers.ts','src/extended-rules.ts','src/expanded-rules.ts','src/aggregate.ts','apps/web/analyzers/semgrep.yml','src/parse-source.ts','src/source-scan.ts','src/prototype-writes.ts','src/rule-catalog.ts'])protocol.detectorHashes[f]=sha(await readFile(f));
const previous=await read('benchmarks/jsvul-confirmatory/protocol-js020.json');for(const [f,h]of Object.entries(previous.detectorHashes))if(protocol.detectorHashes[f]!==h)throw Error('Detector changed from original study: '+f);
protocol.annotationNormalization='Localization only: ignore formatting/comments and root declaration-vs-expression form; normalize variable declaration kind and split adjacent multi-declarations, add uniform blocks to if branches, ignore object shorthand flag. These observed JsVul ESLint transformations are never applied to the scanned original files. Security expressions, conditions and operation order remain part of the matching signature.';
try{const p=await read(root+'/protocol.json');for(const [f,h]of Object.entries(p.detectorHashes))if(protocol.detectorHashes[f]!==h)throw Error('Registered detector changed: '+f);protocol.createdAt=p.createdAt;}catch(e){if(e.code!=='ENOENT')throw e;}
await writeFile(root+'/protocol.json',JSON.stringify(protocol,null,2));

const index=new Map(rows.map(r=>[r.id,r])),advisories=await read('benchmarks/jsvul-confirmatory/osv-relevant.json'),advisoryIndex=new Map();
for(const v of advisories)for(const id of [v.id,...(v.aliases??[])])advisoryIndex.set(id,v);
const families=Object.keys(compatible),candidates=[],excluded=[];
for(const before of rows){
 if(before.label!==1)continue;const after=index.get(before.paired_id);if(!after||after.label!==0||after.paired_id!==before.id)continue;
 const ids=[...(before.cve??[]),...(before.ghsa??[]),...(before.snyk??[])];
 const a=ids.map(i=>advisoryIndex.get(i)).find(Boolean);if(!a)continue;
 const aliases=[a.id,...(a.aliases??[])];if([...ids,...aliases].some(i=>prior.has(i)))continue;
 if(!/\.[cm]?[jt]s$/.test(before.file)||before.file!==after.file||before.project!==after.project)continue;
 if(!/^[\w.-]+\/[\w.-]+$/.test(before.project)||!before.file||before.file.split('/').includes('..')||/[\\:\0]/.test(before.file)||![before.sha,after.sha].every(s=>/^[a-f0-9]{40}$/i.test(s)))continue;
 const datasetCwes=(before.cwe??[]).map(s=>Number(s.replace('CWE-',''))),advisoryCwes=(a.database_specific?.cwe_ids??[]).map(s=>Number(s.replace('CWE-','')));
 const chosen=datasetCwes.filter(c=>advisoryCwes.includes(c));
 const reference=chosen.length?chosen:datasetCwes;if(!reference.length)continue;
 let family=Object.keys(baseCompatible).find(f=>reference.some(c=>baseCompatible[f].includes(c)));
 if(family==='redos'&&!reference.includes(1333)&&!/(?:regular.expression|\bregex\b|\bregexp\b|\bredos\b)/i.test(a.summary+' '+a.details))family=null;
 family??='cwe-'+reference[0];
 if(priorCommits.has(before.project+'@'+after.sha))continue;
 if(!a.affected.some(x=>x.package?.ecosystem==='npm'))continue;
 if(before.body===after.body)continue;
 candidates.push({before,after,advisory:a,aliases,family,datasetCwes,advisoryCwes,key:sha(seed+'|'+a.id+'|'+before.id)});
}
candidates.sort((a,b)=>a.key.localeCompare(b.key));
await writeFile(root+'/candidate-index.json',JSON.stringify(candidates.map(c=>({id:c.advisory.id,project:c.before.project,file:c.before.file,family:c.family,before:c.before.id,after:c.after.id,key:c.key})),null,2));
console.log(JSON.stringify({candidates:candidates.length,advisories:new Set(candidates.map(c=>c.advisory.id)).size,projects:new Set(candidates.map(c=>c.before.project)).size}));
const omit=new Set(['start','end','loc','extra','leadingComments','innerComments','trailingComments','comments','tokens','errors']);
function signature(n){
 const clean=(v,root=false)=>{
  if(typeof v==='bigint')return String(v);
  if(Array.isArray(v))return v.flatMap(x=>x?.type==='VariableDeclaration'?x.declarations.map(d=>clean({...x,declarations:[d]})): [clean(x)]);
  if(!v||typeof v!=='object')return v;
  const obj={...v};if(obj.type==='VariableDeclaration')obj.kind='variable';
  if(obj.type==='ObjectProperty')delete obj.shorthand;
  if(obj.type==='IfStatement')for(const k of ['consequent','alternate'])if(obj[k]&&obj[k].type!=='BlockStatement')obj[k]={type:'BlockStatement',body:[obj[k]],directives:[]};
  return Object.fromEntries(Object.keys(obj).filter(k=>!omit.has(k)).sort().map(k=>[k,root&&k==='type'&&obj[k]==='FunctionDeclaration'?'FunctionExpression':clean(obj[k])]));
 };
 return sha(JSON.stringify(clean(n,true)));
}
function nodes(source,file){const result=[];const ast=parseSource(source,file);traverse(ast,{Function(p){const n=p.node;result.push({hash:signature(n),type:n.type,name:n.id?.name??n.key?.name??n.key?.value??'',region:{startLine:n.loc.start.line,startColumn:n.loc.start.column+1,endLine:n.loc.end.line,endColumn:n.loc.end.column+1},start:n.start,end:n.end});}});return result;}
function fragmentSignature(body,file){
 for(const text of ['('+body+')','({'+body+'})','class __NodeRG__ {'+body+'}']){
  try{const n=nodes(text,file);if(n.length)return n.sort((a,b)=>(b.end-b.start)-(a.end-a.start))[0].hash;}catch{}
 }throw Error('Curated function fragment cannot be parsed');
}
async function get(project,commit,file){
 const url='https://raw.githubusercontent.com/'+project+'/'+commit+'/'+file.split('/').map(encodeURIComponent).join('/');const p=cache+'/'+sha(url)+'.source';
 try{return{source:await readFile(p,'utf8'),url};}catch{}
 try{return{source:await readFile('benchmarks/jsvul-confirmatory/cache/'+sha(url)+'.source','utf8'),url};}catch{}
 let last;for(let retry=0;retry<3;retry++)try{const r=await fetch(url,{headers:{'User-Agent':'NodeRG-diploma-research'},signal:AbortSignal.timeout(40000)});if(!r.ok)throw Error('HTTP '+r.status);const b=Buffer.from(await r.arrayBuffer());if(b.length>2*1024*1024)throw Error('Source exceeds 2 MiB');const source=b.toString('utf8');await writeFile(p,source);return{source,url};}catch(e){last=e;if(/HTTP 404|HTTP 403/.test(e.message))break;await new Promise(r=>setTimeout(r,500*(retry+1)));}throw last;
}
let saved={};try{saved=await read(root+'/preparation-v3.json');}catch{}
for(let offset=0;offset<candidates.length;offset+=8){
 await Promise.all(candidates.slice(offset,offset+8).map(async c=>{
  if(saved[c.before.id])return;
  try{
   const [v,f]=await Promise.all([get(c.before.project,c.before.sha,c.before.file),get(c.after.project,c.after.sha,c.after.file)]);
   const vh=fragmentSignature(c.before.body,c.before.file),fh=fragmentSignature(c.after.body,c.after.file);
   const vn=nodes(v.source,c.before.file).filter(n=>n.hash===vh),fn=nodes(f.source,c.after.file).filter(n=>n.hash===fh);
   if(vn.length!==1||fn.length!==1)throw Error('No unique syntax-equivalent function: '+vn.length+'/'+fn.length);
   const vr=vn[0].region,fr=fn[0].region;if(vr.endLine-vr.startLine>500||fr.endLine-fr.startLine>500)throw Error('Target function exceeds 500 lines');
   if(vh===fh)throw Error('No syntax-level change in function pair');
   saved[c.before.id]={status:'prepared',...c,sources:{vulnerable:v,fixed:f},regions:{vulnerable:vr,fixed:fr},functionHashes:{vulnerable:vh,fixed:fh}};
  }catch(e){saved[c.before.id]={status:'excluded',id:c.advisory.id,project:c.before.project,file:c.before.file,family:c.family,reason:e.message};}
 }));
 await writeFile(root+'/preparation-v3.json',JSON.stringify(saved,null,2));
 console.log('Prepared '+Math.min(offset+8,candidates.length)+'/'+candidates.length+'; valid='+Object.values(saved).filter(r=>r.status==='prepared').length);
}
const eligible=Object.values(saved).filter(r=>r.status==='prepared'),groups=Object.fromEntries(families.map(f=>[f,eligible.filter(r=>r.family===f).sort((a,b)=>a.key.localeCompare(b.key))]));
const ordered=[];while(Object.values(groups).some(a=>a.length))for(const f of families)if(groups[f].length)ordered.push(groups[f].shift());
const selected=[],usedIds=new Set(),usedAliases=new Set(),usedCommits=new Set(),projectCounts=new Map();
for(const cap of [1,2])for(const c of ordered){
 if(selected.length===wanted)break;
 const project=c.before.project,commit=project+'@'+c.after.sha;
 if(usedIds.has(c.advisory.id)||c.aliases.some(a=>usedAliases.has(a))||usedCommits.has(commit)||(projectCounts.get(project)??0)>=cap)continue;
 selected.push(c);usedIds.add(c.advisory.id);for(const a of c.aliases)usedAliases.add(a);usedCommits.add(commit);projectCounts.set(project,(projectCounts.get(project)??0)+1);
}
if(selected.length<protocol.minimumAdvisories)throw Error('Only '+selected.length+' eligible independent targets; do not manufacture the missing cases.');
const source=resolve(root,'source');await mkdir(source,{recursive:true});const cases=[],targets=[],review=[];
for(let i=0;i<selected.length;i++){
 const c=selected[i],caseKey='B'+String(i+1).padStart(3,'0');
 const t={caseKey,id:c.before.cve?.[0]??c.advisory.id,canonicalId:c.advisory.id,aliases:c.aliases,package:c.before.project,directoryName:caseKey,family:c.family,cwes:compatible[c.family],advisoryCwes:c.advisoryCwes,file:c.before.file,regions:c.regions,matchRegions:{vulnerable:[c.regions.vulnerable],fixed:[c.regions.fixed]},vulnerableVersion:c.before.sha,fixedVersion:c.after.sha,fixCommit:'https://github.com/'+c.before.project+'/commit/'+c.after.sha,functionName:c.before.name,annotationMethod:'unique exact syntax-equivalent function in full original files',datasetRecords:{vulnerable:c.before.id,fixed:c.after.id,originalSplit:c.before.originalSplit},advisory:c.advisory};
 for(const variant of ['vulnerable','fixed']){
  const s=c.sources[variant];if(c.family==='redos')t.matchRegions[variant].push(...associatedRegexRegions(s.source,c.before.file,c.regions[variant]));
  const dir=caseKey+'/'+variant,path=resolve(source,dir,c.before.file);if(!path.startsWith(source+sep))throw Error('Unsafe source path');await mkdir(resolve(path,'..'),{recursive:true});await writeFile(path,s.source);
  cases.push({caseKey,id:t.id,canonicalId:t.canonicalId,package:t.package,family:t.family,variant,version:variant==='vulnerable'?c.before.sha:c.after.sha,directory:dir,sourceUrl:s.url,files:[{path:c.before.file,sha256:sha(s.source)}]});
 }
 targets.push(t);review.push({caseKey,id:t.id,canonicalId:t.canonicalId,project:t.package,file:t.file,summary:c.advisory.summary,family:t.family,regions:t.regions,vulnerableSnippet:c.before.body,fixedSnippet:c.after.body});
}
const manifest={preparedAt:new Date().toISOString(),source,sourceDOI:'10.5281/zenodo.18195839',selection:protocol.selection,scope:'New advisory targets, no identifier overlap with the previous 304 or pilot; full original changed files only, not whole projects. Not a longitudinal study and not a random npm sample.',protocolSha256:sha(await readFile(root+'/protocol.json')),semgrepRules:(await read('benchmarks/secbench-expanded/manifest.json')).semgrepRules,cases};
const labels={unit:selected.length+' distinct published npm advisories, each with vulnerable/fixed source commits; '+selected.length*2+' paired observations. Different functions of one advisory are not independent cases.',matching:protocol.matching,annotation:protocol.validation,targets,excluded:Object.values(saved).filter(r=>r.status==='excluded')};
await writeFile(root+'/manifest.json',JSON.stringify(manifest,null,2));await writeFile(root+'/labels.json',JSON.stringify(labels,null,2));await writeFile(root+'/source-review.json',JSON.stringify(review,null,2));
console.log(JSON.stringify({targets:targets.length,projects:projectCounts.size,observations:cases.length,families:Object.fromEntries(families.map(f=>[f,targets.filter(t=>t.family===f).length]))}));
