// Re-evaluate frozen public results; no detector tuning or target execution.
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { sarifResults } from '../apps/web/lib/external-results.ts';
import { scanSources } from '../dist/index.js';
const read=async p=>JSON.parse(await readFile(p,'utf8'));
const root='reports/predefense';await mkdir(root,{recursive:true});
const old=await read('reports/code-comparison/metrics.json');
const score=rows=>{
 const TP=rows.filter(r=>r.expected&&r.prediction).length,FP=rows.filter(r=>!r.expected&&r.prediction).length,FN=rows.filter(r=>r.expected&&!r.prediction).length,TN=rows.filter(r=>!r.expected&&!r.prediction).length;
 return {TP,FP,FN,TN,precision:TP+FP?TP/(TP+FP):null,recall:TP/(TP+FN),f1:2*TP/(2*TP+FP+FN)};
};
const keys=['Semgrep CE community','CodeQL security-extended','Snyk Code'];
const combined=old.rows.map(r=>({...r,prediction:keys.some(k=>r.predictions[k])}));
const full=old.rows.map(r=>({...r,prediction:r.predictions['NodeRG integrated']}));
const metrics={externalUnion:score(combined),nodeRG:score(full)};
const differences=[];
for(let i=0;i<full.length;i++)if(full[i].prediction!==combined[i].prediction)differences.push({package:full[i].package,variant:full[i].variant,expected:full[i].expected,external:combined[i].prediction,nodeRG:full[i].prediction});
const leaveOneOut=old.scope.targets.map(t=>({excluded:t.package,external:score(combined.filter(r=>r.package!==t.package)),nodeRG:score(full.filter(r=>r.package!==t.package))}));
const packages=old.scope.targets.map(t=>t.package),pairs=packages.map(name=>({external:combined.filter(r=>r.package===name),full:full.filter(r=>r.package===name)}));
let state=20261122;const random=()=>((state=(Math.imul(state,1664525)+1013904223)>>>0)/4294967296);
const boot=[];
for(let n=0;n<20000;n++){
 const a=[],b=[];for(let j=0;j<pairs.length;j++){const k=Math.floor(random()*pairs.length);a.push(...pairs[k].external);b.push(...pairs[k].full);}
 boot.push((score(b).f1-score(a).f1)*100);
}
boot.sort((a,b)=>a-b);
const result={measuredAt:new Date().toISOString(),scope:old.scope,baseline:'Logical OR of Semgrep CE community, CodeQL security-extended and Snyk Code on the same target units. This is a decision-level union, not a new product scan.',metrics,differencePercentagePoints:(metrics.nodeRG.f1-metrics.externalUnion.f1)*100,differences,leaveOneOut,pairedClusterBootstrap:{unit:'package (vulnerable/fixed kept together)',replicates:20000,seed:20261122,percentile95:[boot[500],boot[19499]],warning:'Exploratory interval conditional on 8 selected historical cases; not evidence of population-level generalization.'}};
await writeFile(root+'/external-union.json',JSON.stringify(result,null,2));
console.log(JSON.stringify({metrics,differencePercentagePoints:result.differencePercentagePoints,bootstrap:result.pairedClusterBootstrap,differences},null,2));
const manifest=await read('benchmarks/secbench-code/manifest.json');const files=new Map();
for(const c of manifest.cases)for(const f of c.files){const name=c.directory+'/'+f.path;files.set(name,await readFile(join(manifest.source,name),'utf8'));}
const ast=await scanSources([...files].map(([file,source])=>({file,source})),{dependencies:false,eslintSecurity:false});
await writeFile(root+'/ast-standalone.json',JSON.stringify(ast,null,2));
const eslint=await read('reports/code-comparison/raw/eslint-standalone.json');
const findings=[...ast.findings,...eslint.findings,...sarifResults(await read('reports/code-comparison/raw/codeql.sarif'),manifest.source,files,'codeql'),...sarifResults(await read('reports/code-comparison/raw/snyk.sarif'),manifest.source,files,'snyk-code')];
const unique=[...new Map(findings.map(f=>[JSON.stringify([f.engine??'ast',f.ruleId,f.file,f.line,f.column,f.endLine,f.endColumn]),f])).values()];
const groups=new Map();for(const f of unique){const key=f.file+':'+f.line;if(!groups.has(key))groups.set(key,[]);groups.get(key).push(f);}
const candidates=[];
for(const [location,items] of groups)for(let a=0;a<items.length;a++)for(let b=a+1;b<items.length;b++)if((items[a].engine??'ast')!==(items[b].engine??'ast'))candidates.push({id:'P'+String(candidates.length+1).padStart(3,'0'),location,a:items[a],b:items[b],source:files.get(items[a].file)?.split(/\r?\n/)[items[a].line-1]});
await writeFile(root+'/merge-candidates.json',JSON.stringify(candidates,null,2));
console.log('Cross-engine co-line candidate pairs: '+candidates.length);
console.log('Fresh standalone AST: '+ast.findings.length+' findings.');
