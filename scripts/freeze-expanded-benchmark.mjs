// Freeze source selection and target annotations before any detector outputs are inspected.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {join,resolve,sep} from 'node:path';
import {sha,unpack,compatible,associatedRegexRegions} from './expanded-benchmark-utils.mjs';
const root='benchmarks/secbench-expanded';
const protocol=JSON.parse(await readFile(root+'/protocol.json','utf8'));
for(const [p,h]of Object.entries(protocol.detectorHashes))if(sha(await readFile(p))!==h)throw Error('Detector changed since protocol registration: '+p);
const records=Object.values(JSON.parse(await readFile(root+'/pair-preparation.json','utf8')));
const annotationExclusions=[
 {package:'lodash',id:'CVE-2020-28500',reason:'SecBench sink hasUnicodeWord does not correspond to the advisory, which explicitly identifies toNumber, trim and trimEnd.'},
 {package:'locutus',id:'CVE-2021-23392',reason:'SecBench sink inet_pton does not correspond to the advisory, which explicitly identifies gopher_parsedir.'}
];
const eligible=records.filter(r=>r.status==='prepared'&&r.case.mapping.status==='mapped'&&!annotationExclusions.some(e=>e.id===r.case.id)).map(r=>r.case);
const families=Object.keys(compatible),groups=Object.fromEntries(families.map(f=>[f,eligible.filter(c=>c.family===f).sort((a,b)=>sha('20261202|'+a.id).localeCompare(sha('20261202|'+b.id)))]));
const ordered=[];while(Object.values(groups).some(a=>a.length))for(const f of families)if(groups[f].length)ordered.push(groups[f].shift());
const ids=new Set(),packages=new Set(),selected=[];
for(const c of ordered){if(ids.has(c.canonicalId)||packages.has(c.package))continue;selected.push(c);ids.add(c.canonicalId);packages.add(c.package);if(selected.length===100)break;}
if(selected.length<100)throw Error('Fewer than 100 distinct packages with valid paired annotations: '+selected.length);
const source=resolve(root,'source-v2');await mkdir(source,{recursive:true});
const cases=[],targets=[],review=[];
for(let i=0;i<selected.length;i++){
 const c=selected[i],caseKey='E'+String(i+1).padStart(3,'0');
 const directoryName=c.package.replace(/[^a-z0-9.-]/gi,'_');
 for(const release of c.releases){
  const key=sha(release.tarball+'|null');const bytes=await readFile(join(root,'cache',key+'.tgz'));if(sha(bytes)!==release.tarSha256)throw Error('Archive changed');
  const files=await unpack(bytes),directory=directoryName+'/'+release.variant;
  for(const f of files){const path=resolve(source,directory,f.path);if(!path.startsWith(source+sep))throw Error('Unsafe archive path');await mkdir(resolve(path,'..'),{recursive:true});await writeFile(path,f.source);}
  cases.push({id:c.id,canonicalId:c.canonicalId,caseKey,package:c.package,family:c.family,variant:release.variant,version:release.version,directory,sink:c.sink,metadataPath:c.metadataPath,tarball:release.tarball,tarSha256:release.tarSha256,gitHead:release.gitHead,files:files.map(({source,...f})=>f)});
 }
 const m=c.mapping;
 targets.push({caseKey,id:c.id,canonicalId:c.canonicalId,aliases:c.aliases,package:c.package,directoryName,family:c.family,cwes:compatible[c.family],advisoryCwes:c.cwes,file:c.targetFile,vulnerable:m.vulnerable,fixed:m.fixed,regions:{vulnerable:{startLine:m.vulnerableFunction.start,startColumn:m.vulnerableFunction.column+1,endLine:m.vulnerableFunction.end,endColumn:m.vulnerableFunction.endColumn+1},fixed:{startLine:m.fixedFunction.start,startColumn:m.fixedFunction.column+1,endLine:m.fixedFunction.end,endColumn:m.fixedFunction.endColumn+1}},functionKey:m.functionKey,unchangedFunction:m.unchangedFunction,vulnerableVersion:c.vulnerableVersion,fixedVersion:c.fixedVersion,fixCommit:c.fixCommit,advisory:c.advisory,validation:c.advisoryValidation,metadataPath:c.metadataPath,annotationMethod:m.method});
 const target=targets.at(-1);target.matchRegions={vulnerable:[target.regions.vulnerable],fixed:[target.regions.fixed]};
 if(c.family==='redos')for(const variant of ['vulnerable','fixed'])target.matchRegions[variant].push(...associatedRegexRegions(c.targetSources[variant],c.targetFile,target.regions[variant]));
 const oldLines=c.targetSources.vulnerable.split(/\r?\n/),newLines=c.targetSources.fixed.split(/\r?\n/);
 review.push({caseKey,package:c.package,id:c.id,canonicalId:c.canonicalId,family:c.family,summary:c.advisory.summary,cwes:c.cwes,file:c.targetFile,sink:c.sink,functionKey:m.functionKey,regions:{vulnerable:m.vulnerable,fixed:m.fixed},unchangedFunction:m.unchangedFunction,vulnerableSnippet:oldLines.slice(Math.max(c.sinkLine-3,0),c.sinkLine+2).map((t,k)=>({line:Math.max(c.sinkLine-3,0)+k+1,text:t})),fixedSnippet:newLines.slice(m.fixed[0]-1,Math.min(m.fixed[0]+9,m.fixed[1])).map((t,k)=>({line:m.fixed[0]+k,text:t}))});
 console.log(caseKey+' '+c.package+' '+c.family+' '+c.id);
}
const labels={unit:'One externally published advisory target in one exact released package version; 100 advisory identities in 100 distinct packages, each vulnerable and fixed. 200 paired observations. Other alerts remain unscored.',matching:'Compatible CWE plus interval overlap with the corresponding enclosing function, using line and column bounds. For ReDoS, directly bound regex definitions referenced by the function are also annotated before detector runs. This is target-level F1, not precision of the complete emitted alert list.',annotation:'OSV validates advisory identity and affected/fixed release membership. SecBench supplies original sink locations; syntax correspondence maps the enclosing vulnerable/fixed function. Source summaries and sink snippets were reviewed before analyzing detector results. Two advisory/sink mismatches (lodash, locutus) are excluded. No independent second expert or exploit execution.',targets,annotationExclusions,excluded:records.filter(r=>r.status==='excluded').map(r=>({package:r.candidate.package,id:r.candidate.id,reason:r.reason})),unresolvedRegions:records.filter(r=>r.status==='prepared'&&r.case.mapping.status!=='mapped').map(r=>({package:r.case.package,id:r.case.id,reason:r.case.mapping.reason}))};
const manifest={preparedAt:new Date().toISOString(),secbenchCommit:protocol.secbenchCommit,selection:protocol.selection,scope:'100 new advisory targets in 100 packages; all nine prior pilot advisory identities excluded. Selection and annotations frozen before detector runs. Not a random sample of the whole npm ecosystem.',source,semgrepRules:JSON.parse(await readFile('benchmarks/secbench-code/manifest.json','utf8')).semgrepRules,protocolSha256:sha(JSON.stringify(protocol)),cases};
await writeFile(root+'/manifest.json',JSON.stringify(manifest,null,2));await writeFile(root+'/labels.json',JSON.stringify(labels,null,2));await writeFile(root+'/source-review.json',JSON.stringify(review,null,2));
console.log(JSON.stringify({targets:targets.length,packages:packages.size,variants:cases.length,files:cases.reduce((n,c)=>n+c.files.length,0),byFamily:Object.fromEntries(families.map(f=>[f,targets.filter(t=>t.family===f).length])),labelsSha256:sha(JSON.stringify(labels)),manifestSha256:sha(JSON.stringify(manifest))},null,2));
