// Reference concordance on the frozen 100-advisory corpus; no target installation or execution.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {analyzeDependencies} from '../dist/index.js';
import {auditNpmLock} from '../apps/web/lib/npm-audit.ts';
import {analyzerRuntime} from '../apps/web/lib/analyzer-runtime.ts';
import {runTool} from '../apps/web/lib/tool-process.ts';
import {counts} from './expanded-evaluation.mjs';
import {sha} from './expanded-benchmark-utils.mjs';
const root='benchmarks/sca-600-20261206',out='reports/sca-600-20261206';
const labels=JSON.parse(await readFile(root+'/labels.json','utf8'));
const recordedOnly=process.argv.includes('--score-recorded');
const check=JSON.parse(await readFile(root+'/reference-validation.json','utf8'));if(check.observations!==1200||check.failures.length||sha(await readFile(root+'/labels.json'))!==check.labelsSha256)throw Error('Unvalidated SCA labels');
await mkdir(out+'/raw',{recursive:true});
const request=Object.fromEntries(labels.targets.map(t=>[t.package,[t.vulnerableVersion,t.fixedVersion]]));
let bulk;
if(recordedOnly)bulk=JSON.parse(await readFile(out+'/raw/npm-bulk.json','utf8'));
else {
 const response=await fetch('https://registry.npmjs.org/-/npm/v1/security/advisories/bulk',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(request),signal:AbortSignal.timeout(60000)});
 if(!response.ok)throw Error('npm bulk HTTP '+response.status);
 bulk=await response.json();await writeFile(out+'/raw/npm-bulk.json',JSON.stringify(bulk,null,2));
}
const rows=[];
for(const variant of ['vulnerable','fixed']){
 const dependencies=Object.fromEntries(labels.targets.map(t=>[t.package,variant==='vulnerable'?t.vulnerableVersion:t.fixedVersion]));
 const lock={name:'noderg-expanded-reference',version:'1.0.0',lockfileVersion:3,packages:{'':{name:'noderg-expanded-reference',version:'1.0.0',dependencies},...Object.fromEntries(Object.entries(dependencies).map(([name,version])=>['node_modules/'+name,{version,resolved:'https://registry.npmjs.org/'+name+'/-/'+name.split('/').at(-1)+'-'+version+'.tgz'}]))}};
 await writeFile(out+'/raw/'+variant+'-package-lock.json',JSON.stringify(lock,null,2));
 const sca=recordedOnly?JSON.parse(await readFile(out+'/raw/'+variant+'-noderg.json','utf8')):await analyzeDependencies(lock,[],{advisories:bulk});
 if(sca.engine.status!=='completed')throw Error('NodeRG SCA not complete: '+JSON.stringify(sca.diagnostics));
 await writeFile(out+'/raw/'+variant+'-noderg.json',JSON.stringify(sca,null,2));
 const runner=async(executable,args,opts)=>{
  const r=await runTool(executable,args,opts);await writeFile(out+'/raw/'+variant+'-npm-audit.stdout',r.stdout);await writeFile(out+'/raw/'+variant+'-npm-audit.stderr',r.stderr);
  await writeFile(out+'/'+variant+'-npm-audit-run.json',JSON.stringify({executable,args,exitCode:r.code,measuredAt:new Date().toISOString()},null,2));return r;
 };
 let audit;
 if(recordedOnly){
  const data=JSON.parse(await readFile(out+'/raw/'+variant+'-npm-audit.stdout','utf8'));
  if(data.auditReportVersion!==2||data.error)throw Error('Invalid recorded npm audit');
  audit={advisories:Object.fromEntries(Object.entries(data.vulnerabilities).map(([name,v])=>[name,v.via.filter(x=>x&&typeof x==='object')]))};
 }else audit=await auditNpmLock(JSON.stringify(lock),analyzerRuntime().npm,undefined,runner);
 for(const t of labels.targets){
  const matches=a=>t.aliases.some(id=>[String(a.advisoryId??a.id??''),a.url,...(a.aliases??[])].some(s=>s===id||s?.endsWith('/'+id)));
  const nodeHits=sca.findings.filter(f=>f.packageName===t.package&&matches(f));
  const auditHits=(audit.advisories[t.package]??[]).filter(matches);
  rows.push({caseKey:t.caseKey,id:t.id,canonicalId:t.canonicalId,package:t.package,version:dependencies[t.package],variant,expected:variant==='vulnerable',predictions:{NodeRG:nodeHits.length>0,'npm audit':auditHits.length>0},evidence:{NodeRG:nodeHits,'npm audit':auditHits}});
 }
}
const metrics=Object.fromEntries(['NodeRG','npm audit'].map(n=>[n,counts(rows.map(r=>({expected:r.expected,prediction:r.predictions[n]})))]));
const result={measuredAt:new Date().toISOString(),labelSha256:sha(await readFile(root+'/labels.json')),targets:labels.targets.length,packages:labels.targets.length,observations:rows.length,scope:'Concordance of exact direct-package advisory matching against OSV-validated affected/fixed release labels. Two constructed inventory locks contain 600 exact direct packages each and no transitive graph. Not full-real-project SCA or independent exploit discovery.',reference:'OSV establishes the selected release labels and is therefore not evaluated as an independent detector. NodeRG npm-bulk and npm audit share npm advisory sources.',metrics,rows};
await writeFile(out+'/metrics.json',JSON.stringify(result,null,2));console.log(JSON.stringify({targets:labels.targets.length,observations:rows.length,metrics},null,2));
