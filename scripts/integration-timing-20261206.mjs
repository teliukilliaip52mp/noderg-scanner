import {readFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';import {createHash} from 'node:crypto';
import {aggregateFindings} from '../dist/aggregate.js';
import {semgrepResults,sarifResults} from '../apps/web/lib/external-results.ts';
const read=async p=>JSON.parse(await readFile(p,'utf8')),sha=x=>createHash('sha256').update(x).digest('hex'),out='reports/full-revision-20261206';
await writeFile(out+'/product-timing-protocol.json',JSON.stringify({registeredAt:new Date().toISOString(),configuration:'Actual NodeRG: core AST+ESLint, author Semgrep, CodeQL and Snyk. Community Semgrep is an external comparator, excluded from this product configuration.',repetitions:11,warmup:2,permutations:8,scope:'Integration stage only, no tool execution or new independent defects; complete message lists, not pair samples.'},null,2));
const rows=[];
for(const [cohort,root]of [['development','benchmarks/secbench-expanded'],['confirmatory','benchmarks/jsvul-confirmatory'],['broad','benchmarks/jsvul-broad-20261206']]){
 const dir='reports/sast-20261206-'+cohort,manifest=await read(root+'/manifest.json'),files=new Map();for(const c of manifest.cases)for(const f of c.files)files.set(c.directory+'/'+f.path,await readFile(join(manifest.source,c.directory,f.path),'utf8'));
 const core=await read(dir+'/raw/noderg-core.json'),input=[...core.findings,...semgrepResults(await read(dir+'/raw/semgrep-noderg.stdout'),manifest.source,files),...sarifResults(await read(dir+'/raw/codeql.sarif'),manifest.source,files,'codeql'),...sarifResults(await read(dir+'/raw/snyk.sarif'),manifest.source,files,'snyk-code')];
 const origins=fs=>new Set(fs.flatMap(f=>(f.detectors??[{engine:f.engine??'ast',ruleId:f.ruleId}]).map(d=>[f.file,f.line,d.engine,d.ruleId].join('|'))));const expected=origins(input),times=[];let result;
 for(let i=0;i<13;i++){let t=performance.now();result=aggregateFindings(input);if(i>=2)times.push(performance.now()-t);}times.sort((a,b)=>a-b);
 const permutations=[];for(let rep=0;rep<8;rep++){let state=20261206+rep,a=[...input];for(let i=a.length-1;i>0;i--){state=(Math.imul(state,1664525)+1013904223)>>>0;let j=Math.floor(state/4294967296*(i+1));[a[i],a[j]]=[a[j],a[i]];}let r=aggregateFindings(a),s=origins(r.findings);permutations.push({seed:20261206+rep,findings:r.findings.length,sameCount:r.findings.length===result.findings.length,missingOrigins:[...expected].filter(k=>!s.has(k)).length});}
 const actual=origins(result.findings),historical=await read(dir+'/raw/noderg-integrated.json');const row={cohort,sourceFiles:files.size,inputMessages:input.length,outputFindings:result.findings.length,historicalIntegratedCount:historical.findings.length,inputSha256:sha(JSON.stringify(input)),reduction:(input.length-result.findings.length)/input.length,medianMs:times[5],p95Ms:times[10],missingOrigins:[...expected].filter(k=>!actual.has(k)).length,originIdentities:expected.size,permutations};rows.push(row);console.log(JSON.stringify(row));
}
await writeFile(out+'/product-timing.json',JSON.stringify(rows,null,2));
