import {readFile,writeFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
import {summarizeReport} from '../dist/ai-summary.js';
process.loadEnvFile('apps/web/.env.local');
const out='reports/predefense';await mkdir(out,{recursive:true});
const risky=`import { exec as runShell } from 'node:child_process';
import { template } from 'lodash';
export function handleRequest(input) {
  const parsed = eval(input.expression);
  const calculate = new Function('value', input.functionBody);
  runShell('echo ' + input.message);
  return template(input.page)({ result: calculate(parsed) });
}`;
const fixed=`import { execFile } from 'node:child_process';
export function handleRequest(input) {
  const parsed = JSON.parse(input.json);
  const calculate = (value) => Number(value) * 2;
  execFile(process.execPath, ['--version']);
  return { result: calculate(parsed.value) };
}`;
const lockfile={name:'predefense-example',version:'1.0.0',lockfileVersion:3,packages:{'':{name:'predefense-example',version:'1.0.0',dependencies:{lodash:'4.17.20'}},'node_modules/lodash':{version:'4.17.20'}}};
const rows=[];const reports={};
for(const [name,code,lock] of [['risky',risky],['fixed',fixed],['fixed-with-lock',fixed,lockfile]]){
 const started=performance.now();const response=await fetch('http://127.0.0.1:3000/api/scan',{method:'POST',headers:{'content-type':'application/json',origin:'http://127.0.0.1:3000'},body:JSON.stringify({filename:'server.js',code,...(lock?{lockfile:lock}:{})}),signal:AbortSignal.timeout(30000)});
 assert.equal(response.status,200);const report=await response.json();reports[name]=report;
 rows.push({name,httpStatus:response.status,durationMs:Math.round(performance.now()-started),summary:report.summary,aggregation:report.aggregation,engines:report.engines});
 await writeFile(out+'/demo-'+name+'.json',JSON.stringify(report,null,2));
}
assert.equal(reports.risky.summary.code,3);assert.equal(reports.fixed.summary.code,0);assert.equal(reports['fixed-with-lock'].summary.code,0);assert.ok(reports['fixed-with-lock'].summary.dependencies>0);
const baseline=JSON.stringify(reports.risky.findings);const summaries=[];
for(const language of ['uk','en','de']){
 const result=await summarizeReport(reports.risky,{model:process.env.OLLAMA_MODEL,baseUrl:process.env.OLLAMA_BASE_URL,language,timeoutMs:60000});
 summaries.push(result);assert.equal(JSON.stringify(reports.risky.findings),baseline);
 await writeFile(out+'/demo-ai-'+language+'.json',JSON.stringify({...reports.risky,ai:{status:'not-requested',explanations:[],summary:result}},null,2));
 console.log(JSON.stringify({language,status:result.status,durationMs:result.durationMs}));
}
await writeFile(out+'/demo-checks.json',JSON.stringify({measuredAt:new Date().toISOString(),database:'PostgreSQL',rows,ai:summaries.map(s=>({language:s.language,status:s.status,durationMs:s.durationMs})),findingsUnchanged:true,scope:'Local HTTP playground scans and local summary generation; does not exercise authenticated credit billing.'},null,2));
console.log(JSON.stringify({scans:rows.map(r=>({name:r.name,durationMs:r.durationMs,summary:r.summary})),summaries:summaries.map(s=>s.status)}));
