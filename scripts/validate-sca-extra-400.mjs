import {readFile,writeFile,mkdir} from 'node:fs/promises';import {createHash} from 'node:crypto';
const root='benchmarks/sca-extra-400-20261206';await mkdir(root+'/reference-checks',{recursive:true});
const labels=JSON.parse(await readFile(root+'/labels.json','utf8'));const all=[];const failures=[];
for(let i=0;i<labels.targets.length;i+=50){
 const ts=labels.targets.slice(i,i+50),queries=ts.flatMap(t=>[t.vulnerableVersion,t.fixedVersion].map(version=>({package:{name:t.package,ecosystem:'npm'},version})));
 const body=JSON.stringify({queries});const file=root+'/reference-checks/'+String(i/50+1).padStart(2,'0')+'.json';let data;
 try{data=JSON.parse(await readFile(file,'utf8'));}catch{const r=await fetch('https://api.osv.dev/v1/querybatch',{method:'POST',headers:{'content-type':'application/json'},body,signal:AbortSignal.timeout(90000)});if(!r.ok)throw Error('OSV batch HTTP '+r.status);data=await r.json();await writeFile(file,JSON.stringify(data,null,2));}
 if(!Array.isArray(data.results)||data.results.length!==queries.length)throw Error('Incomplete OSV batch');
 for(let j=0;j<ts.length;j++)for(const [v,offset]of [['vulnerable',0],['fixed',1]]){const t=ts[j],hit=(data.results[j*2+offset].vulns??[]).some(a=>t.aliases.includes(a.id));const row={caseKey:t.caseKey,id:t.id,package:t.package,variant:v,version:queries[j*2+offset].version,expected:v==='vulnerable',referenceHit:hit};all.push(row);if(row.expected!==hit)failures.push(row);}
 console.log('OSV checked '+all.length+'/800');
}
const out={checkedAt:new Date().toISOString(),observations:all.length,failures,all,labelsSha256:createHash('sha256').update(await readFile(root+'/labels.json')).digest('hex')};
await writeFile(root+'/reference-validation.json',JSON.stringify(out,null,2));console.log(JSON.stringify({observations:all.length,failures:failures.length}));if(failures.length)process.exitCode=2;
