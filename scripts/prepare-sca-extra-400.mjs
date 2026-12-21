// Published metadata only; no target package installation or execution.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import semver from 'semver';
import {affectedVersion as affected} from './osv-semver-intervals.mjs';
const root='benchmarks/sca-extra-400-20261206';await mkdir(root+'/cache',{recursive:true});
const sha=x=>createHash('sha256').update(x).digest('hex');
const candidates=JSON.parse(await readFile(root+'/candidates.json','utf8'));
const protocol={createdAt:new Date().toISOString(),seed:20261206,wanted:400,selection:'Seeded SHA-256 advisory order from the pinned official OSV npm snapshot. One advisory per package; first 400 additional published packages disjoint from the original 600 package names and all advisory aliases with an OSV SEMVER affected/fixed release pair. Versions must occur in the npm compact packument. Pick the latest stable affected version below the earliest available stable fixed event. No provider detections or scanner results used in selection.',unit:'400 distinct advisory identities in 400 packages; 800 paired direct-version observations. Repeated lock formats or scans are not new advisories.',reference:'Pinned OSV affected ranges define labels; npm only corroborates release publication. NodeRG and npm audit share the npm advisory source.',snapshot:JSON.parse(await readFile('benchmarks/jsvul-confirmatory/osv-snapshot-receipt.json','utf8')),detectorHash:sha(await readFile('src/dependencies.ts')),limitations:'Constructed registry inventories, not 400 deployed applications or exploit confirmations.'};
try{const p=JSON.parse(await readFile(root+'/protocol.json'));if(p.detectorHash!==protocol.detectorHash)throw Error('Detector changed');protocol.createdAt=p.createdAt;}catch(e){if(e.code!=='ENOENT')throw e;}
await writeFile(root+'/protocol.json',JSON.stringify(protocol,null,2));
async function packument(name){const url='https://registry.npmjs.org/'+encodeURIComponent(name),path=root+'/cache/'+sha(name)+'.json';
 try{return JSON.parse(await readFile(path,'utf8'));}catch{}
 for(let k=0;k<3;k++)try{const r=await fetch(url,{headers:{Accept:'application/vnd.npm.install-v1+json','User-Agent':'NodeRG-research'},signal:AbortSignal.timeout(30000)});if(!r.ok)throw Error('HTTP '+r.status);const t=await r.text();if(t.length>30*1024*1024)throw Error('Packument exceeds bound');await writeFile(path,t);return JSON.parse(t);}catch(e){if(k===2||e.message==='HTTP 404')throw e;}
}
let saved={};try{saved=JSON.parse(await readFile(root+'/preparation.json','utf8'));}catch{}
const selected=[],used=new Set(),excluded=[];
for(let offset=0;offset<candidates.length&&selected.length<400;offset+=12){
 const chunk=candidates.slice(offset,offset+12).filter(c=>!used.has(c.package));
 await Promise.all(chunk.map(async c=>{
  if(saved[c.id]?.referenceVersion===2)return;
  try{const p=await packument(c.package);const versions=Object.keys(p.versions??{}).filter(v=>semver.valid(v)&&!semver.prerelease(v));
   const fixed=[...new Set(c.ranges.flatMap(r=>r.events.map(e=>e.fixed)).filter(v=>semver.valid(v)&&!semver.prerelease(v)&&p.versions[v]&&!affected(v,c.ranges)))].sort(semver.compare)[0];
   if(!fixed)throw Error('No published stable fixed event');
   const vulnerable=versions.filter(v=>semver.lt(v,fixed)&&affected(v,c.ranges)).sort(semver.rcompare)[0];if(!vulnerable)throw Error('No published stable affected release');
   saved[c.id]={status:'prepared',referenceVersion:2,id:c.id,package:c.package,aliases:c.aliases,vulnerableVersion:vulnerable,fixedVersion:fixed,ranges:c.ranges,advisory:c.advisory,sourceSha256:c.sourceSha256,registryUrl:'https://registry.npmjs.org/'+encodeURIComponent(c.package),registrySha256:sha(await readFile(root+'/cache/'+sha(c.package)+'.json'))};
  }catch(e){saved[c.id]={status:'excluded',referenceVersion:2,id:c.id,package:c.package,reason:e.message};}
 }));
 for(const c of chunk){const r=saved[c.id];if(r.status==='prepared'&&!used.has(r.package)&&selected.length<400){selected.push(r);used.add(r.package);}else if(r.status==='excluded')excluded.push(r);}
 await writeFile(root+'/preparation.json',JSON.stringify(saved,null,2));console.log('SCA selected '+selected.length+'; visited '+(offset+12));
}
if(selected.length!==400)throw Error('Insufficient published pairs: '+selected.length);
selected.forEach((t,i)=>t.caseKey='H'+String(i+1).padStart(3,'0'));
await writeFile(root+'/labels.json',JSON.stringify({frozenAt:new Date().toISOString(),protocol,targets:selected,excluded},null,2));
console.log(JSON.stringify({advisories:400,packages:used.size,observations:800,cveLinked:selected.filter(t=>t.aliases.some(a=>a.startsWith('CVE-'))).length}));
