// Prepare immutable benchmark metadata. Target packages are read only as data.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import semver from 'semver';
const ROOT='benchmarks/secbench-expanded';await mkdir(ROOT,{recursive:true});
const tree=JSON.parse(await readFile('tmp/thesis-review/secbench/tree.json','utf8'));
const commit=tree.sha;
const entries=tree.tree.filter(x=>/^(code-injection|command-injection|path-traversal|prototype-pollution|redos)\/[^/]+\/package\.json$/.test(x.path)).sort((a,b)=>a.path.localeCompare(b.path,'en'));
let cache={};try{cache=JSON.parse(await readFile(ROOT+'/metadata.json','utf8'))}catch{}
let next=0,done=0;
async function one(entry){
 if(cache[entry.path]?.blobSha===entry.sha && (cache[entry.path]?.metadata||cache[entry.path]?.error?.startsWith('Invalid JSON:')))return;
 const url='https://raw.githubusercontent.com/cristianstaicu/SecBench.js/'+commit+'/'+entry.path.split('/').map(encodeURIComponent).join('/');
 for(let attempt=0;attempt<4;attempt++){
  try{
   const res=await fetch(url,{signal:AbortSignal.timeout(45000)});if(!res.ok)throw Error('HTTP '+res.status);
   const bytes=Buffer.from(await res.arrayBuffer());const actual=createHash('sha1').update(Buffer.from('blob '+bytes.length+'\0')).update(bytes).digest('hex');
   if(actual!==entry.sha)throw Error('Git blob digest mismatch');
   let metadata,error;try{metadata=JSON.parse(bytes.toString('utf8'))}catch(e){error='Invalid JSON: '+e.message}
   cache[entry.path]={blobSha:actual,metadata,...(error?{error,raw:bytes.toString('utf8')}:{})};return;
  }catch(e){if(attempt===3){cache[entry.path]={blobSha:entry.sha,error:e.message};return;}await new Promise(r=>setTimeout(r,1000*(attempt+1)));}
 }
}
await Promise.all(Array.from({length:8},async()=>{while(next<entries.length){const e=entries[next++];await one(e);done++;if(done%40===0){await writeFile(ROOT+'/metadata.json',JSON.stringify(cache,null,2));console.log('Metadata '+done+'/'+entries.length);}}}));
await writeFile(ROOT+'/metadata.json',JSON.stringify(cache,null,2));
const candidates=[],excluded=[];
for(const entry of entries){
 const rec=cache[entry.path],m=rec.metadata;const family=entry.path.split('/')[0];
 let reason;
 if(!m)reason=rec.error;
 const deps=Object.entries(m?.dependencies??{});
 if(!reason&&deps.length!==1)reason='Expected one exact target dependency';
 const [pkg,version]=deps[0]??[];
 if(!reason&&!semver.valid(version))reason='No exact vulnerable version';
 const sink=m?.sinkLocation||m?.sink;
 if(!reason&&!/\.[cm]?[jt]s:\d+(?::\d+)?$/.test(sink??''))reason='No source sink coordinates';
 const links=Object.values(m?.links??{}).filter(Boolean);
 const cve=/CVE-\d{4}-\d+/i.exec(m?.id??'')?.[0]?.toUpperCase();
 const ghsa=links.map(l=>/GHSA-[a-z0-9-]+/i.exec(l)?.[0]).find(Boolean);
 const id=cve??ghsa??links.find(l=>l.includes('security.snyk.io/vuln/'));
 if(!reason&&!id)reason='No advisory identity';
 if(reason){excluded.push({path:entry.path,reason});continue;}
 candidates.push({id,package:pkg,vulnerableVersion:version,fixedVersion:semver.valid(m.fixedVersion),fixedVersionSource:semver.valid(m.fixedVersion)?'SecBench metadata':'resolve from OSV affected ranges',family,sink,fixCommit:m.fixCommit,links,metadataPath:entry.path,metadataBlob:entry.sha});
}
const dedup=new Map();for(const c of candidates)if(!dedup.has(c.id))dedup.set(c.id,c);
const unique=[...dedup.values()];
const summary={preparedAt:new Date().toISOString(),secbenchCommit:commit,totalMetadata:entries.length,eligibleRows:candidates.length,uniqueAdvisories:unique.length,byFamily:Object.fromEntries([...new Set(unique.map(c=>c.family))].map(f=>[f,unique.filter(c=>c.family===f).length])),excludedCount:excluded.length};
await writeFile(ROOT+'/candidates.json',JSON.stringify({summary,candidates:unique,excluded},null,2));
console.log(JSON.stringify(summary,null,2));
