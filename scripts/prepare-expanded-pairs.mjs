// Resolve independent advisory identities and released vulnerable/fixed pairs.
// This stage never invokes detectors and never installs or executes target code.
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {join,resolve} from 'node:path';
import semver from 'semver';
import {sha,unpack,locatePair,compatible} from './expanded-benchmark-utils.mjs';
const root='benchmarks/secbench-expanded',cache=join(root,'cache');await mkdir(cache,{recursive:true});
const data=JSON.parse(await readFile(root+'/candidates.json','utf8'));
const old=JSON.parse(await readFile('benchmarks/secbench-code/manifest.json','utf8'));
const pilotIds=new Set(old.cases.map(c=>c.id));
const families=Object.keys(compatible),byFamily=Object.fromEntries(families.map(f=>[f,data.candidates.filter(c=>c.family===f&&!pilotIds.has(c.id)).sort((a,b)=>sha('20261202|'+a.id).localeCompare(sha('20261202|'+b.id)))]));
const ordered=[];while(Object.values(byFamily).some(a=>a.length))for(const f of families)if(byFamily[f].length)ordered.push(byFamily[f].shift());
const protocol={version:'expanded-20261202-v1',createdAt:new Date().toISOString(),secbenchCommit:data.summary.secbenchCommit,targetPairs:100,selection:'Seeded SHA-256 order (seed 20261202) within each SecBench family, interleaved across families. Exclude prior pilot advisory identities. Prefer one advisory per package. Require independently published advisory identity, vulnerable/fixed release membership, available target source and corresponding target region. No detector output participates in selection.',fixedRelease:'Use SecBench exact fixed version when OSV confirms the target is absent. If absent or inconsistent, use the earliest OSV SEMVER fixed event greater than the vulnerable release, then independently query the chosen release.',annotation:'Target sink must resolve to the published package source. Corresponding enclosing functions are matched by syntax identity, or source line alignment is reviewed separately. These are target-level predictions, not an audit of all alerts.',detectorsFrozenBeforeSelection:true,detectorHashes:{},cweFamilies:compatible,expectedUnit:'100 distinct advisory identities, with one vulnerable and one patched released package version each. 200 target-level observations; pairs and multiple advisories in one package must remain clustered for uncertainty estimates.',caveat:'Programmatic advisory/range validation and source-assisted annotation, not an independent second expert or an executed exploit.'};
for(const f of ['src/security-rules.ts','src/ast-helpers.ts','src/extended-rules.ts','src/expanded-rules.ts','src/aggregate.ts','apps/web/analyzers/semgrep.yml'])protocol.detectorHashes[f]=sha(await readFile(f));
try{const prior=JSON.parse(await readFile(root+'/protocol.json','utf8'));for(const [p,h]of Object.entries(prior.detectorHashes))if(protocol.detectorHashes[p]!==h)throw Error('Detector changed after registration: '+p);protocol.createdAt=prior.createdAt;}catch(e){if(e.code!=='ENOENT')throw e;}
await writeFile(root+'/protocol.json',JSON.stringify(protocol,null,2));
async function get(url,body,binary=false){
 const key=sha(url+'|'+JSON.stringify(body??null)),path=join(cache,key+(binary?'.tgz':'.json'));
 try{return binary?await readFile(path):JSON.parse(await readFile(path,'utf8'));}catch{}
 let err;for(let attempt=0;attempt<3;attempt++){
  try{const r=await fetch(url,{signal:AbortSignal.timeout(60000),...(body?{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}:{})});if(!r.ok)throw Error('HTTP '+r.status+' '+url);const bytes=Buffer.from(await r.arrayBuffer());if(bytes.length>50*1024*1024)throw Error('Archive exceeds 50 MiB');await writeFile(path,bytes);return binary?bytes:JSON.parse(bytes.toString('utf8'));}catch(e){err=e;if(e.message.startsWith('HTTP 404'))break;await new Promise(r=>setTimeout(r,500*(attempt+1)));}
 }throw err;
}
const norm=s=>String(s??'').toLowerCase().replace(/\/$/,'');
function identities(c){return new Set([c.id,...c.links.flatMap(l=>[...l.matchAll(/(?:CVE-\d{4}-\d+|GHSA-[a-z0-9-]+)/ig)].map(x=>x[0]))].map(norm));}
function targetOf(vulns,ids,links){return(vulns??[]).find(v=>[v.id,...(v.aliases??[])].some(id=>ids.has(norm(id)))||(v.references??[]).some(r=>links.some(l=>norm(l)===norm(r.url))));}
async function osv(pkg,version){return get('https://api.osv.dev/v1/query',{package:{name:pkg,ecosystem:'npm'},version});}
function classify(cwes){return Object.entries(compatible).filter(([,cs])=>cwes.some(c=>cs.includes(c))).map(([f])=>f);}
async function release(pkg,version){
 const metadata=await get('https://registry.npmjs.org/'+encodeURIComponent(pkg)+'/'+version);
 const url=new URL(metadata.dist.tarball);if(url.hostname!=='registry.npmjs.org'||url.protocol!=='https:')throw Error('Unexpected archive host');
 const bytes=await get(metadata.dist.tarball,undefined,true),files=await unpack(bytes);
 return {version,tarball:metadata.dist.tarball,tarSha256:sha(bytes),integrity:metadata.dist.integrity,gitHead:metadata.gitHead,files};
}
async function prepare(c){
 const pos=await osv(c.package,c.vulnerableVersion),ids=identities(c);let advisory=targetOf(pos.vulns,ids,c.links);
 if(!advisory)throw Error('Target advisory identity absent from independent OSV vulnerable-release response');
 const cwes=(advisory.database_specific?.cwe_ids??[]).map(x=>Number(String(x).replace('CWE-',''))),classes=classify(cwes);
 if(classes.length&&!classes.includes(c.family))throw Error('SecBench/advisory CWE class conflict: '+c.family+' versus '+cwes.join(','));
 const aliases=[advisory.id,...(advisory.aliases??[])];for(const id of aliases)ids.add(norm(id));
 const fixedEvents=advisory.affected.filter(a=>a.package?.name===c.package&&a.package?.ecosystem==='npm').flatMap(a=>(a.ranges??[]).filter(r=>r.type==='SEMVER').flatMap(r=>r.events??[]).map(e=>e.fixed)).filter(v=>semver.valid(v)&&semver.gt(v,c.vulnerableVersion)).sort(semver.compare);
 let fixed=c.fixedVersion,negative,fixSource=c.fixedVersionSource;
 if(fixed){negative=await osv(c.package,fixed);if(targetOf(negative.vulns,ids,c.links))fixed=null;}
 if(!fixed){fixed=fixedEvents[0];fixSource='OSV earliest SEMVER fixed event';if(!fixed)throw Error('No independently verifiable fixed release');negative=await osv(c.package,fixed);}
 if(targetOf(negative.vulns,ids,c.links))throw Error('Target advisory remains present in proposed fixed version');
 const [v,f]=await Promise.all([release(c.package,c.vulnerableVersion),release(c.package,fixed)]);
 const match=/^(.*):(\d+)(?::(\d+))$/.exec(c.sink)||/^(.*):(\d+)$/.exec(c.sink);if(!match)throw Error('Invalid sink');
 const [sinkFile,line,column]=[match[1].replace(/\\/g,'/').replace(/^\.\//,''),Number(match[2]),Number(match[3]??1)];
 let possibles=v.files.filter(s=>s.path===sinkFile);
 if(!possibles.length)possibles=v.files.filter(s=>s.path.endsWith('/'+sinkFile)||s.path.split('/').at(-1)===sinkFile);
 if(possibles.length!==1)throw Error('Missing or ambiguous published sink file: '+sinkFile+' ('+possibles.length+')');
 const original=possibles[0],patched=f.files.find(s=>s.path===original.path);
 if(!patched)throw Error('Corresponding fixed source file not present: '+original.path);
 if(line<1||line>original.source.split(/\r?\n/).length)throw Error('Sink line outside published source');
 if(!original.source.split(/\r?\n/)[line-1].trim())throw Error('Sink line is blank in published source');
 const mapping=locatePair(original.source,patched.source,original.path,line,column);
 return {...c,canonicalId:advisory.id,aliases,cwes,advisory:{id:advisory.id,summary:advisory.summary,details:advisory.details,references:advisory.references,modified:advisory.modified,database_specific:advisory.database_specific},fixedVersion:fixed,fixedVersionSource:fixSource,targetFile:original.path,sinkLine:line,sinkColumn:column,mapping,releases:[{variant:'vulnerable',...v},{variant:'fixed',...f}],advisoryValidation:{vulnerablePresent:true,fixedAbsent:true,checkedAt:new Date().toISOString()}};
}
let saved={};try{saved=JSON.parse(await readFile(root+'/pair-preparation.json','utf8'));}catch{}
const maximum=Number(process.argv.find(a=>a.startsWith('--max-ready='))?.split('=')[1]??125);
for(let offset=0;offset<ordered.length;offset+=12){
 const chunk=ordered.slice(offset,offset+12);
 await Promise.all(chunk.map(async(c)=>{
  if(saved[c.metadataPath])return;
  try{const prepared=await prepare(c);
   // Store only immutable provenance and target source; entire package archives remain cached.
   const record={...prepared,releases:prepared.releases.map(({files,...r})=>({...r,files:files.map(({source,...f})=>f)})),targetSources:Object.fromEntries(prepared.releases.map(r=>[r.variant,r.files.find(f=>f.path===prepared.targetFile).source]))};
   saved[c.metadataPath]={status:'prepared',case:record};console.log('READY '+c.package+' '+c.id+' '+record.mapping.status);
  }catch(e){saved[c.metadataPath]={status:'excluded',candidate:c,reason:e.message};console.log('EXCLUDE '+c.package+': '+e.message);}
 }));
 await writeFile(root+'/pair-preparation.json',JSON.stringify(saved,null,2));
 const prepared=ordered.map(c=>saved[c.metadataPath]).filter(s=>s?.status==='prepared');
 const unique=new Set(prepared.filter(s=>s.case.mapping.status==='mapped').map(s=>s.case.canonicalId));
 console.log('PROGRESS '+JSON.stringify({visited:Math.min(offset+12,ordered.length),prepared:prepared.length,mappedUnique:unique.size,totalCandidates:ordered.length}));
 if(unique.size>=maximum)break;
}
console.log('Preparation complete. Regions must be reviewed before detector scoring.');
