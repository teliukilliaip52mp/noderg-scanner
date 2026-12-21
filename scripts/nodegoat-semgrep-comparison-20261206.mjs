import {readFile,writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {runTool} from '../apps/web/lib/tool-process.ts';
const base='reports/full-revision-20261206/nodegoat', source='benchmarks/field-nodegoat-20261206/source';
const configs=[['author-all-files','apps/web/analyzers/semgrep.yml'],['community-all-files','benchmarks/secbench-code/semgrep-community']];
await writeFile(base+'/semgrep-comparison-protocol.json',JSON.stringify({registeredAt:new Date().toISOString(),source,commit:'c5cb68a7084e4ae7dcc60e6a98768720a81841e8',purpose:'Coverage and configuration sensitivity on the same public project. Not additional independent labelled vulnerabilities; primary app report remains unchanged.',configs},null,2));
const rows=[];
for(const [name,config]of configs){
 const args=['scan','--config',config,'--json','--quiet','--metrics=off','--disable-version-check','--disable-nosem','--no-git-ignore','--x-ignore-semgrepignore-files','--max-target-bytes=2097152','--jobs=2','--timeout=10',source];
 const start=performance.now(); const result=await runTool('.tools/semgrep/Scripts/semgrep.exe',args,{cwd:process.cwd(),timeoutMs:180000});
 await writeFile(base+'/raw/semgrep-'+name+'.json',result.stdout); await writeFile(base+'/raw/semgrep-'+name+'.stderr',result.stderr);
 const parsed=JSON.parse(result.stdout),row={name,config,args,exitCode:result.code,durationMs:performance.now()-start,scanned:parsed.paths?.scanned?.length,results:parsed.results.length,errors:parsed.errors,sha256:createHash('sha256').update(result.stdout).digest('hex')}; rows.push(row); console.log(JSON.stringify(row));
 const sarifArgs=args.map(x=>x==='--json'?'--sarif':x);const sarif=await runTool('.tools/semgrep/Scripts/semgrep.exe',sarifArgs,{cwd:process.cwd(),timeoutMs:180000}); await writeFile(base+'/raw/semgrep-'+name+'.sarif',sarif.stdout);
}
await writeFile(base+'/semgrep-comparison.json',JSON.stringify(rows,null,2));
