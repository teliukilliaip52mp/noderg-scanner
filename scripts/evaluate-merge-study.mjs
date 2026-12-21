import { readFile, writeFile } from 'node:fs/promises';
import { aggregateFindings } from '../src/aggregate.ts';

const pairs = JSON.parse(await readFile('reports/predefense/merge-candidates.json', 'utf8'));
// Manual operation-identity review of source spans, before evaluating predictions.
// This is NOT a vulnerability-truth annotation or a held-out detection benchmark.
const duplicates = new Set([94,97,98,100,101,103,107,111,114,118,119,120,125,131,135,136,137,138,140,141,142,147,148,149,150,152,153,154]);
const ambiguous = new Set([133,134,143,144,145,146]);
const labels = pairs.map(p => {
  const n = Number(p.id.slice(1));
  const reason = ambiguous.has(n)
    ? 'One ESLint alert covers an entire regex literal, while CodeQL identifies two distinct subexpressions. No unambiguous one-to-one operation identity; excluded.'
    : n <= 93
      ? 'Function construction and a different property access or RegExp operation at a disjoint column in a minified line.'
      : duplicates.has(n)
        ? n <= 120 ? 'Both alerts identify the same eval call.'
          : n === 125 || n === 131 ? 'Both source spans identify the same dynamic property write c[a] = b[a].'
          : n === 135 || n === 147 ? 'Both alerts identify the same dynamic require call; weakness taxonomy differs.'
          : 'Both alerts identify the same filesystem read or write call.'
        : n <= 120 ? 'An eval/new Function alert and a separate dynamic property access, even when the access is nested in its argument.'
          : n === 139 || n === 151 ? 'Dynamic property assignment on the left and filesystem read call on the right are separate operations.'
          : 'Property read elsewhere in the expression differs from the property write identified by CodeQL.';
  return {id:p.id, location:p.location, duplicate:ambiguous.has(n)?null:duplicates.has(n), reason};
});
await writeFile('reports/predefense/merge-labels.json', JSON.stringify({
  annotatedAt:'2026-11-22', annotator:'Single researcher-assisted source review; no independent second adjudicator.',
  unit:'Cross-engine alert pair at the same file and start line. Duplicate means the same risky source operation and a compatible security concern, not merely two alerts about the same CVE.',
  limitations:'Conditional candidate set from this corpus; generated distributions, bundled copies, vulnerable/fixed versions and minified-line pairs are correlated. It does not estimate global deduplication accuracy. Ambiguous regex granularity is excluded explicitly.',
  labels
}, null, 2));
function score(predictions) {
 const rows=labels.map((l,i)=>({...l,prediction:predictions[i]})).filter(l=>l.duplicate!==null);
 const TP=rows.filter(l=>l.duplicate&&l.prediction).length;
 const FP=rows.filter(l=>!l.duplicate&&l.prediction).length;
 const FN=rows.filter(l=>l.duplicate&&!l.prediction).length;
 const TN=rows.filter(l=>!l.duplicate&&!l.prediction).length;
 return {TP,FP,FN,TN,precision:TP+FP?TP/(TP+FP):null,recall:TP/(TP+FN),f1:2*TP/(2*TP+FP+FN)};
}
const predictions = {
 'Unmerged union':pairs.map(()=>false),
 'File and start line':pairs.map(()=>true),
 'File, start line and primary CWE':pairs.map(p=>p.a.cwe===p.b.cwe),
 'NodeRG existing implementation':pairs.map(p=>aggregateFindings([p.a,p.b]).findings.length===1)
};
const results=Object.fromEntries(Object.entries(predictions).map(([key,pred])=>[key,score(pred)]));
const relevant=labels.filter(l=>l.duplicate!==null);
const nonMinified=pairs.map((p,i)=>({p,l:labels[i],i})).filter(x=>!x.p.location.endsWith('djv.js:1')&&x.l.duplicate!==null);
const errors=pairs.flatMap((p,i)=>labels[i].duplicate!==null&&labels[i].duplicate!==predictions['NodeRG existing implementation'][i]?[{...labels[i],prediction:predictions['NodeRG existing implementation'][i],a:p.a.ruleId,b:p.b.ruleId}]:[]);
let provenanceChecks=0,provenanceFailures=0;
for(let i=0;i<pairs.length;i++) if(predictions['NodeRG existing implementation'][i]) {
 const f=aggregateFindings([pairs[i].a,pairs[i].b]).findings[0];
 provenanceChecks++;
 if(new Set(f.detectors?.map(d=>d.engine)).size!==2)provenanceFailures++;
}
const result={measuredAt:new Date().toISOString(),candidatePairs:pairs.length,scoredPairs:relevant.length,
 duplicatePairs:relevant.filter(l=>l.duplicate).length,distinctPairs:relevant.filter(l=>!l.duplicate).length,
 excluded:labels.filter(l=>l.duplicate===null).map(l=>l.id), uniqueFiles:new Set(relevant.map(l=>l.location.replace(/:\d+$/,''))).size,
 uniqueSourceLines:new Set(relevant.map(l=>l.location)).size,results,
 sensitivityWithoutMinified: Object.fromEntries(Object.entries(predictions).map(([key,pred])=>{
  const rows=nonMinified.map(x=>({...x.l,prediction:pred[x.i]}));
  const TP=rows.filter(l=>l.duplicate&&l.prediction).length,FP=rows.filter(l=>!l.duplicate&&l.prediction).length,FN=rows.filter(l=>l.duplicate&&!l.prediction).length,TN=rows.filter(l=>!l.duplicate&&!l.prediction).length;
  return [key,{pairs:rows.length,TP,FP,FN,TN,precision:TP+FP?TP/(TP+FP):null,recall:TP/(TP+FN),f1:2*TP/(2*TP+FP+FN)}];
 })),provenance:{mergedPairs:provenanceChecks,missingDetectorRecords:provenanceFailures},errors,
 warning:'Pair-level identity study at fixed analyzers, not CVE detection F1. Existing aggregate.ts was evaluated unchanged; this task has no independent blind expert labels.'};
await writeFile('reports/predefense/merge-study.json',JSON.stringify(result,null,2));
console.log(JSON.stringify(result,null,2));
