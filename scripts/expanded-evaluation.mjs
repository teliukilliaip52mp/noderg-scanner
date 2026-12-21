// Pure scoring operations. No target code or detector is executed here.
export function overlap(a,b){
 const before=(x,y)=>x[0]<y[0]||(x[0]===y[0]&&x[1]<y[1]);
 const as=[a.startLine,a.startColumn??1],ae=[a.endLine??a.startLine,a.endColumn??(a.startColumn??1)+1];
 const bs=[b.startLine,b.startColumn??1],be=[b.endLine??b.startLine,b.endColumn??Number.MAX_SAFE_INTEGER];
 return before(as,be)&&before(bs,ae);
}
export function counts(rows){
 const TP=rows.filter(r=>r.expected&&r.prediction).length;
 const FP=rows.filter(r=>!r.expected&&r.prediction).length;
 const FN=rows.filter(r=>r.expected&&!r.prediction).length;
 const TN=rows.filter(r=>!r.expected&&!r.prediction&&r.available!==false).length;
 const negativeAbstentions=rows.filter(r=>!r.expected&&!r.prediction&&r.available===false).length;
 return {TP,FP,FN,TN,negativeAbstentions,observations:rows.length,unavailable:rows.filter(r=>r.available===false).length,precision:TP+FP?TP/(TP+FP):null,recall:TP+FN?TP/(TP+FN):null,f1:2*TP+FP+FN?2*TP/(2*TP+FP+FN):null};
}
export function compareBootstrap(rows,a,b,replicates=20000,seed=20261202){
 const groups=new Map();for(const r of rows){const list=groups.get(r.package)??[];list.push(r);groups.set(r.package,list);}
 const pairs=[...groups.values()].map(rs=>[a,b].map(k=>counts(rs.map(r=>({expected:r.expected,prediction:r.predictions[k]})))));
 let state=seed;const random=()=>((state=(Math.imul(state,1664525)+1013904223)>>>0)/4294967296),values=[],individual=[[],[]];
 for(let k=0;k<replicates;k++){
  const sums=[[0,0,0],[0,0,0]];
  for(let j=0;j<pairs.length;j++){
   const chosen=pairs[Math.floor(random()*pairs.length)];
   for(let c=0;c<2;c++){sums[c][0]+=chosen[c].TP;sums[c][1]+=chosen[c].FP;sums[c][2]+=chosen[c].FN;}
  }
  const f=sums.map(([tp,fp,fn])=>2*tp/(2*tp+fp+fn));values.push((f[1]-f[0])*100);for(let c=0;c<2;c++)individual[c].push(f[c]*100);
 }
 values.sort((x,y)=>x-y);
 const interval=vs=>{vs.sort((x,y)=>x-y);return[vs[Math.floor(.025*replicates)],vs[Math.ceil(.975*replicates)-1]];};
 return {unit:'package; vulnerable and fixed variants sampled together',clusters:pairs.length,replicates,seed,percentile95:interval(values),individualF1Percentage95:{[a]:interval(individual[0]),[b]:interval(individual[1])},caveat:'Conditional resampling interval for this selected historical corpus; not a population-wide superiority claim.'};
}
