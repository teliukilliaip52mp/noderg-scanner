import semver from 'semver';
export function affectedVersion(version,ranges){
 if(!semver.valid(version))return false;
 return ranges.some(r=>{
  let inside=false;
  for(const e of r.events??[]){
   if(e.introduced!==undefined){if(e.introduced!=='0'&&semver.lt(version,e.introduced))return inside;inside=true;}
   if(e.fixed!==undefined){if(semver.lt(version,e.fixed))return inside;inside=false;}
   if(e.last_affected!==undefined){if(semver.lte(version,e.last_affected))return inside;inside=false;}
   if(e.limit!==undefined){if(semver.lt(version,e.limit))return inside;inside=false;}
  }
  return inside;
 });
}
