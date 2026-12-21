import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {gunzipSync} from 'node:zlib';
import {parseSource} from '../dist/parse-source.js';
import traverse from '@babel/traverse';
const require=createRequire(import.meta.url);
const {Parser}=require('../apps/web/node_modules/tar');
export const sha=b=>createHash('sha256').update(b).digest('hex');
export const compatible={
 'code-injection':[94,95],
 'command-injection':[78,77,88],
 'path-traversal':[22,23,36,73],
 'prototype-pollution':[1321,471],
 redos:[1333,400],
};
export const acceptSource=name=>/\.[cm]?[jt]s$/.test(name)&&!/(?:^|\/)(?:test|tests|node_modules|examples|__tests__)\//.test(name)&&!(/\.min\.js$|\.d\.ts$/.test(name));
export async function unpack(bytes){
 const raw=gunzipSync(bytes,{maxOutputLength:400*1024*1024});const files=[];
 await new Promise((ok,fail)=>{
  const parser=new Parser({strict:true,onReadEntry(entry){
   const name=entry.path.replace(/^[^/]+\//,'');
   if(entry.type!=='File'||entry.size>2*1024*1024||name.split('/').includes('..')||/[\\:]/.test(name)||!acceptSource(name)){entry.resume();return;}
   const parts=[];entry.on('data',b=>parts.push(b));entry.on('end',()=>{const buffer=Buffer.concat(parts);files.push({path:name,source:buffer.toString('utf8'),sha256:sha(buffer)});});
  }});parser.on('end',ok);parser.on('error',fail);parser.end(raw);
 });return files.sort((a,b)=>a.path.localeCompare(b.path,'en'));
}
function textName(node){
 if(!node)return '';
 if(node.type==='Identifier')return node.name;
 if(node.type==='StringLiteral'||node.type==='NumericLiteral')return String(node.value);
 if(node.type==='MemberExpression')return textName(node.object)+'.'+textName(node.property);
 return '';
}
function ownName(path,source){
 const n=path.node,p=path.parentPath?.node;
 if(n.id?.name)return n.id.name;
 if(n.type==='ObjectMethod'||n.type==='ClassMethod')return textName(n.key);
 if(p?.type==='VariableDeclarator')return textName(p.id);
 if(p?.type==='AssignmentExpression')return textName(p.left);
 if(p?.type==='ObjectProperty')return textName(p.key);
 return source.slice(n.start,n.body.start).replace(/\s+/g,' ').trim().slice(0,150);
}
export function functions(source,file){
 const ast=parseSource(source,file),result=[];
 traverse(ast,{Function(path){
  const n=path.node;let outer=path.findParent(p=>p.isFunction());
  const name=ownName(path,source),parent=outer?ownName(outer,source):'';
  result.push({name,key:parent+'/'+name,type:n.type,start:n.loc.start.line,end:n.loc.end.line,column:n.loc.start.column,endColumn:n.loc.end.column,startOffset:n.start,endOffset:n.end,header:source.slice(n.start,n.body.start).replace(/\s+/g,' ').trim().slice(0,180)});
 }});return result;
}
export function locatePair(before,after,file,line,column){
 let vu,fu;
 try{vu=functions(before,file);fu=functions(after,file);}catch(error){return {status:'needs-line-map',reason:'Annotation parser could not resolve function: '+error.message,point:line};}
 const old=vu.filter(n=>n.start<=line&&n.end>=line&&(n.start!==line||n.column<=column-1)&&(n.end!==line||n.endColumn>=column-1)).sort((a,b)=>(a.endOffset-a.startOffset)-(b.endOffset-b.startOffset))[0];
 if(!old)return {status:'needs-line-map',reason:'Sink is outside a function',point:line};
 if(old.end-old.start>500)return {status:'needs-line-map',reason:'Function region exceeds 500 lines',point:line};
 let matches=fu.filter(n=>n.key===old.key&&n.type===old.type);
 if(matches.length!==1){matches=fu.filter(n=>n.name===old.name&&n.header===old.header&&n.type===old.type);}
 if(matches.length!==1)return {status:'needs-line-map',reason:'No unique corresponding fixed function',point:line,oldFunction:old};
 const fixed=matches[0];if(fixed.end-fixed.start>500)return {status:'needs-line-map',reason:'Fixed function region exceeds 500 lines',point:line,oldFunction:old};
 return {status:'mapped',method:'unique corresponding enclosing function',vulnerable:[old.start,old.end],fixed:[fixed.start,fixed.end],functionKey:old.key,unchangedFunction:before.slice(old.startOffset,old.endOffset)===after.slice(fixed.startOffset,fixed.endOffset),vulnerableFunction:old,fixedFunction:fixed};
}
export function associatedRegexRegions(source,file,region){
 const ast=parseSource(source,file),found=new Map(),visited=new Set();
 const inside=node=>(node.loc.start.line>region.startLine||(node.loc.start.line===region.startLine&&node.loc.start.column+1>=region.startColumn))&&(node.loc.end.line<region.endLine||(node.loc.end.line===region.endLine&&node.loc.end.column+1<=region.endColumn));
 function add(path,depth=0){
  if(!path?.node||depth>5)return;
  if(path.isRegExpLiteral()||(path.isNewExpression()&&path.get('callee').isIdentifier({name:'RegExp'}))){
   const n=path.node;const r={startLine:n.loc.start.line,startColumn:n.loc.start.column+1,endLine:n.loc.end.line,endColumn:n.loc.end.column+1,kind:'referenced regex definition'};
   if(!inside(n))found.set(JSON.stringify(r),r);return;
  }
  if(path.isIdentifier()){
   const binding=path.scope.getBinding(path.node.name);if(!binding?.path?.isVariableDeclarator()||visited.has(binding.path.node.start))return;
   visited.add(binding.path.node.start);add(binding.path.get('init'),depth+1);return;
  }
  if(path.isConditionalExpression()){add(path.get('consequent'),depth+1);add(path.get('alternate'),depth+1);}
  if(path.isLogicalExpression()){add(path.get('left'),depth+1);add(path.get('right'),depth+1);}
 }
 traverse(ast,{ReferencedIdentifier(path){if(inside(path.node))add(path);}});
 return [...found.values()].sort((a,b)=>a.startLine-b.startLine||a.startColumn-b.startColumn);
}
