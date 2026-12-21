import test from 'node:test';import assert from 'node:assert/strict';
import {overlap,counts,compareBootstrap} from './expanded-evaluation.mjs';
test('source overlap distinguishes two functions on one minified line',()=>{
 const target={startLine:1,startColumn:200,endLine:1,endColumn:350};
 assert.equal(overlap({startLine:1,startColumn:40,endLine:1,endColumn:90},target),false);
 assert.equal(overlap({startLine:1,startColumn:250,endLine:1,endColumn:280},target),true);
 assert.equal(overlap({startLine:1,startColumn:350,endLine:1,endColumn:400},target),false);
});
test('source overlap includes a multi-line sink and excludes a following operation',()=>{
 const target={startLine:10,startColumn:5,endLine:20,endColumn:8};
 assert.equal(overlap({startLine:9,startColumn:1,endLine:11,endColumn:2},target),true);
 assert.equal(overlap({startLine:21,startColumn:1},target),false);
});
test('100 paired targets have 200 observations, not 200 independent vulnerabilities',()=>{
 const rows=Array.from({length:100},(_,i)=>[{expected:true,prediction:i<65},{expected:false,prediction:i<10}]).flat();
 const m=counts(rows);assert.equal(m.observations,200);assert.equal(m.TP,65);assert.equal(m.FP,10);assert.equal(m.FN,35);assert.equal(m.TN,90);assert.equal(m.f1,130/175);
});
test('a positive abstention is a miss and a negative abstention is not a certified TN',()=>{
 const m=counts([{expected:true,prediction:false,available:false},{expected:false,prediction:false,available:false}]);
 assert.equal(m.FN,1);assert.equal(m.TN,0);assert.equal(m.negativeAbstentions,1);assert.equal(m.f1,0);
});
test('paired bootstrap keeps both variants and gives a deterministic zero difference for identical models',()=>{
 const rows=Array.from({length:8},(_,i)=>[{package:'p'+i,expected:true,predictions:{a:i<4,b:i<4}},{package:'p'+i,expected:false,predictions:{a:i===0,b:i===0}}]).flat();
 const result=compareBootstrap(rows,'a','b',1000,17);assert.equal(result.clusters,8);assert.deepEqual(result.percentile95,[0,0]);assert.deepEqual(result,compareBootstrap(rows,'a','b',1000,17));
});
