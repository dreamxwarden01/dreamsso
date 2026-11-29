import test from 'node:test';
import assert from 'node:assert/strict';
import { readIconOperation, retainIconOperation, clearIconOperation } from './iconOperationStorage.js';
const id = '00000000-0000-4000-8000-000000000001';
function fixture() { const data = new Map(); return { data, store: { getItem:k => data.get(k) ?? null, setItem:(k,v) => data.set(k,v), removeItem:k => data.delete(k) } }; }
test('active refresh identity is bound to the admin and single/all scope, with no result metadata', () => {
 const {store,data}=fixture(); assert.equal(retainIconOperation(store,'admin-a','media',id,1000),true);
 assert.equal(readIconOperation(store,'admin-a','media',1001).requestId,id);
 assert.equal(readIconOperation(store,'admin-b','media',1001),null); assert.equal(readIconOperation(store,'admin-a',null,1001),null);
 assert.deepEqual(Object.keys(JSON.parse([...data.values()][0])).sort(),['clientId','createdAt','owner','requestId']);
});
test('expired, future and corrupt identities cannot trigger recovery', () => {
 const {store,data}=fixture(); retainIconOperation(store,'a',null,id,1000); assert.equal(readIconOperation(store,'a',null,1000+86400000),null);
 retainIconOperation(store,'a',null,id,1000); assert.equal(readIconOperation(store,'a',null,999),null);
 retainIconOperation(store,'a',null,id,1000);data.set([...data.keys()][0],'{'); assert.equal(readIconOperation(store,'a',null,1001),null);assert.equal(data.size,0);
});
test('late completion only clears its own operation, and storage failure prevents untracked dispatch', () => {
 const {store}=fixture(), next='00000000-0000-4000-8000-000000000002'; retainIconOperation(store,'a','media',next,1000);
 assert.equal(clearIconOperation(store,'a','media',id),false);assert.equal(readIconOperation(store,'a','media',1000).requestId,next);
 assert.equal(clearIconOperation(store,'a','media',next),true);assert.equal(readIconOperation(store,'a','media',1000),null);
 assert.equal(retainIconOperation({setItem(){throw Error('blocked');}},'a',null,id),false);
});

test('dismissing an old or pending notice never loses a newer unconfirmed refresh identity', async () => {
 const { dismissCompletedIconOperation } = await import('./iconOperationStorage.js');
 const {store}=fixture(), newer='00000000-0000-4000-8000-000000000002';
 retainIconOperation(store,'a','media',newer,1000);
 for (const intent of [{requestId:newer,operation:null},{requestId:newer,operation:{status:'running'}},{requestId:id,operation:{status:'complete'}}]) {
  assert.equal(dismissCompletedIconOperation(store,'a','media',intent),false);
  assert.equal(readIconOperation(store,'a','media',1001).requestId,newer);
 }
 assert.equal(dismissCompletedIconOperation(store,'a','media',{requestId:newer,operation:{status:'complete'}}),true);
 assert.equal(readIconOperation(store,'a','media',1001),null);
});
