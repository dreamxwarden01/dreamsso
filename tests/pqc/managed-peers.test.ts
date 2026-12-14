import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {randomBytes,randomUUID} from 'node:crypto';
import {ManagedPeers,validatePin} from '../../src/pqc/managedPeers.js';
import {advancePublisherFloor} from '../../src/pqc/policy.js';
import {validateDirectorySnapshot} from '../../src/pqc/schema.js';
import {material} from './fixtures.js';
import type {PeerPin,RuntimeTrustConfig} from '../../src/pqc/runtimeConfig.js';

async function peer(issuer:string):Promise<PeerPin>{
 return {issuer,origin:'https://'+issuer+'.invalid',anchor:{issuer,epoch:'1',publicKey:(await material()).directoryPublic}};
}
const local='https://sso.invalid';
const allowed=async()=>{};
function observed(pin:PeerPin){
 return advancePublisherFloor(null,validateDirectorySnapshot({version:2,issuer:pin.issuer,anchorEpoch:'1',revision:'2',
    keys:[],peers:{[local]:{policy:'pq_only'}},revokedKids:[]}));
}
test('managed identity validation rejects special IDs, non-HTTPS and mixed anchors',async()=>{
 const candidate=await peer('board');
 assert.equal(validatePin(candidate).origin,candidate.origin);
 for(const change of [{issuer:'different'}, {issuer:'constructor'}, {issuer:'new'}, {origin:'http://host.invalid'}, {origin:'https://host.invalid:8443'}, {origin:'https://host.invalid/?extra'}]){
   assert.throws(()=>validatePin({...candidate,...change}));
 }
});
test('nine dynamic peers survive restart and a single record cannot replace an approved root or be reactivated after retirement',
 {skip:process.platform!=='linux'},async t=>{
  const dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'managed-peers-'));
  fs.chmodSync(dir,0o700);
  const key=randomBytes(32),config:RuntimeTrustConfig={issuer:local,storeId:randomUUID(),version:1,bootstrapAssurance:'local-filesystem',
    privateSealing:'aes-256-gcm',ownAnchor:{issuer:local,epoch:'1',publicKey:(await material()).directoryPublic},peers:[await peer('account')]};
  let store=new ManagedPeers(dir,config,key);
  t.after(async()=>{await store.close();key.fill(0);fs.rmSync(dir,{recursive:true,force:true});});
  const pins=await Promise.all(Array.from({length:9},(_,i)=>peer('test-'+i)));
  const first=pins[0]!;
  await assert.rejects(store.approve(first,'owner',async()=>{throw Error('permission lost');}));
  assert.equal(store.ids().length,0);
  for(const pin of pins)await store.approve(pin,'owner',allowed);
  assert.equal(store.ids().length,9);
  const before=store.read(first.issuer);
  assert.equal(before.value.floor.revision,'0');
  assert.equal(before.value.signingKid,null);
  await store.close();
  store=new ManagedPeers(dir,config,key);
  assert.equal(store.ids().length,9);
  assert.deepEqual(store.read(first.issuer),before);
  const other=await peer(first.issuer);
  await assert.rejects(store.approve(other,'owner',allowed));
  await assert.rejects(store.approve({...other,origin:config.peers[0]!.origin},'owner',allowed));
  assert.equal(store.read(first.issuer).value.pin.anchor.publicKey.kid,first.anchor.publicKey.kid);
  await store.hold(first.issuer,'owner');
  assert.equal(store.read(first.issuer).value.suspendedBy,'owner');
  await assert.rejects(store.resume(first.issuer,async()=>{throw Error('denied');}));
  assert.equal(store.read(first.issuer).value.suspendedBy,'owner');
  await store.resume(first.issuer,allowed);
  assert.equal(store.read(first.issuer).value.signingKid,null);
  const row=store.read(first.issuer);
  assert.ok(await store.advanceFloor(first.issuer,row.generation,observed(first)));
  await store.approve(first,'owner',allowed);
  assert.equal(store.read(first.issuer).value.floor.revision,'2');
  await store.retire(first.issuer,'owner');
  await assert.rejects(store.approve(first,'owner',allowed));
  assert.throws(()=>store.active(first.issuer));
  assert.throws(()=>new ManagedPeers(dir,config,randomBytes(32)));
  assert.throws(()=>new ManagedPeers(dir,{...config,storeId:randomUUID()},key));
  const file=fs.readdirSync(dir).find(name=>name.startsWith('scoped-peer-')&&name.endsWith('.json'))!;
  fs.unlinkSync(path.join(dir,file));
  assert.throws(()=>store.scan());
});
