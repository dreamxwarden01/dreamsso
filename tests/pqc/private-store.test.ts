import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,randomBytes,createHash} from 'node:crypto';
import {CompactSign,compactVerify} from 'jose';
import {generatePrivateSlot,encodePrivateStore,decodePrivateStore,clearPrivateStore,importSlotSigner,type PrivateStore,type PrivateBinding} from '../../src/pqc/privateStore.js';
import {importPublicKey} from '../../src/pqc/publicKey.js';

async function fixture(){
 const value:PrivateStore={version:1,issuer:'fixture-issuer',storeId:randomUUID(),generation:'0',state:{revision:'1'},
 slots:[await generatePrivateSlot('directory'),await generatePrivateSlot('operational')]};
 const bound:PrivateBinding={issuer:value.issuer,storeId:value.storeId,sealing:{mode:'os-protected'}};
 return{value,bound};
}

test('separate binary storage preserves key roles and verifies both ML-DSA pairs',async()=>{
 const {value,bound}=await fixture();
 try{
  const encoded=await encodePrivateStore(value,bound);
  assert.throws(()=>JSON.parse(encoded.toString('utf8')));
  const loaded=await decodePrivateStore(encoded,bound);
  try{
   assert.deepEqual({version:loaded.version,issuer:loaded.issuer,storeId:loaded.storeId,generation:loaded.generation,state:loaded.state},
    {version:value.version,issuer:value.issuer,storeId:value.storeId,generation:value.generation,state:value.state});
   assert.deepEqual(loaded.slots.map(slot=>({role:slot.role,publicJwk:slot.publicJwk})),value.slots.map(slot=>({role:slot.role,publicJwk:slot.publicJwk})));
   assert.equal(loaded.slots.every((slot,index)=>slot.privateDer.equals(value.slots[index].privateDer)),true,'private bytes must round-trip without appearing in assertion output');
   for(const slot of loaded.slots){
    const token=await new CompactSign(Buffer.from('fixture')).setProtectedHeader({alg:slot.publicJwk.alg}).sign(await importSlotSigner(slot));
    await compactVerify(token,await importPublicKey(slot.publicJwk,slot.role),{algorithms:[slot.publicJwk.alg]});
    assert.deepEqual(Object.keys(slot.publicJwk).sort(),['alg','kid','kty','pub','use']);
   }
  }finally{clearPrivateStore(loaded);encoded.fill(0);}
 }finally{clearPrivateStore(value);}
});

test('encrypted store is bound to existing KEK, issuer, store identity and explicit mode',async()=>{
 const {value,bound}=await fixture(),key=randomBytes(32);
 const encryptedBinding:PrivateBinding={...bound,sealing:{mode:'aes-256-gcm',key}};
 let encoded:Buffer|undefined;
 try{
  encoded=await encodePrivateStore(value,encryptedBinding);
  for(const slot of value.slots)assert.equal(encoded.includes(slot.privateDer),false);
  const loaded=await decodePrivateStore(encoded,encryptedBinding);clearPrivateStore(loaded);
  await assert.rejects(decodePrivateStore(encoded,bound));
  await assert.rejects(decodePrivateStore(encoded,{...encryptedBinding,sealing:{mode:'aes-256-gcm',key:randomBytes(32)}}));
  await assert.rejects(decodePrivateStore(encoded,{...encryptedBinding,issuer:'other'}));
  await assert.rejects(decodePrivateStore(encoded,{...encryptedBinding,storeId:randomUUID()}));
  const altered=Buffer.from(encoded);altered[altered.length-40]^=1;
  createHash('sha256').update(altered.subarray(0,-32)).digest().copy(altered,altered.length-32);
  await assert.rejects(decodePrivateStore(altered,encryptedBinding));altered.fill(0);
  await assert.rejects(decodePrivateStore(encoded,{...bound,sealing:{mode:'aes-256-gcm',key:Buffer.alloc(31)}}));
 }finally{encoded?.fill(0);clearPrivateStore(value);key.fill(0);}
});

test('wrong pairs, role substitution, duplicate keys and private JWK members are rejected',async()=>{
 const {value,bound}=await fixture(),other=await generatePrivateSlot('operational');
 try{
  await assert.rejects(encodePrivateStore({...value,slots:[value.slots[0],{...value.slots[1],privateDer:other.privateDer}]},bound));
  await assert.rejects(encodePrivateStore({...value,slots:[value.slots[0],{...value.slots[1],role:'directory'}]},bound));
  await assert.rejects(encodePrivateStore({...value,slots:[...value.slots,value.slots[1]]},bound));
  await assert.rejects(encodePrivateStore({...value,slots:[value.slots[1]]},bound));
  await assert.rejects(encodePrivateStore({...value,slots:[value.slots[0],{...value.slots[1],publicJwk:{...value.slots[1].publicJwk,priv:'not-public'} as any}]},bound));
  await assert.rejects(encodePrivateStore({...value,generation:'-1'},bound));
 }finally{clearPrivateStore(value);other.privateDer.fill(0);}
});

test('revoking all operational keys does not force generation of a replacement private key',async()=>{
 const {value,bound}=await fixture();
 try{
  const bytes=await encodePrivateStore({...value,slots:[value.slots[0]]},bound);
  const loaded=await decodePrivateStore(bytes,bound);
  try{assert.equal(loaded.slots.length,1);assert.equal(loaded.slots[0].role,'directory');}
  finally{clearPrivateStore(loaded);bytes.fill(0);}
 }finally{clearPrivateStore(value);}
});

test('malformed framing and trailing data fail without recovering from a legacy source',async()=>{
 const {value,bound}=await fixture();
 try{
  const encoded=await encodePrivateStore(value,bound);
  for(const bytes of [Buffer.alloc(0),Buffer.from('{"keys":[]}'),encoded.subarray(0,-1),Buffer.concat([encoded,Buffer.from('x')])])
   await assert.rejects(decodePrivateStore(bytes,bound));
  const changed=Buffer.from(encoded);changed[0]^=1;await assert.rejects(decodePrivateStore(changed,bound));changed.fill(0);encoded.fill(0);
 }finally{clearPrivateStore(value);}
});

test('sealing snapshots a nonzero KEK before async pair checks and never seals under a cleared caller buffer',async()=>{
 const {value,bound}=await fixture(),key=randomBytes(32),original=Buffer.from(key);
 try{
  const pending=encodePrivateStore(value,{...bound,sealing:{mode:'aes-256-gcm',key}});
  key.fill(0);const encoded=await pending;
  const decoded=await decodePrivateStore(encoded,{...bound,sealing:{mode:'aes-256-gcm',key:original}});clearPrivateStore(decoded);
  await assert.rejects(decodePrivateStore(encoded,{...bound,sealing:{mode:'aes-256-gcm',key}}));
  await assert.rejects(encodePrivateStore(value,{...bound,sealing:{mode:'aes-256-gcm',key}}));
  encoded.fill(0);
 }finally{key.fill(0);original.fill(0);clearPrivateStore(value);}
});
