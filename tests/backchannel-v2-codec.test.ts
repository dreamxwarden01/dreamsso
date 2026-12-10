import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import {createHash} from 'node:crypto';
test('SSO and Account compile the same frozen v2 wire codec',()=>{
 const manifest=JSON.parse(fs.readFileSync(new URL('./fixtures/backchannel-v2-codec.json',import.meta.url),'utf8'));
 const source=fs.readFileSync(new URL('../src/backchannel/protocolV2.ts',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 const account=fs.readFileSync(new URL('../account/server/src/backchannel-v2.ts',import.meta.url),'utf8').replace(/\r\n/g,'\n');
 assert.equal(source,account);assert.equal(createHash('sha256').update(source).digest('hex'),manifest.typescript_sha256);
});
