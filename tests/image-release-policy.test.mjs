import assert from 'node:assert/strict';
import {mkdtempSync, writeFileSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import test from 'node:test';

const policy=fileURLToPath(new URL('../scripts/image-release-policy.sh',import.meta.url));
const sha='a'.repeat(40),digest=`sha256:${'b'.repeat(64)}`;
function run(mode,overrides={}){
  const dir=mkdtempSync(join(tmpdir(),'image-policy-'));
  try{
    for(const [name,body] of Object.entries({
      gh:'printf "gh\\n" >> "$CALLS"; printf "%s\\n" "$TEST_HEAD"; exit "${TEST_GH_EXIT:-0}"',
      docker:'printf "%s\\n" "$*" >> "$CALLS"; exit "${TEST_DOCKER_EXIT:-0}"',
    }))writeFileSync(join(dir,name),`#!/bin/sh\n${body}\n`,{mode:0o700});
    const output=join(dir,'output'),summary=join(dir,'summary'),calls=join(dir,'calls');
    for(const p of [output,summary,calls])writeFileSync(p,'');
    const result=spawnSync('/bin/bash',[policy,mode],{encoding:'utf8',env:{
      PATH:`${dir}:/usr/bin:/bin`,GITHUB_SHA:sha,GITHUB_RUN_ID:'123',GITHUB_RUN_ATTEMPT:'2',
      GITHUB_OUTPUT:output,GITHUB_STEP_SUMMARY:summary,CALLS:calls,TEST_HEAD:sha,
      GITHUB_EVENT_NAME:'push',GITHUB_REF:'refs/heads/main',GITHUB_REPOSITORY:'dreamxwarden01/dreamsso',
      IMAGE_NAME:'ghcr.io/dreamxwarden01/dreamsso-sso',IMAGE_DIGEST:digest,...overrides,
    }});
    return {...result,output:readFileSync(output,'utf8'),calls:readFileSync(calls,'utf8')};
  }finally{rmSync(dir,{recursive:true,force:true});}
}
test('candidate identity includes commit, run and attempt without moving tags',()=>{
  const r=run('tag');assert.equal(r.status,0);assert.equal(r.output,`tag=sha-${sha}-123-2\n`);assert.equal(r.calls,'');
  assert.notEqual(run('tag',{GITHUB_RUN_ATTEMPT:'3'}).output,r.output);
});
test('invalid candidate identity fails closed',()=>{
  for(const overrides of [{GITHUB_SHA:'main'},{GITHUB_RUN_ID:'0'},{GITHUB_RUN_ATTEMPT:'2\nlatest'}]){
    const r=run('tag',overrides);assert.notEqual(r.status,0);assert.equal(r.output,'');assert.equal(r.calls,'');
  }
});
test('manual main and feature builds never query or promote latest',()=>{
  for(const overrides of [{GITHUB_EVENT_NAME:'workflow_dispatch'},{GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_REF:'refs/heads/work'},{GITHUB_REF:'refs/heads/work'},{GITHUB_EVENT_NAME:'pull_request'}]){
    const r=run('promote',overrides);assert.equal(r.status,0);assert.equal(r.calls,'');
  }
});
test('stale main completes candidate-only',()=>{
  const r=run('promote',{TEST_HEAD:'c'.repeat(40)});assert.equal(r.status,0);assert.equal(r.calls,'gh\n');
});
test('current main promotes the returned digest for each image',()=>{
  for(const name of ['sso','account']){
    const image=`ghcr.io/dreamxwarden01/dreamsso-${name}`;
    const r=run('promote',{IMAGE_NAME:image});assert.equal(r.status,0);
    assert.equal(r.calls,`gh\nbuildx imagetools create --prefer-index=false --tag ${image}:latest ${image}@${digest}\n`);
  }
});
test('invalid identities and failed main lookup cannot promote',()=>{
  for(const overrides of [{IMAGE_DIGEST:'latest'},{IMAGE_NAME:'ghcr.io/unrelated/image'},{GITHUB_REPOSITORY:'bad\nrepo'},{TEST_HEAD:'bad'},{TEST_GH_EXIT:'1'}]){
    const r=run('promote',overrides);assert.notEqual(r.status,0);assert.ok(!r.calls.includes('buildx'));
  }
});
test('registry promotion failure is not reported as success',()=>{
  assert.notEqual(run('promote',{TEST_DOCKER_EXIT:'1'}).status,0);
});
