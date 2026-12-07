import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, call, activated, sessionPlan, login, reject } from './fixture.js';
import { checkSession } from '../app/parties.js';

test('设备与客户的联合认证限定查询范围',async t=>{
  const f=await fixture(t);
  const a=await activated(f,'r1');
  const b=await activated(f,'r2','owner2');
  await reject(()=>call(f,'owner2','session-prepare',{serial:'r1',scope:'registration'}),'DEVICE_UNKNOWN');
  await reject(()=>call(f,'owner','session-prepare',{serial:'r1',scope:'unknown'}),'SCOPE_UNKNOWN');
  const plan=await sessionPlan(f,a);
  const token=await call(f,'owner','session-establish',plan);
  const accepted=checkSession(token.certificate,f.authority.publicKey,plan.ownerProof.body,f.time());
  assert.equal(accepted.serial,'r1');
  assert.equal(accepted.scope,'registration');
  const first=await call(f,'owner','session-read',{certificate:token.certificate,scope:'registration',request:'read'});
  assert.equal(first.serial,'r1');
  assert.equal(first.data.publicKey,a.item.key.publicKey);
  assert.equal(first.data.owner,'owner');
  assert.equal(first.data.inspection,'inspection-ok');
  const summary=await call(f,'owner','device-get',{serial:'r1'});
  assert.equal(Object.hasOwn(summary,'publicKey'),false);
  assert.equal(Object.hasOwn(summary,'inspection'),false);
  assert.notEqual(first.data.publicKey,b.item.key.publicKey);
  await reject(()=>call(f,'owner','session-read',{certificate:token.certificate,scope:'service-status',request:'another'}),'SESSION_SCOPE');
  await reject(()=>call(f,'owner2','session-read',{certificate:token.certificate,scope:'registration',request:'another'}),'SESSION_ARCHIVE_SCOPE');
  const independent=await login(f,b,'service-status','owner2');
  const read=await call(f,'owner2','session-read',{certificate:independent.certificate,scope:'service-status',request:'independent'});
  assert.equal(read.data.serial,'r2');
  assert.equal(read.data.lastCase,null);
  assert.equal(read.data.state,'active');
});

test('认证挑战期限及会话期限分别严格控制',async t=>{
  const f=await fixture(t);
  const active=await activated(f);
  const plan=await sessionPlan(f,active);
  f.tick(30000);
  await reject(()=>call(f,'owner','session-establish',plan),'CHALLENGE_EXPIRED');
  const fresh=await sessionPlan(f,active);
  const token=await call(f,'owner','session-establish',fresh);
  const tokenBody=token.certificate.body;
  assert.equal(tokenBody.expires-tokenBody.issued,300000);
  const input={certificate:token.certificate,scope:'registration',request:'last'};
  f.tick(299999);
  const final=await call(f,'owner','session-read',input);
  assert.equal(final.observedAt,tokenBody.expires-1);
  f.tick(1);
  await reject(()=>call(f,'owner','session-read',{...input,request:'late'}),'SESSION_EXPIRED');
  const status=await call(f,'owner','session-get',{id:tokenBody.id});
  assert.equal(status.state,'expired');
  assert.deepEqual(status.certificate,token.certificate);
  assert.throws(()=>checkSession(token.certificate,f.authority.publicKey,fresh.ownerProof.body,f.time()),
    {code:'LOCAL_SESSION_EXPIRED'});
});

test('会话 read 重试仍受当前认证约束，冻结之后不可读取',async t=>{
  const f=await fixture(t);
  const active=await activated(f);
  const token=await login(f,active);
  const payload={certificate:token.certificate,scope:'registration',request:'r1'};
  const planned=await f.clients.owner.plan('session-read',payload,'same');
  const response=await f.clients.owner.submit(planned);
  assert.equal(response.repeated,false);
  const repeated=await f.clients.owner.submit(planned);
  assert.equal(repeated.repeated,true);
  assert.deepEqual(repeated.result,response.result);
  const sameRecord=await call(f,'owner','session-read',payload);
  assert.equal(sameRecord.repeated,true);
  assert.equal(sameRecord.observedAt,response.result.observedAt);
  const history=await call(f,'auditor','audit-subject',{serial:active.item.identity.serial});
  assert.equal(history.events.filter(event=>event.kind==='session.read').length,1);
  await call(f,'owner','service-open',{serial:active.item.identity.serial,reason:'service'});
  await reject(()=>f.clients.owner.submit(planned),'DEVICE_NOT_ACTIVE');
  await reject(()=>call(f,'owner','session-read',payload),'DEVICE_NOT_ACTIVE');
});

test('挑战未完成时发生冻结，旧联合证明不能在恢复后建立新会话',async t=>{
  const f=await fixture(t);
  const active=await activated(f);
  const pending=await sessionPlan(f,active);
  const {case:opened}=await call(f,'owner','service-open',{serial:active.item.identity.serial,reason:'service'});
  await call(f,'support','service-resolve',{id:opened.id,disposition:'clear',note:'done'});
  await reject(()=>call(f,'owner','session-establish',pending),'SESSION_SCOPE');
  const current=await login(f,active);
  assert.equal(current.certificate.body.generation,3);
  const report=await call(f,'owner','session-list',{serial:active.item.identity.serial});
  assert.equal(report.sessions.length,1);
  assert.equal(report.sessions[0].state,'current');
});

test('人员停用使其当前设备会话停止，新客户独立使用不受影响',async t=>{
  const f=await fixture(t);
  const a=await activated(f,'aa');
  const b=await activated(f,'bb','owner2');
  const first=await login(f,a);
  const second=await login(f,b,'registration','owner2');
  const plan=await f.clients.owner.plan('session-read',{certificate:first.certificate,scope:'registration',request:'p'});
  await call(f,'admin','person-disable',{id:'owner',reason:'membership closed'});
  await reject(()=>f.clients.owner.submit(plan),'PERSON_DISABLED');
  const archived=await call(f,'auditor','session-get',{id:first.certificate.body.id});
  assert.equal(archived.state,'holder_disabled');
  const still=await call(f,'owner2','session-read',{certificate:second.certificate,scope:'registration',request:'q'});
  assert.equal(still.data.owner,'owner2');
  assert.equal(still.data.serial,'bb');
});
