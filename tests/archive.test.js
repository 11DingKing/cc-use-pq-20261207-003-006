import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, call, activated, login, reject } from './fixture.js';
import { verifyActivation } from '../evidence/archive.js';
import { verify } from '../identity/keys.js';
import { DatabaseSync } from 'node:sqlite';
import { harbor } from '../app/service.js';

function trust(f,owner='owner'){
  return {factoryKey:f.keys.factory.publicKey,channelKey:f.keys.channel.publicKey,ownerKey:f.keys[owner].publicKey};
}

test('独立历史核验同时复算注册、出货、交接、双签认领',async t=>{
  const f=await fixture(t);
  const a=await activated(f);
  const original=await call(f,'auditor','audit-activation',{serial:a.item.identity.serial});
  const verified=verifyActivation(original,f.authority.publicKey,trust(f));
  assert.equal(verified.serial,a.item.identity.serial);
  assert.equal(verified.owner,'owner');
  assert.equal(verified.activation,a.activation.certificate.body.id);
  assert.equal(verified.at,a.activation.certificate.body.at);
  assert.equal(verified.status,'historically_verified');
  assert.throws(()=>verifyActivation(original,f.authority.publicKey,trust(f,'owner2')),
    {code:'HISTORICAL_KEY_MISMATCH'});
  await reject(()=>call(f,'owner','audit-activation',{serial:a.item.identity.serial}),'ROLE_MISMATCH');
  const before=verify(f.authority.publicKey,'ledger-checkpoint',await call(f,'auditor','audit-checkpoint'));
  assert(before.length>=15);
  await call(f,'admin','person-disable',{id:'channel',reason:'channel closed'});
  // A session already independently owned is unaffected by retiring the historical channel.
  const ticket=await login(f,a);
  const reading=await call(f,'owner','session-read',{certificate:ticket.certificate,scope:'registration',request:'post'});
  assert.equal(reading.serial,a.item.identity.serial);
  const historical=await call(f,'auditor','audit-activation',{serial:a.item.identity.serial});
  assert.deepEqual(historical,original);
  assert.deepEqual(verifyActivation(historical,f.authority.publicKey,trust(f)),verified);
  const after=verify(f.authority.publicKey,'ledger-checkpoint',await call(f,'auditor','audit-checkpoint'));
  assert(after.length>before.length);
  assert.notEqual(after.head,before.head);
  const full=await call(f,'auditor','audit-integrity');
  assert.equal(full.status,'verified');
  assert.equal(full.audit.length,after.length);
});

test('实际重启后，历史写入可精确恢复且当前会话仍依有效期限判断',async t=>{
  const f=await fixture(t);
  const a=await activated(f,'recovered');
  const pending=await sessionFromPlan(f,a);
  const initial=await f.clients.owner.submit(pending);
  const audit=await call(f,'auditor','audit-integrity');
  const ticket=initial.result.certificate;
  f.tick(1500);
  await f.reopen();
  const retry=await f.clients.owner.submit(pending);
  assert.equal(retry.repeated,true);
  assert.deepEqual(retry.result,initial.result);
  const persisted=await call(f,'auditor','audit-integrity');
  assert.equal(persisted.audit.head,audit.audit.head);
  assert.equal(persisted.sessions,1);
  const reading=await call(f,'owner','session-read',{certificate:ticket,scope:'registration',request:'new'});
  assert.equal(reading.serial,'recovered');
  const archive=await call(f,'auditor','audit-activation',{serial:'recovered'});
  assert.equal(verifyActivation(archive,f.authority.publicKey,trust(f)).activation,a.activation.certificate.body.id);
  f.tick(300000);
  await f.reopen();
  await reject(()=>call(f,'owner','session-read',{certificate:ticket,scope:'registration',request:'expired'}),'SESSION_EXPIRED');
  const status=await call(f,'owner','session-get',{id:ticket.body.id});
  assert.equal(status.state,'expired');
});

async function sessionFromPlan(f,a){
  const {sessionPlan}=await import('./fixture.js');
  return f.clients.owner.plan('session-establish',await sessionPlan(f,a),'persist');
}

test('持久化时间基准回拨后停止新办理，恢复后可继续核验旧证书',async t=>{
  const f=await fixture(t);
  const a=await activated(f);
  f.tick(30000);
  const before=await call(f,'auditor','audit-integrity');
  await f.close();
  f.tick(-1);
  assert.throws(()=>harbor(f.config),{code:'CLOCK_ROLLBACK'});
  f.tick(1);
  await f.reopen();
  const after=await call(f,'auditor','audit-integrity');
  assert.equal(after.audit.head,before.audit.head);
  const data=await call(f,'owner','device-get',{serial:a.item.identity.serial});
  assert.equal(data.activation,a.activation.certificate.body.id);
});

test('审计清单分页返回稳定链位置，冻结后的事件仍可核对',async t=>{
  const f=await fixture(t);
  const a=await activated(f);
  const certificate=await call(f,'auditor','audit-checkpoint');
  const before=verify(f.authority.publicKey,'ledger-checkpoint',certificate);
  let cursor=0;
  let records=[];
  do {
    const page=await call(f,'auditor','audit-list',{after:cursor,limit:3});
    records.push(...page.events);
    cursor=page.next;
  }while(cursor!==null);
  assert.equal(records.length,before.length);
  assert.equal(records.at(-1).commitment,before.head);
  assert.deepEqual(records.map(item=>item.seq),Array.from({length:before.length},(_,index)=>index+1));
  await call(f,'owner','service-open',{serial:a.item.identity.serial,reason:'check'});
  const next=await call(f,'auditor','audit-list',{after:before.length,limit:3});
  assert.equal(next.events.length,1);
  assert.equal(next.events[0].previous,before.head);
  assert.equal(next.events[0].kind,'service.opened');
});

test('数据库异常副本的审计链报告一致性错误',async t=>{
  const f=await fixture(t);
  await activated(f);
  await f.close();
  const db=new DatabaseSync(f.config.location);
  db.prepare("UPDATE events SET data=? WHERE seq=?").run('{"damaged":true}',1);
  db.close();
  await f.reopen();
  await reject(()=>call(f,'auditor','audit-integrity'),'AUDIT_CHAIN_INVALID',500);
  await reject(()=>call(f,'auditor','audit-checkpoint'),'AUDIT_CHAIN_INVALID',500);
});
