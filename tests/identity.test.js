import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, call, unit, reject } from './fixture.js';
import { keypair, sign, verify } from '../identity/keys.js';
import { canonical, sha } from '../identity/format.js';
import { registrationProof } from '../app/parties.js';

test('身份登记需要角色、独立质检与设备持有证明',async t=>{
  const f=await fixture(t);
  const key=keypair();
  const identity={serial:'unitA',model:'p1',market:'EU',publicKey:key.publicKey};
  await reject(()=>call(f,'owner','device-prepare',identity),'ROLE_MISMATCH',403);
  const challenge=await call(f,'factory','device-prepare',identity);
  const proof=registrationProof(key.privateKey,challenge,identity,'factory');
  const result=await call(f,'factory','device-register',{identity,challenge:challenge.id,proof});
  assert.equal(result.state,'pending');
  assert.equal(result.owner,null);
  assert.equal(result.publicKey,key.publicKey);
  await reject(()=>call(f,'factory','device-approve',{serial:'unitA',inspection:'ok'}),'ROLE_MISMATCH');
  await reject(()=>call(f,'factory','batch-create',{id:'x',market:'EU',channel:'channel',serials:['unitA']}),'DEVICE_NOT_AVAILABLE');
  const approved=await call(f,'quality','device-approve',{serial:'unitA',inspection:'functional test'});
  assert.equal(approved.qualityBy,'quality');
  assert.equal(approved.state,'qualified');
  assert.equal(approved.qualifiedAt,f.time());
  await reject(()=>call(f,'factory','device-prepare',{...identity,serial:'other'}),'DEVICE_EXISTS');
  await reject(()=>call(f,'admin','person-enroll',{id:'duplicate',role:'owner',publicKey:key.publicKey}),'KEY_ALREADY_ENROLLED');
  const status=await call(f,'auditor','audit-integrity');
  assert.equal(status.devices,1);
  assert.equal(status.activations,0);
});

test('过期登记需重新得到持有确认，未消费的挑战不变成已登记',async t=>{
  const f=await fixture(t);
  const key=keypair();
  const identity={serial:'expiry',model:'p1',market:'EU',publicKey:key.publicKey};
  const initial=await call(f,'factory','device-prepare',identity);
  const proof=registrationProof(key.privateKey,initial,identity,'factory');
  const payload={challenge:initial.id,identity,proof};
  f.tick(initial.expires-initial.issued);
  await reject(()=>call(f,'factory','device-register',payload),'CHALLENGE_EXPIRED',410);
  await reject(()=>call(f,'factory','device-get',{serial:'expiry'}),'DEVICE_UNKNOWN');
  const next=await call(f,'factory','device-prepare',identity);
  assert.notEqual(initial.id,next.id);
  const renewed=registrationProof(key.privateKey,next,identity,'factory');
  const registered=await call(f,'factory','device-register',{identity,challenge:next.id,proof:renewed});
  assert.equal(registered.state,'pending');
  assert.equal(registered.registeredAt,f.time());
});

test('命令认证包含来件摘要及响应身份，并能安全重试已办写入',async t=>{
  const f=await fixture(t);
  const newcomer=keypair();
  const payload={id:'customerA',role:'owner',publicKey:newcomer.publicKey};
  const plan=await f.clients.admin.plan('person-enroll',payload,'enrollA');
  const result=await f.clients.admin.submit(plan);
  assert.equal(result.repeated,false);
  assert.equal(result.result.id,'customerA');
  const originalAt=result.acceptedAt;
  f.tick(120000);
  const retry=await f.clients.admin.submit(plan);
  assert.equal(retry.repeated,true);
  assert.equal(retry.acceptedAt,originalAt);
  assert.deepEqual(retry.result,result.result);
  const replan=await f.clients.admin.plan('person-enroll',payload,'enrollA');
  assert.deepEqual(replan,plan);
  await reject(()=>f.clients.admin.plan('person-enroll',{...payload,id:'customerB'},'enrollA'),'COMMAND_CONFLICT');
  const actual=await call(f,'admin','person-list',{role:'owner'});
  assert.deepEqual(actual.people.map(row=>row.id),['customerA','owner','owner2']);
  assert.equal(actual.next,null);
});

test('签发挑战重复意向可恢复，查询请求不能当作新查询',async t=>{
  const f=await fixture(t);
  const payload={role:'owner',limit:1};
  const first=await f.clients.admin.plan('person-list',payload,'page');
  const second=await f.clients.admin.plan('person-list',payload,'page');
  assert.deepEqual(second,first);
  const item=await f.clients.admin.submit(first);
  assert.equal(item.result.people.length,1);
  assert.equal(item.result.next,item.result.people[0].id);
  await reject(()=>f.clients.admin.submit(second),'FRESH_REQUEST_REQUIRED');
  const next=await call(f,'admin','person-list',{role:'owner',after:item.result.next,limit:1});
  assert.notEqual(next.people[0].id,item.result.next);
  assert.equal(next.next,null);
});

test('登记范围及查询权限遵守工厂、区域与成员角色',async t=>{
  const f=await fixture(t);
  await unit(f,'uEU','EU','factory');
  await unit(f,'uNA','NA','factory2');
  const local=await call(f,'factory','device-list');
  assert.deepEqual(local.devices.map(item=>item.serial),['uEU']);
  const foreign=await call(f,'factory2','device-list');
  assert.deepEqual(foreign.devices.map(item=>item.serial),['uNA']);
  await reject(()=>call(f,'factory','device-get',{serial:'uNA'}),'DEVICE_UNKNOWN');
  await reject(()=>call(f,'owner','device-get',{serial:'uEU'}),'DEVICE_UNKNOWN');
  const quality=await call(f,'quality','device-list',{limit:1,state:'qualified'});
  assert.equal(quality.devices.length,1);
  const after=await call(f,'quality','device-list',{after:quality.next,limit:1,state:'qualified'});
  assert.equal(after.devices[0].serial,'uNA');
  assert.equal(after.next,null);
  const audit=await call(f,'auditor','audit-integrity');
  assert.equal(audit.devices,2);
});

test('成员停用后不能领取新的认证挑战，审计目录仍保留原身份',async t=>{
  const f=await fixture(t);
  const q=await f.clients.owner.plan('device-list',{},'pendingQuery');
  const result=await call(f,'admin','person-disable',{id:'owner',reason:'customer closed'});
  assert.equal(result.disabledAt,f.time());
  await reject(()=>f.clients.owner.submit(q),'PERSON_DISABLED',403);
  await reject(()=>f.clients.owner.plan('device-list',{}),'PERSON_DISABLED',403);
  const directory=await call(f,'auditor','person-list',{role:'owner'});
  assert.equal(directory.people.find(row=>row.id==='owner').disabledAt,f.time());
  assert.equal(directory.people.find(row=>row.id==='owner2').disabledAt,null);
  const alive=await call(f,'owner2','device-list');
  assert.deepEqual(alive.devices,[]);
});

test('签名与规范化格式独立于 JSON 字段顺序',()=>{
  const pair=keypair();
  const first={a:[1,'x'],z:{b:true,a:null}};
  const second={z:{a:null,b:true},a:[1,'x']};
  assert.equal(canonical(first),canonical(second));
  assert.equal(sha(first),sha(second));
  const envelope=sign(pair.privateKey,'registration',first);
  assert.deepEqual(verify(pair.publicKey,'registration',{...envelope,body:second}),second);
  assert.throws(()=>canonical({quantity:1.5}),{code:'NON_INTEGER'});
});
