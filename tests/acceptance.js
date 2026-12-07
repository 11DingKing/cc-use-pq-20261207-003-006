import assert from 'node:assert/strict';
import { fixture, call, unit, shipping, invitation, activationPlan, login, reject } from './fixture.js';
import { checkActivation } from '../app/parties.js';
import { verifyActivation } from '../evidence/archive.js';
import { verifyRecoveryRecord } from '../recovery/cases.js';
import { sign } from '../identity/keys.js';
import { randomSecret, sha } from '../identity/format.js';

const f=await fixture();
try{
  const a=await unit(f,'EU_001');
  const b=await unit(f,'EU_002');
  const delivery=await shipping(f,[a,b],'expedition');
  assert.equal(delivery.receipt.receipt.body.serials.length,2);
  const claim=await invitation(f,a);
  const command=await activationPlan(f,a,claim);
  const planned=await f.clients.owner.plan('activation-complete',command,'delivery_activation');
  const activation=await f.clients.owner.submit(planned);
  assert.equal(checkActivation(activation.result.certificate,f.authority.publicKey,command.customerProof.body).serial,'EU_001');
  const active={item:a,activation:activation.result};
  const session=await login(f,active);
  const input={certificate:session.certificate,scope:'registration',request:'delivery_registered'};
  const read=await call(f,'owner','session-read',input);
  assert.equal(read.data.serial,'EU_001');
  const frozen=await call(f,'owner','service-open',{serial:'EU_001',reason:'inspection'});
  assert.equal(frozen.device.state,'frozen');
  await reject(()=>call(f,'owner','session-read',input),'DEVICE_NOT_ACTIVE');
  await f.reopen();
  const recovered=await f.clients.owner.submit(planned);
  assert.equal(recovered.repeated,true);
  assert.deepEqual(recovered.result,activation.result);
  await call(f,'support','service-resolve',{id:frozen.case.id,disposition:'clear',note:'inspection complete'});
  await reject(()=>call(f,'owner','session-read',input),'SESSION_SUPERSEDED');
  const ticket=await login(f,active,'service-status');
  const fresh=await call(f,'owner','session-read',{certificate:ticket.certificate,scope:'service-status',request:'inspection_status'});
  assert.equal(fresh.data.lastCase.state,'cleared');
  const archive=await call(f,'auditor','audit-activation',{serial:'EU_001'});
  const verified=verifyActivation(archive,f.authority.publicKey,{
    factoryKey:f.keys.factory.publicKey,channelKey:f.keys.channel.publicKey,ownerKey:f.keys.owner.publicKey});
  assert.equal(verified.status,'historically_verified');
  const pending=await invitation(f,b,'owner2');
  assert.equal(pending.row.status,'open');
  const integrity=await call(f,'auditor','audit-integrity');
  assert.equal(integrity.devices,2);
  assert.equal(integrity.activations,1);
  assert.equal(integrity.sessions,2);

  // ---- Formal channel recovery of EU_001 across the ownership handover ----
  const serial='EU_001';
  const opened=await call(f,'channel','recovery-open',{serial,reason:'channel recovery for redeployment'});
  const rid=opened.recovery.id;
  assert.equal(opened.recovery.state,'pending');
  assert.equal(opened.recovery.period,1);
  await reject(()=>call(f,'channel','invitation-create',{serial,owner:'owner2',
    secretDigest:sha(randomSecret()),validFor:60000}),'DEVICE_NOT_CLAIMABLE');

  const physical=sign(f.keys.channel.privateKey,'recovery-receive',
    {id:rid,serial,channel:'channel',inspection:'physical accepted',at:f.time()});
  const received=await call(f,'channel','recovery-receive',
    {id:rid,inspection:'physical accepted',proof:physical});
  assert.equal(received.recovery.stages.physicalQualified,true);
  await reject(()=>call(f,'channel','recovery-complete',{id:rid}),'RELEASE_NOT_CONFIRMED');

  const release=sign(f.keys.owner.privateKey,'recovery-release',
    {serial,owner:'owner',recovery:rid,period:1,confirmation:'settlement-release',at:f.time()});
  await call(f,'channel','recovery-release',{id:rid,release});
  await reject(()=>call(f,'channel','recovery-complete',{id:rid}),'CLEANUP_NOT_VERIFIED');

  const cleanupProof=sign(f.keys.channel.privateKey,'recovery-clean',
    {id:rid,serial,channel:'channel',cleanup:'data wiped and verified',at:f.time()});
  await call(f,'channel','recovery-clean',{id:rid,cleanup:'data wiped and verified',cleanupProof});
  const recovery=await call(f,'channel','recovery-complete',{id:rid});
  assert.equal(recovery.recovery.state,'completed');
  assert.equal(recovery.device.state,'received');
  assert.equal(recovery.device.owner,null);
  assert.equal(recovery.device.generation,4);

  // Retransmitted old confirmation retrieves the ended matter.
  const retransmit=await call(f,'channel','recovery-release',{id:rid,release},'acceptance-retransmit');
  assert.equal(retransmit.reused,true);
  assert.equal(retransmit.recovery.id,rid);

  // The next customer independently completes the second ownership period.
  const nextSecret=randomSecret();
  const nextInvite=await call(f,'channel','invitation-create',{serial,owner:'owner2',
    secretDigest:sha(nextSecret),validFor:60000});
  assert.equal(nextInvite.period,2);
  const nextInput={invitation:nextInvite.id,secret:nextSecret};
  const nextChallenge=await call(f,'owner2','activation-prepare',nextInput);
  const nextCustomerProof=sign(f.keys.owner2.privateKey,'owner-activation',nextChallenge);
  const nextDeviceProof=sign(a.key.privateKey,'device-activation',nextChallenge);
  const nextClaim=await call(f,'owner2','activation-complete',{
    ...nextInput,challenge:nextChallenge.id,customerProof:nextCustomerProof,deviceProof:nextDeviceProof});
  assert.equal(nextClaim.device.owner,'owner2');
  assert.equal(nextClaim.device.state,'active');
  assert.equal(nextClaim.device.generation,4);

  const ownership=await call(f,'auditor','audit-ownership',{serial});
  assert.deepEqual(ownership.periods.map(period=>[period.period,period.owner]),
    [[1,'owner'],[2,'owner2']]);
  const firstArchive=await call(f,'auditor','audit-activation',{serial,period:1});
  const firstVerified=verifyActivation(firstArchive,f.authority.publicKey,{
    factoryKey:f.keys.factory.publicKey,channelKey:f.keys.channel.publicKey,ownerKey:f.keys.owner.publicKey});
  assert.equal(firstVerified.owner,'owner');
  assert.equal(firstVerified.period,1);
  const secondArchive=await call(f,'auditor','audit-activation',{serial,period:2});
  const secondVerified=verifyActivation(secondArchive,f.authority.publicKey,{
    factoryKey:f.keys.factory.publicKey,channelKey:f.keys.channel.publicKey,ownerKey:f.keys.owner2.publicKey});
  assert.equal(secondVerified.owner,'owner2');
  assert.equal(secondVerified.period,2);
  const recoveryArchive=await call(f,'auditor','audit-recovery',{serial});
  const recoveryVerified=verifyRecoveryRecord(recoveryArchive.recoveries[0],f.authority.publicKey,{
    channelKey:f.keys.channel.publicKey,ownerKey:f.keys.owner.publicKey});
  assert.equal(recoveryVerified.status,'historically_verified');
  const finalIntegrity=await call(f,'auditor','audit-integrity');
  assert.equal(finalIntegrity.status,'verified');
  assert.equal(finalIntegrity.activations,2);
  assert.equal(finalIntegrity.recoveries,1);
  assert.equal(finalIntegrity.sessions,2);

  console.log(JSON.stringify({shipment:delivery.receipt.id,activation:verified,service:fresh.data,
    remaining:pending.row.status,
    recovery:{id:rid,state:recovery.recovery.state,periods:ownership.periods.length,
      first:firstVerified,second:secondVerified,recovery:recoveryVerified},
    integrity:finalIntegrity},null,2));
}finally{
  await f.cleanup();
}
