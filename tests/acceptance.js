import assert from 'node:assert/strict';
import { fixture, call, unit, shipping, invitation, activationPlan, login, reject } from './fixture.js';
import { checkActivation } from '../app/parties.js';
import { verifyActivation } from '../evidence/archive.js';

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
  console.log(JSON.stringify({shipment:delivery.receipt.id,activation:verified,service:fresh.data,
    remaining:pending.row.status,integrity},null,2));
}finally{
  await f.cleanup();
}
