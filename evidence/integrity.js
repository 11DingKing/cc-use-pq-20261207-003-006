import { canonical, requireThat, sha } from '../identity/format.js';
import { verify } from '../identity/keys.js';
import { chain } from './ledger.js';
import { activationArchive, verifyActivation } from './archive.js';
import { recoveryEvidenceView, verifyRecoveryRecord } from '../recovery/cases.js';

function check(value,description) {
  requireThat(value,500,'INTEGRITY_'+description);
}

export function integrity(ctx,actor) {
  requireThat(['admin','auditor'].includes(actor.role),403,'ROLE_MISMATCH');
  check(!ctx.db.all('PRAGMA foreign_key_check').length,'FOREIGN_KEYS');
  const audit=chain(ctx);
  let devices=0;
  let activations=0;
  let sessions=0;
  let recoveries=0;
  for(const row of ctx.db.all('SELECT * FROM devices ORDER BY serial')){
    devices++;
    check((row.state==='pending')===(row.qualified_at===null),'QUALIFICATION');
    if(row.batch){
      const membership=ctx.db.get('SELECT * FROM batch_devices WHERE serial=?',row.serial);
      check(membership?.batch===row.batch,'BATCH_MEMBERSHIP');
      const shipment=ctx.db.get('SELECT * FROM batches WHERE id=?',row.batch);
      check(sha(JSON.parse(shipment.manifest))===shipment.manifest_digest,'MANIFEST');
      if(row.state==='qualified') check(shipment.dispatched_at===null,'DISPATCH_STATE');
      else if(row.state==='in_transit') check(shipment.dispatched_at!==null&&shipment.received_at===null,'TRANSIT_STATE');
      else check(shipment.received_at!==null&&row.custodian===shipment.channel,'CUSTODY_STATE');
    }else check(['pending','qualified'].includes(row.state),'MISSING_BATCH');
    if(row.activation){
      const packageRecord=activationArchive(ctx,actor,{serial:row.serial});
      const result=verifyActivation(packageRecord,ctx.authorityPublic,{
        factoryKey:packageRecord.factoryKey,channelKey:packageRecord.channelKey,ownerKey:packageRecord.ownerKey});
      check(result.owner===row.owner&&result.activation===row.activation,'ACTIVATION');
      const invitation=ctx.db.get('SELECT * FROM invitations WHERE activation=?',row.activation);
      check(invitation?.claimed_at===result.at&&invitation.serial===row.serial&&invitation.owner===row.owner,'INVITATION');
    }else check(row.owner===null,'OWNER_WITHOUT_ACTIVATION');
    const open=ctx.db.get("SELECT * FROM service_cases WHERE serial=? AND state='open'",row.serial);
    check(Boolean(open)===(row.state==='frozen'),'SERVICE_STATE');
    if(open) check(open.generation===row.generation&&open.owner===row.owner,'CASE_GENERATION');
  }
  // Every explicit ownership period (including superseded ones) must still
  // re-verify against its own signed materials.
  for(const activation of ctx.db.all('SELECT * FROM activations ORDER BY period,id')){
    activations++;
    const packageRecord=activationArchive(ctx,actor,{serial:activation.serial,activation:activation.id});
    const result=verifyActivation(packageRecord,ctx.authorityPublic,{
      factoryKey:packageRecord.factoryKey,channelKey:packageRecord.channelKey,ownerKey:packageRecord.ownerKey});
    check(result.owner===activation.owner&&result.activation===activation.id&&
      result.period===activation.period,'ACTIVATION_PERIOD');
    const invitation=ctx.db.get('SELECT * FROM invitations WHERE activation=?',activation.id);
    check(invitation?.claimed_at===result.at&&invitation.serial===activation.serial&&
      invitation.owner===activation.owner&&invitation.period===activation.period,'INVITATION_PERIOD');
  }
  for(const row of ctx.db.all('SELECT * FROM sessions ORDER BY id')){
    sessions++;
    const body=verify(ctx.authorityPublic,'session-certificate',JSON.parse(row.certificate));
    check(body.id===row.id&&body.serial===row.serial&&body.owner===row.owner&&body.challenge===row.challenge&&
      body.generation===row.generation&&body.issued===row.issued&&body.expires===row.expires&&
      body.scope===row.scope,'SESSION_CERTIFICATE');
    const participant=ctx.db.get('SELECT public_key FROM people WHERE id=?',row.owner);
    const dev=ctx.db.get('SELECT * FROM devices WHERE serial=?',row.serial);
    const periodActivation=ctx.db.get('SELECT * FROM activations WHERE id=?',body.activation);
    check(periodActivation&&periodActivation.serial===row.serial&&periodActivation.owner===row.owner,
      'SESSION_OWNERSHIP_PERIOD');
    const ownerProof=JSON.parse(row.owner_proof);
    const deviceProof=JSON.parse(row.device_proof);
    const challenge=verify(participant.public_key,'owner-session',ownerProof);
    const other=verify(dev.public_key,'device-session',deviceProof);
    check(canonical(challenge)===canonical(other)&&challenge.id===body.challenge&&
      challenge.actor===row.owner&&challenge.subject===row.serial&&challenge.purpose==='session'&&
      canonical(challenge.binding)===canonical({serial:body.serial,owner:body.owner,generation:body.generation,
        activation:body.activation,scope:body.scope})&&row.issued>=challenge.issued&&row.issued<challenge.expires&&
      sha(ownerProof)===body.ownerProof&&sha(deviceProof)===body.deviceProof,'SESSION_PROOF');
    check(row.generation<=dev.generation&&row.expires-row.issued===300000,'SESSION_RANGE');
  }
  for(const row of ctx.db.all('SELECT * FROM recoveries ORDER BY period,id')){
    recoveries++;
    const archive=recoveryEvidenceView(row);
    if(row.state==='completed'){
      const ownerKey=ctx.db.get('SELECT public_key FROM people WHERE id=?',row.owner)?.public_key;
      const channelKey=ctx.db.get('SELECT public_key FROM people WHERE id=?',row.channel)?.public_key;
      const verified=verifyRecoveryRecord(archive,ctx.authorityPublic,{ownerKey,channelKey});
      check(verified.id===row.id&&verified.period===row.period&&
        verified.status==='historically_verified','RECOVERY_CERTIFICATE');
      check(row.completed_at!==null&&row.released_at!==null&&row.received_at!==null&&
        row.physical_qualified_at!==null&&row.cleaned_at!==null,'RECOVERY_STAGES');
    }else if(row.state==='cancelled'){
      check(row.cancelled_at!==null&&row.completed_at===null&&row.certificate===null,'RECOVERY_CANCELLED');
    }else{
      check(row.completed_at===null&&row.cancelled_at===null&&row.certificate===null,'RECOVERY_PENDING_STATE');
    }
    const periodActivation=ctx.db.get('SELECT * FROM activations WHERE serial=? AND period=?',
      row.serial,row.period);
    check(periodActivation&&periodActivation.owner===row.owner,'RECOVERY_OWNERSHIP_PERIOD');
  }
  for(const row of ctx.db.all('SELECT DISTINCT serial FROM recoveries')){
    const pending=ctx.db.get("SELECT COUNT(*) AS n FROM recoveries WHERE serial=? AND state='pending'",row.serial);
    check(Number(pending.n)<=1,'RECOVERY_PENDING_UNIQUE');
  }
  return {audit,devices,activations,sessions,recoveries,status:'verified'};
}
