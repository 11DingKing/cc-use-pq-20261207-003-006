import { canonical, digestValue, fields, identifier, integer, randomId, requireThat, sameDigest, secretValue, sha } from '../identity/format.js';
import { device, deviceView } from '../identity/devices.js';
import { person } from '../identity/people.js';
import { consume, getChallenge, issueChallenge } from '../identity/challenges.js';
import { sign, verifyBinding } from '../identity/keys.js';
import { append } from '../evidence/ledger.js';

export function invitation(ctx,id) {
  identifier(id,'INVITATION');
  const row=ctx.db.get('SELECT * FROM invitations WHERE id=?',id);
  requireThat(row,404,'INVITATION_UNKNOWN');
  return row;
}

function invitationView(row,at) {
  return {id:row.id,serial:row.serial,channel:row.channel,owner:row.owner,period:row.period,
    createdAt:row.created_at,
    expires:row.expires,cancelledAt:row.cancelled_at,claimedAt:row.claimed_at,activation:row.activation,
    status:row.claimed_at!==null?'claimed':row.cancelled_at!==null?'cancelled':at>=row.expires?'expired':'open'};
}

function available(ctx,item,channel) {
  requireThat(item.state==='received'&&item.owner===null&&item.custodian===channel.id,409,'DEVICE_NOT_CLAIMABLE');
  requireThat(channel.region===item.market,403,'MARKET_MISMATCH');
  // A device with prior ownership periods can only be re-issued after the
  // recovery closing that period has completed every handover gate. Taking
  // physical possession during pending inspection never grants this right.
  const periods=ctx.db.get('SELECT COUNT(*) AS n, COALESCE(MAX(period),0) AS p FROM activations WHERE serial=?',
    item.serial);
  if(periods.n>0){
    requireThat(!ctx.db.get("SELECT 1 FROM recoveries WHERE serial=? AND state='pending'",item.serial),
      409,'DEVICE_NOT_CLAIMABLE');
    const recovery=ctx.db.get("SELECT * FROM recoveries WHERE serial=? AND state='completed' ORDER BY period DESC,id DESC LIMIT 1",
      item.serial);
    requireThat(recovery&&recovery.period===periods.p&&recovery.channel===channel.id,
      409,'DEVICE_NOT_CLAIMABLE');
  }
}

export function createInvitation(ctx,actor,input,at) {
  fields(input,['serial','owner','secretDigest','validFor']);
  requireThat(actor.role==='channel',403,'ROLE_MISMATCH');
  const item=device(ctx,input.serial);
  available(ctx,item,actor);
  const owner=person(ctx,input.owner,['owner']);
  digestValue(input.secretDigest);
  const ttl=integer(input.validFor,'DURATION',60000,86400000);
  const open=ctx.db.get(`SELECT id FROM invitations WHERE serial=? AND expires>? AND
    cancelled_at IS NULL AND claimed_at IS NULL`,item.serial,at);
  requireThat(!open,409,'INVITATION_ALREADY_OPEN');
  const periodRow=ctx.db.get('SELECT COALESCE(MAX(period),0) AS p FROM activations WHERE serial=?',item.serial);
  const period=Number(periodRow.p)+1;
  const id=randomId();
  ctx.db.run(`INSERT INTO invitations(id,serial,channel,owner,secret_digest,created_at,expires,period)
    VALUES(?,?,?,?,?,?,?,?)`,id,item.serial,actor.id,owner.id,input.secretDigest,at,at+ttl,period);
  append(ctx,actor.id,'invitation.created',id,{serial:item.serial,owner:owner.id,expires:at+ttl,period},at);
  return invitationView(invitation(ctx,id),at);
}

export function cancelInvitation(ctx,actor,input,at) {
  fields(input,['id']);
  const row=invitation(ctx,input.id);
  requireThat(actor.role==='channel'&&row.channel===actor.id,404,'INVITATION_UNKNOWN');
  requireThat(invitationView(row,at).status==='open',409,'INVITATION_NOT_OPEN');
  ctx.db.run('UPDATE invitations SET cancelled_at=? WHERE id=?',at,row.id);
  append(ctx,actor.id,'invitation.cancelled',row.id,{serial:row.serial},at);
  return invitationView(invitation(ctx,row.id),at);
}

function claimable(ctx,actor,id,secret,at) {
  requireThat(actor.role==='owner',403,'ROLE_MISMATCH');
  const row=invitation(ctx,id);
  requireThat(row.owner===actor.id,404,'INVITATION_UNKNOWN');
  requireThat(invitationView(row,at).status==='open',409,'INVITATION_NOT_OPEN');
  secretValue(secret);
  requireThat(sameDigest(row.secret_digest,sha(secret)),403,'INVITATION_PROOF_INVALID');
  const item=device(ctx,row.serial);
  const channel=person(ctx,row.channel,['channel']);
  available(ctx,item,channel);
  return {row,item,channel};
}

export function beginActivation(ctx,actor,input,at) {
  fields(input,['invitation','secret']);
  const {row,item,channel}=claimable(ctx,actor,input.invitation,input.secret,at);
  return issueChallenge(ctx,'activate',item.serial,actor.id,{
    serial:item.serial,owner:actor.id,channel:channel.id,invitation:row.id,
    generation:item.generation,market:item.market,batch:item.batch
  },at);
}

export function activate(ctx,actor,input,at) {
  fields(input,['invitation','secret','challenge','customerProof','deviceProof']);
  const {row,item,channel}=claimable(ctx,actor,input.invitation,input.secret,at);
  const challenge=getChallenge(ctx,input.challenge,'activate',at);
  const binding={serial:item.serial,owner:actor.id,channel:channel.id,invitation:row.id,
    generation:item.generation,market:item.market,batch:item.batch};
  requireThat(challenge.subject===item.serial&&challenge.actor===actor.id&&
    canonical(challenge.binding)===canonical(binding),403,'ACTIVATION_SCOPE');
  verifyBinding(actor.public_key,'owner-activation',input.customerProof,challenge);
  verifyBinding(item.public_key,'device-activation',input.deviceProof,challenge);
  consume(ctx,challenge,[input.customerProof,input.deviceProof],at);
  const id=randomId();
  const periodRow=ctx.db.get('SELECT COALESCE(MAX(period),0) AS p FROM activations WHERE serial=?',item.serial);
  const period=Number(periodRow.p)+1;
  const body={id,...binding,at,challenge:challenge.id,ownerKey:actor.public_key,
    deviceKey:item.public_key,customerProof:sha(input.customerProof),deviceProof:sha(input.deviceProof)};
  const certificate=sign(ctx.authority,'activation-certificate',body);
  ctx.db.run(`INSERT INTO activations(id,serial,period,owner,invitation,challenge,customer_proof,device_proof,
    certificate,activated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,id,item.serial,period,actor.id,row.id,
    challenge.id,canonical(input.customerProof),canonical(input.deviceProof),canonical(certificate),at);
  ctx.db.run('UPDATE invitations SET claimed_at=?,activation=? WHERE id=?',at,id,row.id);
  ctx.db.run("UPDATE devices SET owner=?,activation=?,state='active' WHERE serial=?",actor.id,id,item.serial);
  append(ctx,actor.id,'device.activated',item.serial,{activation:id,invitation:row.id,period,
    certificate:sha(certificate),generation:item.generation},at);
  return {device:deviceView(device(ctx,item.serial)),certificate};
}

export function lookupInvitation(ctx,actor,input,at) {
  fields(input,['id']);
  const row=invitation(ctx,input.id);
  requireThat(actor.id===row.owner||actor.id===row.channel||['admin','auditor'].includes(actor.role),
    404,'INVITATION_UNKNOWN');
  return invitationView(row,at);
}

// Fetch a confirmed claim certificate for one ownership period. The original
// owner keeps access to their settlement credential even after recovery moves
// the serial to a new period; auditors and the issuing channel may also read it.
export function lookupActivation(ctx,actor,input) {
  requireThat(input && typeof input==='object' && !Array.isArray(input),400,'OBJECT_REQUIRED');
  const id=input.id ?? input.activation ?? input.activationId;
  identifier(id,'ACTIVATION');
  const row=ctx.db.get('SELECT * FROM activations WHERE id=?',id);
  requireThat(row,404,'ACTIVATION_UNKNOWN');
  const viaChannel=ctx.db.get('SELECT 1 FROM invitations WHERE id=? AND channel=?',row.invitation,actor.id);
  const visible=actor.id===row.owner || Boolean(viaChannel) || ['admin','auditor'].includes(actor.role);
  requireThat(visible,404,'ACTIVATION_UNKNOWN');
  return {id:row.id,serial:row.serial,period:row.period,owner:row.owner,invitation:row.invitation,
    challenge:row.challenge,activatedAt:row.activated_at,certificate:JSON.parse(row.certificate)};
}

export function listInvitations(ctx,actor,input,at) {
  fields(input,[],['after','limit','serial']);
  const limit=integer(input.limit??50,'LIMIT',1,100);
  const after=input.after??'';
  if(after!=='') identifier(after,'AFTER');
  const serial=input.serial??null;
  if(serial!==null) identifier(serial,'SERIAL');
  let condition='id>? AND (? IS NULL OR serial=?)';
  const params=[after,serial,serial];
  if(actor.role==='owner'){
    condition+=' AND owner=?';
    params.push(actor.id);
  }else if(actor.role==='channel'){
    condition+=' AND channel=?';
    params.push(actor.id);
  }else{
    requireThat(['admin','auditor'].includes(actor.role),403,'ROLE_MISMATCH');
  }
  const rows=ctx.db.all('SELECT * FROM invitations WHERE '+condition+' ORDER BY id LIMIT ?',...params,limit+1);
  return {invitations:rows.slice(0,limit).map(row=>invitationView(row,at)),
    next:rows.length>limit?rows[limit-1].id:null};
}
