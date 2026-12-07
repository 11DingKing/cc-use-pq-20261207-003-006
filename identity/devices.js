import { canonical, fields, identifier, requireThat, sha, text } from './format.js';
import { publicKey, verifyBinding } from './keys.js';
import { consume, getChallenge, issueChallenge } from './challenges.js';
import { append } from '../evidence/ledger.js';

export function device(ctx,serial) {
  identifier(serial,'SERIAL');
  const row=ctx.db.get('SELECT * FROM devices WHERE serial=?',serial);
  requireThat(row,404,'DEVICE_UNKNOWN');
  return row;
}

export function deviceIdentity(row) {
  return {serial:row.serial,model:row.model,market:row.market,publicKey:row.public_key,
    factory:row.factory,registeredAt:row.registered_at};
}

export function deviceView(row) {
  return {...deviceIdentity(row),qualityBy:row.quality_by,qualifiedAt:row.qualified_at,
    custodian:row.custodian,batch:row.batch,owner:row.owner,
    activation:row.activation,state:row.state,generation:row.generation};
}

function registrationInput(ctx,actor,input) {
  fields(input,['serial','model','market','publicKey']);
  identifier(input.serial,'SERIAL');
  identifier(input.model,'MODEL');
  identifier(input.market,'MARKET');
  publicKey(input.publicKey);
  requireThat(actor.role==='factory',403,'ROLE_MISMATCH');
  requireThat(!ctx.db.get('SELECT 1 FROM devices WHERE serial=? OR public_key=?',
    input.serial,input.publicKey),409,'DEVICE_EXISTS');
  requireThat(!ctx.db.get('SELECT 1 FROM people WHERE public_key=?',input.publicKey),
    409,'KEY_ALREADY_ENROLLED');
  return {...input,factory:actor.id};
}

export function beginRegistration(ctx,actor,input,at) {
  const binding=registrationInput(ctx,actor,input);
  return issueChallenge(ctx,'register',input.serial,actor.id,binding,at);
}

export function registerDevice(ctx,actor,input,at) {
  fields(input,['challenge','identity','proof']);
  const binding=registrationInput(ctx,actor,input.identity);
  const challenge=getChallenge(ctx,input.challenge,'register',at);
  requireThat(challenge.actor===actor.id&&challenge.subject===binding.serial &&
    canonical(challenge.binding)===canonical(binding),403,'REGISTRATION_SCOPE');
  verifyBinding(binding.publicKey,'registration',input.proof,challenge);
  consume(ctx,challenge,input.proof,at);
  const {serial,model,market,publicKey:key}=binding;
  const certificate={challenge,proof:input.proof,at};
  ctx.db.run(`INSERT INTO devices(serial,model,market,public_key,factory,registered_at,registration,custodian,state)
    VALUES(?,?,?,?,?,?,?,?,'pending')`,serial,model,market,key,actor.id,at,canonical(certificate),actor.id);
  append(ctx,actor.id,'device.registered',serial,{model,market,key,proof:sha(input.proof)},at);
  return deviceView(device(ctx,serial));
}

export function approveDevice(ctx,actor,input,at) {
  fields(input,['serial','inspection']);
  requireThat(actor.role==='quality',403,'ROLE_MISMATCH');
  const row=device(ctx,input.serial);
  requireThat(row.state==='pending',409,'QUALIFICATION_STATE');
  text(input.inspection,'INSPECTION');
  requireThat(actor.public_key!==row.public_key && actor.id!==row.factory,403,'INDEPENDENT_REVIEW_REQUIRED');
  ctx.db.run("UPDATE devices SET state='qualified',quality_by=?,qualified_at=?,quality_note=? WHERE serial=?",
    actor.id,at,input.inspection,row.serial);
  append(ctx,actor.id,'device.qualified',row.serial,{inspection:input.inspection,registration:sha(JSON.parse(row.registration))},at);
  return deviceView(device(ctx,row.serial));
}

export function canSeeDevice(ctx,actor,row) {
  if(['admin','auditor','quality','support'].includes(actor.role)) return true;
  if(actor.role==='factory') return row.factory===actor.id;
  if(actor.role==='channel') return row.custodian===actor.id ||
    Boolean(row.batch&&ctx.db.get('SELECT 1 FROM batches WHERE id=? AND channel=?',row.batch,actor.id));
  if(actor.role==='owner') return row.owner===actor.id;
  return false;
}

export function lookupDevice(ctx,actor,input) {
  fields(input,['serial']);
  const row=device(ctx,input.serial);
  requireThat(canSeeDevice(ctx,actor,row),404,'DEVICE_UNKNOWN');
  if(actor.role==='owner'){
    return {serial:row.serial,model:row.model,market:row.market,state:row.state,
      owner:row.owner,activation:row.activation,generation:row.generation};
  }
  if(actor.role==='factory'||actor.role==='channel'){
    const view=deviceView(row);
    delete view.owner;
    delete view.activation;
    return view;
  }
  return deviceView(row);
}

export function listDevices(ctx,actor,input) {
  fields(input,[],['after','limit','state']);
  const after=input.after??'';
  if(after!=='') identifier(after,'AFTER');
  const limit=input.limit??50;
  requireThat(Number.isSafeInteger(limit)&&limit>=1&&limit<=100,422,'INVALID_LIMIT');
  const state=input.state??null;
  requireThat(state===null||['pending','qualified','in_transit','received','active','frozen','retired'].includes(state),
    422,'INVALID_STATE');
  const role=actor.role;
  let filter='';
  const args=[after,state,state];
  if(role==='factory'){
    filter=' AND factory=?';
    args.push(actor.id);
  }else if(role==='channel'){
    filter=' AND (custodian=? OR batch IN (SELECT id FROM batches WHERE channel=?))';
    args.push(actor.id,actor.id);
  }else if(role==='owner'){
    filter=' AND owner=?';
    args.push(actor.id);
  }else{
    requireThat(['admin','support','quality','auditor'].includes(role),403,'ROLE_MISMATCH');
  }
  const rows=ctx.db.all('SELECT * FROM devices WHERE serial>? AND (? IS NULL OR state=?)'+
    filter+' ORDER BY serial LIMIT ?',...args,limit+1);
  return {devices:rows.slice(0,limit).map(row=>lookupDevice(ctx,actor,{serial:row.serial})),
    next:rows.length>limit?rows[limit-1].serial:null};
}
