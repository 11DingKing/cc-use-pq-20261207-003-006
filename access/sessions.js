import { canonical, fields, identifier, integer, randomId, requireThat, sha } from '../identity/format.js';
import { device } from '../identity/devices.js';
import { consume, getChallenge, issueChallenge } from '../identity/challenges.js';
import { sign, verifyBinding, verify } from '../identity/keys.js';
import { append } from '../evidence/ledger.js';

const scopes=['registration','service-status'];

function ownedActive(ctx,actor,serial) {
  requireThat(actor.role==='owner',403,'ROLE_MISMATCH');
  const item=device(ctx,serial);
  requireThat(item.owner===actor.id,404,'DEVICE_UNKNOWN');
  requireThat(item.state==='active',409,'DEVICE_NOT_ACTIVE');
  return item;
}

function scopeBinding(actor,item,scope) {
  requireThat(scopes.includes(scope),422,'SCOPE_UNKNOWN');
  return {serial:item.serial,owner:actor.id,generation:item.generation,
    activation:item.activation,scope};
}

export function beginSession(ctx,actor,input,at) {
  fields(input,['serial','scope']);
  const item=ownedActive(ctx,actor,input.serial);
  return issueChallenge(ctx,'session',item.serial,actor.id,scopeBinding(actor,item,input.scope),at);
}

export function establishSession(ctx,actor,input,at) {
  fields(input,['serial','scope','challenge','ownerProof','deviceProof']);
  const item=ownedActive(ctx,actor,input.serial);
  const challenge=getChallenge(ctx,input.challenge,'session',at);
  const binding=scopeBinding(actor,item,input.scope);
  requireThat(challenge.subject===item.serial&&challenge.actor===actor.id&&
    canonical(challenge.binding)===canonical(binding),403,'SESSION_SCOPE');
  verifyBinding(actor.public_key,'owner-session',input.ownerProof,challenge);
  verifyBinding(item.public_key,'device-session',input.deviceProof,challenge);
  const id=randomId();
  const issued=at;
  const expires=at+300000;
  const cert=sign(ctx.authority,'session-certificate',{id,...binding,issued,expires,challenge:challenge.id,
    ownerProof:sha(input.ownerProof),deviceProof:sha(input.deviceProof)});
  ctx.db.run(`INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?)`,id,item.serial,actor.id,challenge.id,
    item.generation,issued,expires,input.scope,canonical(cert),canonical(input.ownerProof),canonical(input.deviceProof));
  consume(ctx,challenge,[input.ownerProof,input.deviceProof],at);
  append(ctx,actor.id,'session.issued',item.serial,{session:id,scope:input.scope,
    certificate:sha(cert),generation:item.generation,expires},at);
  return {certificate:cert};
}

function session(ctx,id) {
  identifier(id,'SESSION');
  const row=ctx.db.get('SELECT * FROM sessions WHERE id=?',id);
  requireThat(row,404,'SESSION_UNKNOWN');
  return row;
}

export function liveSession(ctx,actor,certificate,at) {
  const body=verify(ctx.authorityPublic,'session-certificate',certificate);
  fields(body,['id','serial','owner','generation','activation','scope','issued','expires','challenge',
    'ownerProof','deviceProof']);
  const row=session(ctx,body.id);
  requireThat(row.owner===actor.id&&row.certificate===canonical(certificate),403,'SESSION_ARCHIVE_SCOPE');
  const item=ownedActive(ctx,actor,row.serial);
  requireThat(item.generation===row.generation&&item.activation===body.activation,410,'SESSION_SUPERSEDED');
  requireThat(row.issued<=at&&at<row.expires,410,'SESSION_EXPIRED');
  return {row,item};
}

export function readSession(ctx,actor,input,at) {
  fields(input,['certificate','request','scope']);
  identifier(input.request,'READ_REQUEST');
  const {row,item}=liveSession(ctx,actor,input.certificate,at);
  requireThat(row.scope===input.scope,403,'SESSION_SCOPE');
  const digest=sha(input);
  const old=ctx.db.get('SELECT * FROM access_reads WHERE session=? AND request=?',row.id,input.request);
  if(old){
    requireThat(old.request_digest===digest,409,'READ_REQUEST_CONFLICT');
    return {...JSON.parse(old.response),repeated:true};
  }
  let data;
  if(row.scope==='registration'){
    data={serial:item.serial,publicKey:item.public_key,model:item.model,market:item.market,
      owner:item.owner,activation:item.activation,factory:item.factory,
      registeredAt:item.registered_at,qualityBy:item.quality_by,qualifiedAt:item.qualified_at,
      inspection:item.quality_note};
  }else{
    const last=ctx.db.get('SELECT state,resolved_at,resolved_by,disposition FROM service_cases WHERE serial=? ORDER BY requested_at DESC,id DESC LIMIT 1',
      item.serial);
    data={serial:item.serial,state:item.state,generation:item.generation,lastCase:last?{
      state:last.state,resolvedAt:last.resolved_at,resolvedBy:last.resolved_by,note:last.disposition}:null};
  }
  const response={session:row.id,scope:row.scope,serial:item.serial,request:input.request,
    observedAt:at,data};
  ctx.db.run('INSERT INTO access_reads VALUES (?,?,?,?,?)',row.id,input.request,at,digest,canonical(response));
  append(ctx,actor.id,'session.read',row.serial,{session:row.id,request:input.request,scope:row.scope,
    digest:sha(response)},at);
  return {...response,repeated:false};
}

export function sessionStatus(ctx,actor,input,at) {
  fields(input,['id']);
  const row=session(ctx,input.id);
  requireThat(row.owner===actor.id||['admin','auditor','support'].includes(actor.role),404,'SESSION_UNKNOWN');
  const item=device(ctx,row.serial);
  const holder=ctx.db.get('SELECT disabled_at FROM people WHERE id=?',row.owner);
  let state='current';
  if(holder.disabled_at!==null) state='holder_disabled';
  else if(item.state!=='active'||item.generation!==row.generation) state='superseded';
  else if(at>=row.expires) state='expired';
  return {id:row.id,serial:row.serial,owner:row.owner,scope:row.scope,generation:row.generation,
    issued:row.issued,expires:row.expires,state,certificate:JSON.parse(row.certificate)};
}

export function listSessions(ctx,actor,input,at) {
  fields(input,[],['after','limit','serial']);
  const after=input.after??'';
  if(after!=='') identifier(after,'AFTER');
  const limit=integer(input.limit??50,'LIMIT',1,100);
  const serial=input.serial??null;
  if(serial!==null) identifier(serial,'SERIAL');
  let filter='id>? AND (? IS NULL OR serial=?)';
  const params=[after,serial,serial];
  if(actor.role==='owner'){
    filter+=' AND owner=?';
    params.push(actor.id);
  }else requireThat(['admin','auditor','support'].includes(actor.role),403,'ROLE_MISMATCH');
  const rows=ctx.db.all('SELECT id FROM sessions WHERE '+filter+' ORDER BY id LIMIT ?',...params,limit+1);
  return {sessions:rows.slice(0,limit).map(row=>sessionStatus(ctx,actor,{id:row.id},at)),
    next:rows.length>limit?rows[limit-1].id:null};
}
