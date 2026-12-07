import { fields, identifier, integer, randomId, requireThat, text } from '../identity/format.js';
import { device, deviceView } from '../identity/devices.js';
import { append } from '../evidence/ledger.js';

function serviceCase(ctx,id) {
  identifier(id,'CASE');
  const row=ctx.db.get('SELECT * FROM service_cases WHERE id=?',id);
  requireThat(row,404,'CASE_UNKNOWN');
  return row;
}

function view(row) {
  return {id:row.id,serial:row.serial,owner:row.owner,requestedAt:row.requested_at,
    reason:row.reason,state:row.state,resolvedAt:row.resolved_at,resolvedBy:row.resolved_by,
    disposition:row.disposition,generation:row.generation};
}

export function openCase(ctx,actor,input,at) {
  fields(input,['serial','reason']);
  requireThat(actor.role==='owner',403,'ROLE_MISMATCH');
  const item=device(ctx,input.serial);
  requireThat(item.owner===actor.id,404,'DEVICE_UNKNOWN');
  requireThat(item.state==='active',409,'SERVICE_STATE');
  text(input.reason,'REASON');
  const id=randomId();
  const generation=item.generation+1;
  ctx.db.run("UPDATE devices SET state='frozen',generation=? WHERE serial=?",generation,item.serial);
  ctx.db.run(`INSERT INTO service_cases(id,serial,owner,requested_at,reason,state,generation)
    VALUES(?,?,?,?,?,'open',?)`,id,item.serial,actor.id,at,input.reason,generation);
  append(ctx,actor.id,'service.opened',item.serial,{case:id,generation,reason:input.reason},at);
  return {case:view(serviceCase(ctx,id)),device:deviceView(device(ctx,item.serial))};
}

export function resolveCase(ctx,actor,input,at) {
  fields(input,['id','disposition','note']);
  requireThat(actor.role==='support',403,'ROLE_MISMATCH');
  const row=serviceCase(ctx,input.id);
  const item=device(ctx,row.serial);
  requireThat(row.state==='open'&&item.state==='frozen'&&item.generation===row.generation,
    409,'SERVICE_STATE');
  requireThat(['clear','retire'].includes(input.disposition),422,'INVALID_DISPOSITION');
  text(input.note,'NOTE');
  const outcome=input.disposition==='clear'?'cleared':'retired';
  const state=outcome==='cleared'?'active':'retired';
  ctx.db.run('UPDATE service_cases SET state=?,resolved_at=?,resolved_by=?,disposition=? WHERE id=?',
    outcome,at,actor.id,input.note,row.id);
  ctx.db.run('UPDATE devices SET state=?,generation=generation+1 WHERE serial=?',state,row.serial);
  append(ctx,actor.id,'service.resolved',row.serial,{case:row.id,disposition:outcome,note:input.note,
    generation:item.generation+1},at);
  return {case:view(serviceCase(ctx,row.id)),device:deviceView(device(ctx,row.serial))};
}

export function lookupCase(ctx,actor,input) {
  fields(input,['id']);
  const row=serviceCase(ctx,input.id);
  requireThat(actor.id===row.owner||['admin','auditor','support'].includes(actor.role),404,'CASE_UNKNOWN');
  const result=view(row);
  if(actor.role==='owner'){
    delete result.resolvedBy;
    delete result.disposition;
  }
  return result;
}

export function listCases(ctx,actor,input) {
  fields(input,[],['after','limit','serial','state']);
  const after=input.after??'';
  if(after!=='') identifier(after,'AFTER');
  const limit=integer(input.limit??50,'LIMIT',1,100);
  const serial=input.serial??null;
  if(serial) identifier(serial,'SERIAL');
  const state=input.state??null;
  requireThat(state===null||['open','cleared','retired'].includes(state),422,'SERVICE_STATE');
  let condition='id>? AND (? IS NULL OR serial=?) AND (? IS NULL OR state=?)';
  const params=[after,serial,serial,state,state];
  if(actor.role==='owner'){
    condition+=' AND owner=?';
    params.push(actor.id);
  }else requireThat(['support','admin','auditor'].includes(actor.role),403,'ROLE_MISMATCH');
  const rows=ctx.db.all('SELECT * FROM service_cases WHERE '+condition+' ORDER BY id LIMIT ?',...params,limit+1);
  return {cases:rows.slice(0,limit).map(row=>lookupCase(ctx,actor,{id:row.id})),next:rows.length>limit?rows[limit-1].id:null};
}
