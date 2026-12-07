import { fields, identifier, requireThat, text } from './format.js';
import { publicKey } from './keys.js';
import { append } from '../evidence/ledger.js';

const roles = ['factory','quality','channel','owner','support','auditor'];

export function person(ctx,id,allowed,active=true) {
  identifier(id,'PERSON');
  const row=ctx.db.get('SELECT * FROM people WHERE id=?',id);
  requireThat(row,404,'PERSON_UNKNOWN');
  if (active) requireThat(row.disabled_at===null,403,'PERSON_DISABLED');
  requireThat(allowed.includes(row.role),403,'ROLE_MISMATCH');
  return row;
}

export function personView(row) {
  return {id:row.id,role:row.role,publicKey:row.public_key,region:row.region,
    enrolledAt:row.enrolled_at,disabledAt:row.disabled_at};
}

export function enrollPerson(ctx,actor,input,at) {
  fields(input,['id','role','publicKey'],['region']);
  requireThat(actor.role==='admin',403,'ROLE_MISMATCH');
  identifier(input.id,'PERSON');
  requireThat(roles.includes(input.role),422,'INVALID_ROLE');
  publicKey(input.publicKey);
  const region=input.role==='channel'?identifier(input.region,'REGION'):null;
  requireThat(input.role==='channel'||!Object.hasOwn(input,'region'),422,'UNEXPECTED_REGION');
  requireThat(!ctx.db.get('SELECT 1 FROM people WHERE id=? OR public_key=?',input.id,input.publicKey),
    409,'PERSON_EXISTS');
  requireThat(!ctx.db.get('SELECT 1 FROM devices WHERE public_key=?',input.publicKey),409,'KEY_ALREADY_ENROLLED');
  ctx.db.run('INSERT INTO people VALUES (?,?,?,?,?,NULL)',input.id,input.role,input.publicKey,region,at);
  append(ctx,actor.id,'person.enrolled',input.id,{role:input.role,region,key:input.publicKey},at);
  return personView(person(ctx,input.id,[input.role]));
}

export function disablePerson(ctx,actor,input,at) {
  fields(input,['id','reason']);
  requireThat(actor.role==='admin',403,'ROLE_MISMATCH');
  const row=person(ctx,input.id,roles,false);
  text(input.reason,'REASON');
  requireThat(row.disabled_at===null,409,'PERSON_ALREADY_DISABLED');
  ctx.db.run('UPDATE people SET disabled_at=? WHERE id=?',at,row.id);
  append(ctx,actor.id,'person.disabled',row.id,{reason:input.reason,role:row.role},at);
  return personView(person(ctx,row.id,roles,false));
}

export function directory(ctx,actor,input) {
  fields(input,[],['role','after','limit']);
  requireThat(['admin','auditor'].includes(actor.role),403,'ROLE_MISMATCH');
  const role=input.role??null;
  requireThat(role===null||roles.includes(role)||role==='admin',422,'INVALID_ROLE');
  const after=input.after??'';
  if(after!=='') identifier(after,'AFTER');
  const limit=input.limit??50;
  requireThat(Number.isSafeInteger(limit)&&limit>=1&&limit<=100,422,'INVALID_LIMIT');
  const rows=ctx.db.all('SELECT * FROM people WHERE id>? AND (? IS NULL OR role=?) ORDER BY id LIMIT ?',
    after,role,role,limit+1);
  return {people:rows.slice(0,limit).map(personView),next:rows.length>limit?rows[limit-1].id:null};
}
