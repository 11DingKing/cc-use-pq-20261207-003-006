import { canonical, fields, identifier, integer, requireThat, secretValue, sha } from '../identity/format.js';
import { material, publicKey, sign, verifyBinding, verify } from '../identity/keys.js';
import { person } from '../identity/people.js';
import { commandChallenge, consume, verifyCommand } from '../identity/challenges.js';
import { openDatabase } from './database.js';
import { historicalOperations, operations } from './operations.js';
import { liveSession } from '../access/sessions.js';

export function harbor({location,authority,auditKey,admin,clock=Date.now}) {
  fields(admin,['id','publicKey']);
  identifier(admin.id,'ADMIN');
  publicKey(admin.publicKey);
  const key=secretValue(auditKey);
  const authorityPublic=material(authority);
  requireThat(authorityPublic!==admin.publicKey,422,'AUTHORITY_ADMIN_KEYS_MUST_DIFFER');
  const now=()=>integer(clock(),'CLOCK');
  const db=openDatabase(location,authorityPublic,key,admin,now());
  const ctx={authority,authorityPublic,db,auditKey:key};

  function begin(envelope) {
    const at=now();
    return db.transaction(at,()=>{
      fields(envelope,['body','signature']);
      const intent=fields(envelope.body,['actor','operation','request','digest']);
      const actor=person(ctx,intent.actor,['admin','factory','quality','channel','owner','support','auditor']);
      verifyBinding(actor.public_key,'challenge-intent',envelope,intent);
      requireThat(Object.hasOwn(operations,intent.operation),404,'OPERATION_UNKNOWN');
      const binding=canonical({operation:intent.operation,request:intent.request,digest:intent.digest});
      const accepted=db.get('SELECT * FROM commands WHERE actor=? AND request=?',actor.id,intent.request);
      if(accepted){
        requireThat(accepted.operation===intent.operation&&accepted.digest===intent.digest,409,'COMMAND_CONFLICT');
        requireThat(historicalOperations.has(intent.operation)||intent.operation==='session-read',409,'FRESH_REQUEST_REQUIRED');
        const previous=db.get('SELECT * FROM challenges WHERE id=?',accepted.challenge);
        return {id:previous.id,purpose:'command',subject:actor.id,actor:actor.id,
          binding:JSON.parse(previous.binding),issued:previous.issued,expires:previous.expires};
      }
      const prior=db.get(`SELECT * FROM challenges WHERE purpose='command' AND subject=? AND binding=? AND
        used_at IS NULL AND expires>? ORDER BY issued DESC LIMIT 1`,actor.id,binding,at);
      if(prior) return {id:prior.id,purpose:'command',subject:actor.id,actor:actor.id,
        binding:JSON.parse(prior.binding),issued:prior.issued,expires:prior.expires};
      return commandChallenge(ctx,intent,at);
    });
  }

  function execute(input) {
    const at=now();
    fields(input,['operation','request','payload','authorization']);
    identifier(input.operation,'OPERATION');
    identifier(input.request,'REQUEST');
    requireThat(Object.hasOwn(operations,input.operation),404,'OPERATION_UNKNOWN');
    return db.transaction(at,()=>{
      const {operation,request,payload,authorization}=input;
      fields(authorization,['body','signature']);
      fields(authorization.body,['challenge','actor','operation','request','digest']);
      const actor=person(ctx,authorization.body.actor,['admin','factory','quality','channel','owner','support','auditor']);
      const binding={challenge:authorization.body.challenge,actor:actor.id,operation,request,digest:sha(payload)};
      verifyBinding(actor.public_key,'command',authorization,binding);
      const accepted=db.get('SELECT * FROM commands WHERE actor=? AND request=?',actor.id,request);
      if(accepted){
        requireThat(accepted.operation===operation&&accepted.digest===binding.digest,409,'COMMAND_CONFLICT');
        requireThat(binding.challenge===accepted.challenge,409,'COMMAND_AUTHORIZATION_CONFLICT');
        if(operation==='session-read'){
          liveSession(ctx,actor,payload.certificate,at);
        }
        if(historicalOperations.has(operation)||operation==='session-read'){
          // Historical write responses do not authorize a new operation.
          return {result:JSON.parse(accepted.response),repeated:true,acceptedAt:accepted.accepted_at};
        }
        // Queries and preparation results must not revive old eligibility or expired challenges.
        requireThat(false,409,'FRESH_REQUEST_REQUIRED');
      }
      const authenticated=verifyCommand(ctx,authorization,operation,request,payload,at);
      const result=operations[operation](ctx,authenticated.actor,payload,at);
      consume(ctx,authenticated.challenge,authorization,at);
      db.run('INSERT INTO commands VALUES (?,?,?,?,?,?,?)',actor.id,request,operation,binding.digest,authenticated.challenge.id,
        canonical(result),at);
      return {result,repeated:false,acceptedAt:at};
    });
  }
  function receipt(input) {
    const result=execute(input);
    const body={operation:input.operation,request:input.request,actor:input.authorization.body.actor,
      digest:sha(input.payload),...result};
    return sign(authority,'command-result',body);
  }
  return {begin,execute:receipt,publicKey:authorityPublic,close:()=>db.close()};
}
