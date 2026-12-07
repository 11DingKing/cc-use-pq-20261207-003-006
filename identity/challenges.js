import { canonical, digestValue, fields, identifier, randomId, requireThat, sha } from './format.js';
import { verifyBinding } from './keys.js';
import { person } from './people.js';

const lifetimes={command:60000,register:120000,activate:120000,session:30000};

export function issueChallenge(ctx,purpose,subject,actor,binding,at) {
  requireThat(Object.hasOwn(lifetimes,purpose),422,'INVALID_PURPOSE');
  const limit=ctx.db.get(
    'SELECT count(*) AS n FROM challenges WHERE purpose=? AND subject=? AND used_at IS NULL AND expires>?',
    purpose,subject,at).n;
  requireThat(limit<20,429,'TOO_MANY_CHALLENGES');
  const id=randomId();
  const expires=at+lifetimes[purpose];
  ctx.db.run('INSERT INTO challenges VALUES (?,?,?,?,?,?,?,NULL,NULL)',
    id,purpose,subject,actor,canonical(binding),at,expires);
  return {id,purpose,subject,actor,binding,issued:at,expires};
}

export function getChallenge(ctx,id,purpose,at) {
  identifier(id,'CHALLENGE');
  const row=ctx.db.get('SELECT * FROM challenges WHERE id=?',id);
  requireThat(row&&row.purpose===purpose,404,'CHALLENGE_UNKNOWN');
  requireThat(row.used_at===null,409,'CHALLENGE_CONSUMED');
  requireThat(at<row.expires && at>=row.issued,410,'CHALLENGE_EXPIRED');
  return {id:row.id,purpose:row.purpose,subject:row.subject,actor:row.actor,
    binding:JSON.parse(row.binding),issued:row.issued,expires:row.expires};
}

export function consume(ctx,challenge,proof,at) {
  const result=ctx.db.run('UPDATE challenges SET used_at=?,proof_hash=? WHERE id=? AND used_at IS NULL',
    at,sha(proof),challenge.id);
  requireThat(result.changes===1,409,'CHALLENGE_CONSUMED');
}

export function commandChallenge(ctx,input,at) {
  fields(input,['actor','operation','request','digest']);
  const actor=person(ctx,input.actor,['admin','factory','quality','channel','owner','support','auditor']);
  identifier(input.operation,'OPERATION');
  identifier(input.request,'REQUEST');
  digestValue(input.digest);
  return issueChallenge(ctx,'command',actor.id,actor.id,
    {operation:input.operation,request:input.request,digest:input.digest},at);
}

export function verifyCommand(ctx,envelope,operation,request,payload,at) {
  fields(envelope,['body','signature']);
  fields(envelope.body,['challenge','actor','operation','request','digest']);
  const actor=person(ctx,envelope.body.actor,['admin','factory','quality','channel','owner','support','auditor']);
  const digest=sha(payload);
  const body={challenge:envelope.body.challenge,actor:actor.id,operation,request,digest};
  verifyBinding(actor.public_key,'command',envelope,body);
  const challenge=getChallenge(ctx,body.challenge,'command',at);
  requireThat(challenge.actor===actor.id&&challenge.subject===actor.id&&canonical(challenge.binding)===
    canonical({operation,request,digest}),403,'CHALLENGE_SCOPE');
  return {actor,challenge,digest};
}
