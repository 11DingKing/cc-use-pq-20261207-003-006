import crypto from 'node:crypto';
import { canonical, integer, requireThat, sameDigest, sha } from '../identity/format.js';

const genesis='0'.repeat(64);

function mac(key, raw) {
  return crypto.createHmac('sha256',key).update('harbor-ledger/v1\n'+canonical(raw)).digest('hex');
}

function payload(row) {
  return {seq:row.seq,at:row.at,actor:row.actor,kind:row.kind,
    subject:row.subject,data:JSON.parse(row.data),previous:row.previous};
}

export function append(ctx, actor, kind, subject, body, at) {
  const last = ctx.db.get('SELECT seq,mac FROM events ORDER BY seq DESC LIMIT 1');
  const raw={seq:(last?.seq??0)+1,at,actor,kind,subject,data:body,previous:last?.mac??genesis};
  const signed=mac(ctx.auditKey,raw);
  ctx.db.run('INSERT INTO events(seq,at,actor,kind,subject,data,previous,mac) VALUES (?,?,?,?,?,?,?,?)',
    raw.seq, at, actor, kind, subject, canonical(body),raw.previous,signed);
  return {seq:raw.seq,commitment:signed};
}

export function chain(ctx) {
  let previous=genesis;
  let seq=0;
  let at=0;
  for (;;) {
    const page=ctx.db.all('SELECT * FROM events WHERE seq>? ORDER BY seq LIMIT 200',seq);
    for(const row of page) {
      requireThat(row.seq===seq+1 && row.previous===previous && row.at>=at &&
        sameDigest(row.mac,mac(ctx.auditKey,payload(row))),500,'AUDIT_CHAIN_INVALID');
      seq=row.seq;
      at=row.at;
      previous=row.mac;
    }
    if(page.length<200) return {length:seq,head:previous,at};
  }
}

export function eventPage(ctx, after=0, limit=50) {
  integer(after,'AFTER');
  integer(limit,'LIMIT',1,100);
  const data=ctx.db.all('SELECT * FROM events WHERE seq>? ORDER BY seq LIMIT ?',after,limit+1);
  return {events:data.slice(0,limit).map(row=>({...payload(row),commitment:row.mac})),
    next:data.length>limit?data[limit-1].seq:null};
}

export function subjectEvents(ctx, subject) {
  return ctx.db.all('SELECT * FROM events WHERE subject=? ORDER BY seq',subject)
    .map(row=>({...payload(row),commitment:row.mac}));
}

export function shortRef(value) {
  return sha(value);
}
