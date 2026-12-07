import { canonical, fields, identifier, requireThat, sha, uniqueIds } from '../identity/format.js';
import { device, deviceIdentity } from '../identity/devices.js';
import { person } from '../identity/people.js';
import { verifyBinding, sign } from '../identity/keys.js';
import { append } from '../evidence/ledger.js';

export function batch(ctx,id) {
  identifier(id,'BATCH');
  const row=ctx.db.get('SELECT * FROM batches WHERE id=?',id);
  requireThat(row,404,'BATCH_UNKNOWN');
  return row;
}

export function batchView(row) {
  return {id:row.id,factory:row.factory,channel:row.channel,market:row.market,
    manifest:JSON.parse(row.manifest),digest:row.manifest_digest,
    createdAt:row.created_at,dispatchedAt:row.dispatched_at,receivedAt:row.received_at,
    dispatch:row.dispatch&&JSON.parse(row.dispatch),receipt:row.receipt&&JSON.parse(row.receipt)};
}

function activeChannel(ctx,id,market) {
  const channel=person(ctx,id,['channel']);
  requireThat(channel.region===market,409,'MARKET_MISMATCH');
  return channel;
}

export function createBatch(ctx,actor,input,at) {
  fields(input,['id','market','channel','serials']);
  requireThat(actor.role==='factory',403,'ROLE_MISMATCH');
  identifier(input.id,'BATCH');
  identifier(input.market,'MARKET');
  const channel=activeChannel(ctx,input.channel,input.market);
  requireThat(!ctx.db.get('SELECT 1 FROM batches WHERE id=?',input.id),409,'BATCH_EXISTS');
  const serials=uniqueIds(input.serials,100).sort();
  const rows=serials.map(serial=>device(ctx,serial));
  for(const row of rows){
    requireThat(row.factory===actor.id&&row.market===input.market,403,'DEVICE_BATCH_SCOPE');
    requireThat(row.state==='qualified'&&row.batch===null,409,'DEVICE_NOT_AVAILABLE');
  }
  const manifest={id:input.id,factory:actor.id,channel:channel.id,market:input.market,
    devices:rows.map(row=>({...deviceIdentity(row),qualityBy:row.quality_by,qualifiedAt:row.qualified_at}))};
  const digest=sha(manifest);
  ctx.db.run(`INSERT INTO batches(id,factory,channel,market,manifest,manifest_digest,created_at)
    VALUES(?,?,?,?,?,?,?)`,input.id,actor.id,channel.id,input.market,canonical(manifest),digest,at);
  for(const row of rows){
    ctx.db.run('INSERT INTO batch_devices VALUES (?,?)',input.id,row.serial);
    ctx.db.run('UPDATE devices SET batch=? WHERE serial=?',input.id,row.serial);
  }
  append(ctx,actor.id,'batch.created',input.id,{market:input.market,channel:channel.id,digest,serials},at);
  return batchView(batch(ctx,input.id));
}

export function dispatchBatch(ctx,actor,input,at) {
  fields(input,['id','proof']);
  const row=batch(ctx,input.id);
  requireThat(actor.role==='factory'&&actor.id===row.factory,403,'BATCH_SCOPE');
  requireThat(row.dispatched_at===null,409,'BATCH_ALREADY_DISPATCHED');
  activeChannel(ctx,row.channel,row.market);
  const view=batchView(row);
  const body={id:row.id,channel:row.channel,market:row.market,digest:row.manifest_digest};
  verifyBinding(actor.public_key,'dispatch',input.proof,body);
  const packageBody={...body,factory:actor.id,dispatchedAt:at,proof:input.proof};
  const envelope=sign(ctx.authority,'shipping-certificate',packageBody);
  ctx.db.run('UPDATE batches SET dispatch=?,dispatched_at=? WHERE id=?',canonical(envelope),at,row.id);
  for(const entry of view.manifest.devices){
    const item=device(ctx,entry.serial);
    requireThat(item.state==='qualified'&&item.batch===row.id,409,'DEVICE_BATCH_STATE');
    ctx.db.run("UPDATE devices SET state='in_transit',custodian=NULL WHERE serial=?",entry.serial);
  }
  append(ctx,actor.id,'batch.dispatched',row.id,{digest:row.manifest_digest,certificate:sha(envelope)},at);
  return batchView(batch(ctx,row.id));
}

export function receiveBatch(ctx,actor,input,at) {
  fields(input,['id','serials','proof']);
  const row=batch(ctx,input.id);
  requireThat(actor.role==='channel'&&actor.id===row.channel&&actor.region===row.market,403,'BATCH_SCOPE');
  requireThat(row.dispatched_at!==null&&row.received_at===null,409,'BATCH_NOT_IN_TRANSIT');
  const view=batchView(row);
  const serials=uniqueIds(input.serials,100).sort();
  requireThat(canonical(serials)===canonical(view.manifest.devices.map(item=>item.serial)),409,'MANIFEST_MISMATCH');
  const body={id:row.id,channel:actor.id,digest:row.manifest_digest,serials,dispatch:sha(view.dispatch)};
  verifyBinding(actor.public_key,'receive',input.proof,body);
  const receipt=sign(ctx.authority,'custody-receipt',{...body,receivedAt:at,proof:input.proof});
  ctx.db.run('UPDATE batches SET received_at=?,receipt=? WHERE id=?',at,canonical(receipt),row.id);
  for(const serial of serials){
    const item=device(ctx,serial);
    requireThat(item.state==='in_transit'&&item.batch===row.id,409,'DEVICE_BATCH_STATE');
    ctx.db.run("UPDATE devices SET state='received',custodian=? WHERE serial=?",actor.id,serial);
  }
  append(ctx,actor.id,'batch.received',row.id,{receipt:sha(receipt),digest:row.manifest_digest},at);
  return batchView(batch(ctx,row.id));
}

function visibleBatch(actor,row) {
  return ['admin','auditor','quality'].includes(actor.role) ||
    (actor.role==='factory'&&actor.id===row.factory) ||
    (actor.role==='channel'&&actor.id===row.channel);
}

export function lookupBatch(ctx,actor,input) {
  fields(input,['id']);
  const row=batch(ctx,input.id);
  requireThat(visibleBatch(actor,row),404,'BATCH_UNKNOWN');
  return batchView(row);
}

export function listBatches(ctx,actor,input) {
  fields(input,[],['after','limit','status']);
  const after=input.after??'';
  if(after!=='') identifier(after,'AFTER');
  const limit=input.limit??50;
  requireThat(Number.isSafeInteger(limit)&&limit>=1&&limit<=100,422,'INVALID_LIMIT');
  const status=input.status??'any';
  requireThat(['any','draft','in_transit','received'].includes(status),422,'INVALID_STATUS');
  let condition={
    any:'1=1',draft:'dispatched_at IS NULL',
    in_transit:'dispatched_at IS NOT NULL AND received_at IS NULL',
    received:'received_at IS NOT NULL'
  }[status];
  const argumentsList=[after];
  if(actor.role==='factory'){
    condition+=' AND factory=?';
    argumentsList.push(actor.id);
  }else if(actor.role==='channel'){
    condition+=' AND channel=?';
    argumentsList.push(actor.id);
  }else{
    requireThat(['admin','auditor','quality'].includes(actor.role),403,'ROLE_MISMATCH');
  }
  const rows=ctx.db.all(`SELECT * FROM batches WHERE id>? AND ${condition} ORDER BY id LIMIT ?`,
    ...argumentsList,limit+1);
  return {batches:rows.slice(0,limit).map(batchView),next:rows.length>limit?rows[limit-1].id:null};
}
