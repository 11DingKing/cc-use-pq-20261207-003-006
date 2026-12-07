import { canonical, fields, integer, requireThat, sha } from '../identity/format.js';
import { device, deviceIdentity } from '../identity/devices.js';
import { batchView, batch } from '../custody/batches.js';
import { verify, verifyBinding, sign } from '../identity/keys.js';
import { subjectEvents, chain } from './ledger.js';

function auditor(actor) {
  requireThat(['admin','auditor'].includes(actor.role),403,'ROLE_MISMATCH');
}

function lookupKey(ctx,id) {
  const actor=ctx.db.get('SELECT public_key FROM people WHERE id=?',id);
  requireThat(actor,500,'HISTORICAL_IDENTITY_MISSING');
  return actor.public_key;
}

export function activationArchive(ctx,actor,input) {
  fields(input,['serial']);
  auditor(actor);
  const item=device(ctx,input.serial);
  const stored=ctx.db.get('SELECT * FROM activations WHERE id=?',item.activation);
  requireThat(stored,404,'ACTIVATION_UNKNOWN');
  const shipment=batchView(batch(ctx,item.batch));
  const ownerKey=lookupKey(ctx,stored.owner);
  const registration=JSON.parse(item.registration);
  const customerProof=JSON.parse(stored.customer_proof);
  const deviceProof=JSON.parse(stored.device_proof);
  return {
    identity:deviceIdentity(item),registration,shipment,ownerKey,
    factoryKey:lookupKey(ctx,shipment.factory),channelKey:lookupKey(ctx,shipment.channel),
    certificates:{
      activation:JSON.parse(stored.certificate),
      customerProof,deviceProof
    }
  };
}

function match(actual, expected, code) {
  requireThat(canonical(actual)===canonical(expected),409,code);
}

export function verifyShipment(record,authority,trust) {
  const {manifest,digest,dispatch,receipt}=record;
  requireThat(digest===sha(manifest),409,'MANIFEST_DIGEST');
  const shipped=verify(authority,'shipping-certificate',dispatch);
  fields(shipped,['id','channel','market','digest','factory','dispatchedAt','proof']);
  const received=verify(authority,'custody-receipt',receipt);
  fields(received,['id','channel','digest','serials','dispatch','receivedAt','proof']);
  const expected={id:manifest.id,channel:manifest.channel,market:manifest.market,digest};
  match({id:shipped.id,channel:shipped.channel,market:shipped.market,digest:shipped.digest},expected,'DISPATCH_SCOPE');
  requireThat(shipped.factory===manifest.factory,409,'FACTORY_MISMATCH');
  verifyBinding(trust.factoryKey,'dispatch',shipped.proof,expected);
  const serials=manifest.devices.map(item=>item.serial);
  requireThat(serials.length>0&&new Set(serials).size===serials.length,409,'MANIFEST_DUPLICATE');
  const receivedBinding={id:manifest.id,channel:manifest.channel,digest,serials,dispatch:sha(dispatch)};
  match({id:received.id,channel:received.channel,digest:received.digest,serials:received.serials,
    dispatch:received.dispatch},receivedBinding,'RECEIVE_SCOPE');
  verifyBinding(trust.channelKey,'receive',received.proof,receivedBinding);
  integer(shipped.dispatchedAt,'DISPATCH_TIME');
  integer(received.receivedAt,'RECEIVE_TIME',shipped.dispatchedAt);
  for(const item of manifest.devices){
    requireThat(item.factory===manifest.factory&&item.market===manifest.market,409,'MANIFEST_SCOPE');
    integer(item.qualifiedAt,'QUALIFIED_AT',item.registeredAt,shipped.dispatchedAt);
  }
  return {manifest,received};
}

export function verifyActivation(archive,authority,trust) {
  fields(archive,['identity','registration','shipment','ownerKey','factoryKey','channelKey','certificates']);
  const identity=archive.identity;
  const {challenge,proof,at}=archive.registration;
  requireThat(challenge.purpose==='register'&&challenge.subject===identity.serial&&challenge.actor===identity.factory,
    409,'REGISTRATION_SCOPE');
  match(challenge.binding,{serial:identity.serial,model:identity.model,market:identity.market,
    publicKey:identity.publicKey,factory:identity.factory},'REGISTRATION_IDENTITY');
  verifyBinding(identity.publicKey,'registration',proof,challenge);
  integer(at,'REGISTRATION_TIME',challenge.issued,challenge.expires-1);
  requireThat(at===identity.registeredAt,409,'REGISTRATION_TIME');
  // Historical signers must be supplied independently, never learned solely from an archive.
  requireThat(trust.factoryKey===archive.factoryKey&&trust.channelKey===archive.channelKey&&
    trust.ownerKey===archive.ownerKey,403,'HISTORICAL_KEY_MISMATCH');
  const {manifest,received}=verifyShipment(archive.shipment,authority,trust);
  const shipped=manifest.devices.find(item=>item.serial===identity.serial);
  requireThat(shipped,409,'DEVICE_NOT_SHIPPED');
  for(const field of ['serial','model','market','publicKey','factory','registeredAt']){
    requireThat(shipped[field]===identity[field],409,'MANIFEST_IDENTITY');
  }
  const {activation,customerProof,deviceProof}=archive.certificates;
  const claim=verify(authority,'activation-certificate',activation);
  fields(claim,['id','serial','owner','channel','invitation','generation','market','batch','at',
    'challenge','ownerKey','deviceKey','customerProof','deviceProof']);
  requireThat(claim.ownerKey===trust.ownerKey&&claim.deviceKey===identity.publicKey&&
    claim.serial===identity.serial&&claim.channel===manifest.channel&&claim.market===identity.market&&
    claim.batch===manifest.id&&claim.generation===1,409,'ACTIVATION_IDENTITY');
  requireThat(claim.customerProof===sha(customerProof)&&claim.deviceProof===sha(deviceProof),
    409,'ACTIVATION_PROOF_DIGEST');
  const ownerChallenge=verify(trust.ownerKey,'owner-activation',customerProof);
  verifyBinding(identity.publicKey,'device-activation',deviceProof,ownerChallenge);
  requireThat(ownerChallenge.id===claim.challenge&&ownerChallenge.purpose==='activate'&&
    ownerChallenge.subject===claim.serial&&ownerChallenge.actor===claim.owner,409,'ACTIVATION_CHALLENGE');
  match(ownerChallenge.binding,{serial:claim.serial,owner:claim.owner,channel:claim.channel,
    invitation:claim.invitation,generation:claim.generation,market:claim.market,batch:claim.batch},'ACTIVATION_SCOPE');
  integer(claim.at,'ACTIVATION_TIME',Math.max(ownerChallenge.issued,received.receivedAt),ownerChallenge.expires-1);
  return {serial:claim.serial,owner:claim.owner,activation:claim.id,at:claim.at,
    status:'historically_verified'};
}

export function subjectHistory(ctx,actor,input) {
  fields(input,['serial']);
  auditor(actor);
  const item=device(ctx,input.serial);
  const events=subjectEvents(ctx,item.serial);
  const shipment=item.batch?subjectEvents(ctx,item.batch):[];
  return {serial:item.serial,events,shipment};
}

export function checkpoint(ctx,actor,input,at) {
  fields(input,[]);
  auditor(actor);
  const verified=chain(ctx);
  return sign(ctx.authority,'ledger-checkpoint',{...verified,createdAt:at,actor:actor.id});
}
