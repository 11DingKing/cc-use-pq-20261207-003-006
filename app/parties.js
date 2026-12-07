import { sign, verify } from '../identity/keys.js';
import { canonical, requireThat, sha } from '../identity/format.js';

export function registrationProof(key,challenge,identity,factory){
  requireThat(challenge.purpose==='register'&&challenge.subject===identity.serial&&
    challenge.actor===factory&&canonical(challenge.binding)===canonical({...identity,factory}),
    422,'LOCAL_REGISTRATION_SCOPE');
  return sign(key,'registration',challenge);
}

export function dispatchProof(key,batch){
  requireThat(batch.digest===sha(batch.manifest)&&batch.dispatchedAt===null,409,'LOCAL_MANIFEST_SCOPE');
  return sign(key,'dispatch',{id:batch.id,channel:batch.channel,market:batch.market,digest:batch.digest});
}

export function custodyProof(key,batch,serials,authority){
  const dispatch=verify(authority,'shipping-certificate',batch.dispatch);
  requireThat(dispatch.id===batch.id&&dispatch.digest===sha(batch.manifest)&&
    dispatch.channel===batch.channel&&dispatch.market===batch.market,403,'LOCAL_DISPATCH_SCOPE');
  const actual=[...serials].sort();
  requireThat(canonical(actual)===canonical(batch.manifest.devices.map(item=>item.serial)),
    409,'LOCAL_MANIFEST_MISMATCH');
  return sign(key,'receive',{id:batch.id,channel:batch.channel,digest:batch.digest,
    serials:actual,dispatch:sha(batch.dispatch)});
}

export function activationProof(key,challenge,role,expected){
  requireThat(['owner','device'].includes(role)&&challenge.purpose==='activate'&&
    challenge.subject===expected.serial&&challenge.actor===expected.owner&&
    canonical(challenge.binding)===canonical(expected),422,'LOCAL_ACTIVATION_SCOPE');
  return sign(key,role==='owner'?'owner-activation':'device-activation',challenge);
}

export function sessionProof(key,challenge,role,expected){
  requireThat(['owner','device'].includes(role)&&challenge.purpose==='session'&&
    challenge.subject===expected.serial&&challenge.actor===expected.owner&&
    canonical(challenge.binding)===canonical(expected),422,'LOCAL_SESSION_SCOPE');
  return sign(key,role==='owner'?'owner-session':'device-session',challenge);
}

// Recovery evidence statements. The release consent is signed by the original
// owner; the physical receipt and cleanup attestation are signed by the
// channel holding the recovered device.
export function recoveryReleaseProof(key,body){
  requireThat(body&&body.serial,422,'LOCAL_RECOVERY_RELEASE_SCOPE');
  return sign(key,'recovery-release',body);
}

export function recoveryReceiveProof(key,body){
  requireThat(body&&body.serial,422,'LOCAL_RECOVERY_RECEIVE_SCOPE');
  return sign(key,'recovery-receive',body);
}

export function recoveryCleanupProof(key,body){
  requireThat(body&&body.serial,422,'LOCAL_RECOVERY_CLEANUP_SCOPE');
  return sign(key,'recovery-clean',body);
}

export function checkActivation(certificate,authority,challenge){
  const body=verify(authority,'activation-certificate',certificate);
  for(const key of Object.keys(challenge.binding)){
    requireThat(body[key]===challenge.binding[key],403,'LOCAL_ACTIVATION_CERTIFICATE');
  }
  requireThat(body.challenge===challenge.id&&body.at>=challenge.issued&&body.at<challenge.expires,
    403,'LOCAL_ACTIVATION_CERTIFICATE');
  return body;
}

export function checkSession(certificate,authority,challenge,at){
  const body=verify(authority,'session-certificate',certificate);
  for(const key of Object.keys(challenge.binding)){
    requireThat(body[key]===challenge.binding[key],403,'LOCAL_SESSION_CERTIFICATE');
  }
  requireThat(body.challenge===challenge.id&&body.issued>=challenge.issued&&body.issued<challenge.expires&&
    body.issued<=at&&at<body.expires,410,'LOCAL_SESSION_EXPIRED');
  return body;
}
