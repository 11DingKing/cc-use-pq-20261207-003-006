import { canonical, fields, identifier, randomId, requireThat, sha } from '../identity/format.js';
import { publicKey, sign, verify } from '../identity/keys.js';

export function transport(base,timeout=5000){
  const address=new URL(base);
  requireThat(address.protocol==='https:'||
    (address.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(address.hostname)),
    422,'TRANSPORT_REQUIRES_TLS');
  requireThat(!address.username&&!address.password&&!address.search&&!address.hash&&address.pathname==='/',422,'INVALID_TRANSPORT_URL');
  return async(path,payload)=>{
    const response=await fetch(new URL(path,address),{method:'POST',redirect:'error',
      headers:{'content-type':'application/json'},body:canonical(payload),
      signal:AbortSignal.timeout(timeout)});
    const raw=await response.json();
    if(!response.ok){
      const error=new Error(raw.error??'REQUEST_FAILED');
      error.status=response.status;
      error.code=raw.error;
      throw error;
    }
    return raw;
  };
}

export function client({send,id,key,authority}){
  identifier(id,'PERSON');
  publicKey(authority);
  async function plan(operation,payload,request=randomId()){
    identifier(operation,'OPERATION');
    identifier(request,'REQUEST');
    const immutable=JSON.parse(canonical(payload));
    const digest=sha(immutable);
    const intent={actor:id,operation,request,digest};
    const challenge=await send('/v1/challenge',sign(key,'challenge-intent',intent));
    requireThat(challenge.actor===id&&challenge.subject===id&&challenge.purpose==='command'&&
      canonical(challenge.binding)===canonical({operation,request,digest}),502,'CHALLENGE_REPLY_BINDING');
    const authorization=sign(key,'command',{challenge:challenge.id,...intent});
    return {operation,request,payload:immutable,authorization};
  }

  async function submit(input){
    const response=await send('/v1/command',input);
    const body=verify(authority,'command-result',response);
    fields(body,['operation','request','actor','digest','result','repeated','acceptedAt']);
    requireThat(body.operation===input.operation&&body.actor===id&&body.request===input.request&&
      body.digest===sha(input.payload),502,'COMMAND_RESULT_BINDING');
    return body;
  }

  async function run(operation,payload,request){
    return submit(await plan(operation,payload,request));
  }

  return {plan,submit,run};
}
