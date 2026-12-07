import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { harbor } from '../app/service.js';
import { listen, server, stop } from '../app/http.js';
import { client, transport } from '../app/client.js';
import { keypair } from '../identity/keys.js';
import { randomSecret, sha } from '../identity/format.js';
import { registrationProof, dispatchProof, custodyProof, activationProof, sessionProof } from '../app/parties.js';

export async function fixture(t={}){
  const directory=mkdtempSync(join(tmpdir(),'harbor-test-'));
  const authority=keypair();
  const keys=Object.fromEntries(['admin','factory','factory2','quality','channel','channel2','owner','owner2','support','auditor'].map(id=>[id,keypair()]));
  let current=Date.UTC(2026,11,7);
  const config={location:join(directory,'harbor.sqlite'),authority:authority.privateKey,auditKey:randomSecret(),
    admin:{id:'admin',publicKey:keys.admin.publicKey},clock:()=>current};
  let app,listener,send;
  const clients={};
  async function open(){
    app=harbor(config);
    listener=server(app);
    send=transport(await listen(listener));
    for(const [id,key] of Object.entries(keys)){
      clients[id]=client({id,key:key.privateKey,authority:authority.publicKey,send});
    }
  }
  async function close(){
    if(listener){
      await stop(listener);
      listener=null;
    }
    if(app){
      app.close();
      app=null;
    }
  }
  await open();
  const result={authority,keys,clients,config,directory,
    time:()=>current,
    tick:duration=>(current+=duration),
    send:(...args)=>send(...args),
    reopen:async()=>{await close(); await open();},
    close,
    cleanup:async()=>{await close();rmSync(directory,{recursive:true,force:true});}
  };
  if(t.after) t.after(result.cleanup);
  for(const [id,key] of Object.entries(keys)){
    if(id==='admin') continue;
    const roles={factory2:'factory',channel2:'channel',owner2:'owner'};
    const row={id,role:roles[id]??id,publicKey:key.publicKey};
    if(row.role==='channel') row.region=id==='channel'?'EU':'NA';
    await call(result,'admin','person-enroll',row);
  }
  return result;
}

export async function call(f,actor,operation,payload={},request){
  return (await f.clients[actor].run(operation,payload,request)).result;
}

export async function unit(f,serial='power01',market='EU',factory='factory'){
  const key=keypair();
  const identity={serial,model:'balance16',market,publicKey:key.publicKey};
  const challenge=await call(f,factory,'device-prepare',identity);
  const proof=registrationProof(key.privateKey,challenge,identity,factory);
  const payload={challenge:challenge.id,identity,proof};
  const registered=await call(f,factory,'device-register',payload);
  assert.equal(registered.state,'pending');
  const device=await call(f,'quality','device-approve',{serial,inspection:'inspection-ok'});
  assert.equal(device.state,'qualified');
  return {key,identity,challenge,payload,device};
}

export async function shipping(f,units,id='box01',channel='channel',factory='factory'){
  const serials=units.map(item=>item.identity.serial).sort();
  const market=units[0].identity.market;
  const loaded=await call(f,factory,'batch-create',{id,market,channel,serials});
  const dispatch=await call(f,factory,'batch-dispatch',{id,proof:dispatchProof(f.keys[factory].privateKey,loaded)});
  const proof=custodyProof(f.keys[channel].privateKey,dispatch,serials,f.authority.publicKey);
  const receipt=await call(f,channel,'batch-receive',{id,serials,proof});
  return {loaded,dispatch,receipt,proof};
}

export async function invitation(f,unit,owner='owner',channel='channel',validFor=60000){
  const secret=randomSecret();
  const row=await call(f,channel,'invitation-create',{serial:unit.identity.serial,owner,
    secretDigest:sha(secret),validFor});
  return {row,secret};
}

export async function activationPlan(f,unit,invite,owner='owner'){
  const input={invitation:invite.row.id,secret:invite.secret};
  const challenge=await call(f,owner,'activation-prepare',input);
  const expected={serial:unit.identity.serial,owner,channel:invite.row.channel,invitation:invite.row.id,
    generation:1,market:unit.identity.market,batch:challenge.binding.batch};
  const customerProof=activationProof(f.keys[owner].privateKey,challenge,'owner',expected);
  const deviceProof=activationProof(unit.key.privateKey,challenge,'device',expected);
  return {...input,challenge:challenge.id,customerProof,deviceProof};
}

export async function activated(f,serial='power01',owner='owner'){
  const item=await unit(f,serial);
  const shipment=await shipping(f,[item],'batch_'+serial);
  const invite=await invitation(f,item,owner);
  const payload=await activationPlan(f,item,invite,owner);
  const activation=await call(f,owner,'activation-complete',payload);
  assert.equal(activation.device.state,'active');
  return {item,shipment,invite,payload,activation};
}

export async function sessionPlan(f,active,scope='registration',owner='owner'){
  const {item,activation}=active;
  const request={serial:item.identity.serial,scope};
  const challenge=await call(f,owner,'session-prepare',request);
  const expected={...request,owner,generation:challenge.binding.generation,
    activation:activation.certificate.body.id};
  const ownerProof=sessionProof(f.keys[owner].privateKey,challenge,'owner',expected);
  const deviceProof=sessionProof(item.key.privateKey,challenge,'device',expected);
  return {...request,challenge:challenge.id,ownerProof,deviceProof};
}

export async function login(f,active,scope='registration',owner='owner'){
  return call(f,owner,'session-establish',await sessionPlan(f,active,scope,owner));
}

export async function reject(action,code,status){
  await assert.rejects(action,error=>error.code===code&&(status===undefined||error.status===status));
}
