import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { harbor } from './service.js';
import { listen, server, stop } from './http.js';
import { loadPrivate } from '../identity/keys.js';
import { integer, requireThat } from '../identity/format.js';

function environment(name){
  const value=process.env[name];
  requireThat(typeof value==='string'&&value.length>0,500,'MISSING_'+name);
  return value;
}

async function start(){
  const authority=loadPrivate(readFileSync(environment('HARBOR_AUTHORITY_KEY_FILE'),'utf8'));
  const admin=JSON.parse(readFileSync(environment('HARBOR_ADMIN_FILE'),'utf8'));
  const app=harbor({location:resolve(process.env.HARBOR_DB??'harbor.sqlite'),authority,
    auditKey:environment('HARBOR_AUDIT_KEY'),admin});
  const listener=server(app);
  try {
    const port=integer(Number(process.env.HARBOR_PORT??8080),'PORT',1,65535);
    const url=await listen(listener,port);
    process.stdout.write('Harbor identity service: '+url+'\n');
  } catch(error) {
    app.close();
    throw error;
  }
  let stopping=false;
  async function shutdown(){
    if(stopping) return;
    stopping=true;
    try{
      await stop(listener);
      app.close();
    }catch{
      process.exitCode=1;
    }
  }
  process.on('SIGTERM',shutdown);
  process.on('SIGINT',shutdown);
}

start().catch(error=>{
  process.stderr.write('Harbor startup failed: '+(error.code??error.message)+'\n');
  process.exitCode=1;
});
