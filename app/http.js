import http from 'node:http';
import { DomainError, requireThat } from '../identity/format.js';

const maximumBody=512*1024;

async function body(request) {
  requireThat(request.headers['content-type']?.split(';')[0].trim()==='application/json',
    415,'JSON_REQUIRED');
  const advertised=request.headers['content-length'];
  if(advertised!==undefined){
    requireThat(/^\d+$/u.test(advertised)&&Number(advertised)<=maximumBody,413,'PAYLOAD_TOO_LARGE');
  }
  let size=0;
  const parts=[];
  for await(const part of request){
    size+=part.length;
    requireThat(size<=maximumBody,413,'PAYLOAD_TOO_LARGE');
    parts.push(part);
  }
  try{
    const decoded=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts));
    return JSON.parse(decoded);
  }catch{
    throw new DomainError(400,'MALFORMED_JSON');
  }
}

function reply(response,status,value){
  const encoded=JSON.stringify(value);
  response.writeHead(status,{'content-type':'application/json; charset=utf-8',
    'content-length':Buffer.byteLength(encoded),'cache-control':'no-store',
    'x-content-type-options':'nosniff'});
  response.end(encoded);
}

export function server(app){
  const listener=http.createServer({requestTimeout:10000,headersTimeout:5000},async(request,response)=>{
    try{
      if(request.method==='GET'&&request.url==='/health'){
        reply(response,200,{status:'ok'});
        return;
      }
      requireThat(request.method==='POST'&&['/v1/challenge','/v1/command'].includes(request.url),
        404,'ROUTE_UNKNOWN');
      const input=await body(request);
      const result=request.url==='/v1/challenge'?app.begin(input):app.execute(input);
      reply(response,200,result);
    }catch(error){
      if(response.destroyed) return;
      if(error instanceof DomainError){
        reply(response,error.status,{error:error.code});
      }else{
        console.error('harbor request failed:', error);
        reply(response,500,{error:'INTERNAL_ERROR'});
      }
    }
  });
  listener.maxRequestsPerSocket=100;
  listener.maxConnections=128;
  return listener;
}

export async function listen(listener,port=0){
  await new Promise((resolve,reject)=>{
    const failed=error=>reject(error);
    listener.once('error',failed);
    listener.listen(port,'127.0.0.1',()=>{
      listener.off('error',failed);
      resolve();
    });
  });
  return 'http://127.0.0.1:'+listener.address().port;
}

export async function stop(listener){
  await new Promise((resolve,reject)=>listener.close(error=>error?reject(error):resolve()));
}
