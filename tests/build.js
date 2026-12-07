import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

function scan(path){
  for(const entry of readdirSync(path,{withFileTypes:true})){
    const item=join(path,entry.name);
    if(entry.isDirectory()){
      scan(item);
    }else if(entry.name.endsWith('.js')){
      const result=spawnSync(process.execPath,['--check',item],{stdio:'inherit'});
      if(result.status!==0) process.exit(result.status??1);
    }
  }
}
for(const dir of ['identity','custody','ownership','access','recovery','evidence','app','tests']){
  scan(dir);
}
