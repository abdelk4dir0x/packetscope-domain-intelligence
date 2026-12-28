import { readdirSync } from 'node:fs';import { spawnSync } from 'node:child_process';
for(const dir of ['src','test','tools'])for(const f of readdirSync(dir).filter(x=>x.endsWith('.js'))){const r=spawnSync(process.execPath,['--check',`${dir}/${f}`],{stdio:'inherit'});if(r.status)process.exit(r.status);}
console.log('syntax check passed');
