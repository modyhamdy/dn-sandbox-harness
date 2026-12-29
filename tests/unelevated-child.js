/* بيتشغّل بمستخدم عادي (token محدود) عبر `runas /trustlevel:0x20000` — مش مرفوع.
   بيقيس الحاجات اللي بتفرق للمستخدم الحقيقي: هويته، الكتابة على ProgramData/HKCU،
   وهل Start-Process -Verb RunAs بيرفع ولا بيستنى prompt محدش هيوافق عليه.
   الاستخدام: node tests/unelevated-child.js <out-file> */
'use strict';
const fs=require('fs'),path=require('path'),{execSync,spawnSync}=require('child_process');
const out=process.argv[2];
const lines=[];
const add=s=>{lines.push(s);console.log(s)};
function sh(cmd){try{return execSync(cmd,{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim()}catch(e){return 'ERR '+(e.stderr||e.message||'').toString().trim().slice(0,200)}}
add('UNELEV whoami='+sh('whoami'));
add('UNELEV label='+sh('whoami /groups | findstr /C:"Mandatory Level"'));
try{const d=path.join(process.env.ProgramData,'dn-unelev');fs.mkdirSync(d,{recursive:true});fs.writeFileSync(path.join(d,'x.txt'),'x');add('UNELEV programdata_write=OK');fs.rmSync(d,{recursive:true,force:true})}catch(e){add('UNELEV programdata_write=FAIL '+String(e.message||e))}
try{const r=spawnSync('reg.exe',['add','HKCU\\Software\\dn-unelev','/v','v','/d','1','/f'],{encoding:'utf8'});if(r.status===0){add('UNELEV hkcu_write=OK');spawnSync('reg.exe',['delete','HKCU\\Software\\dn-unelev','/f'],{encoding:'utf8'})}else{add('UNELEV hkcu_write=FAIL '+(r.stderr||'').trim().slice(0,200))}}catch(e){add('UNELEV hkcu_write=FAIL '+String(e.message||e))}
const marker='C:\\Windows\\Temp\\dn-unelev-elev.txt';
try{fs.rmSync(marker,{force:true})}catch(e){}
const ps="Start-Process -FilePath cmd.exe -ArgumentList '/c','echo x> "+marker+"' -Verb RunAs -PassThru -Wait -WindowStyle Hidden | ForEach-Object { $_.ExitCode }";
const r=spawnSync('powershell.exe',['-NoProfile','-Command',ps],{encoding:'utf8',timeout:45000});
if(r.error&&r.error.code==='ETIMEDOUT'){add('UNELEV runas=TIMEOUT_45s (مستني موافقة على prompt)')}
else if(r.status===0){add('UNELEV runas_exit=0 (اترفع من غير سؤال)')}
else{add('UNELEV runas_failed exit='+r.status+' err='+String(r.stderr||'').trim().slice(0,220))}
add('UNELEV runas_marker='+fs.existsSync(marker));
if(out){try{fs.writeFileSync(out,lines.join('\n')+'\n')}catch(e){}}
process.exit(0);
