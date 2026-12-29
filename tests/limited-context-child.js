/* بيتشغّل بمستخدم محلي عادي عبر schtasks /RL LIMITED — سياق غير مرفوع حقيقي.
   بيقيس: مستوى الصلاحية · الكتابة على ProgramData · هل RunAs بيرفع بلا سؤال ولا بيستنى موافقة · وقيمة DN_DATA_DIR.
   بيكتب الناتج في C:\\ProgramData\\dn-probe\\out.txt. */
'use strict';
const fs=require('fs'),{execSync,spawnSync}=require('child_process');
const DIR='C:\\ProgramData\\dn-probe';
const OUT=DIR+'\\out.txt';
const L=[];
const add=s=>{L.push(s);console.log(s)};
function sh(c){try{return execSync(c,{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim()}catch(e){return 'ERR '+String(e.stderr||e.message||'').slice(0,150)}}
add('LIM whoami='+sh('whoami'));
add('LIM level='+sh('whoami /groups | findstr /C:"Mandatory Level"'));
add('LIM env_DN_DATA_DIR='+(process.env.DN_DATA_DIR||'<empty>'));
try{fs.writeFileSync(DIR+'\\probe.txt','x');add('LIM programdata_write=OK');fs.rmSync(DIR+'\\probe.txt',{force:true})}catch(e){add('LIM programdata_write=FAIL '+String(e.message||e))}
try{sh('reg add HKCU\\Software\\dn-probe /v v /d 1 /f');add('LIM hkcu_write=OK');sh('reg delete HKCU\\Software\\dn-probe /f')}catch(e){add('LIM hkcu_write=FAIL')}
const marker=DIR+'\\elev.txt';
try{fs.rmSync(marker,{force:true})}catch(e){}
const ps="Start-Process -FilePath cmd.exe -ArgumentList '/c','echo x> "+marker+"' -Verb RunAs -PassThru -Wait -WindowStyle Hidden | ForEach-Object { $_.ExitCode }";
const r=spawnSync('powershell.exe',['-NoProfile','-Command',ps],{encoding:'utf8',timeout:30000});
if(r.error&&r.error.code==='ETIMEDOUT')add('LIM runas=TIMEOUT_30s (مستني موافقة على prompt)');
else if(r.status===0)add('LIM runas_exit=0 (اترفع من غير سؤال)');
else add('LIM runas_failed exit='+r.status+' err='+String(r.stderr||'').trim().slice(0,200));
add('LIM runas_marker='+fs.existsSync(marker));
try{fs.writeFileSync(OUT,L.join('\n')+'\n')}catch(e){}
process.exit(0);
