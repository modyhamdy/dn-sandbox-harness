/* الطفل اللي بيتشغّل عبر حدود UAC. بيقول بالحرف: شاف DN_DATA_DIR من البيئة ولا لأ،
   وشاف --data-dir من سطر الأوامر ولا لأ، وفي أي مستوى صلاحية اشتغل.
   الاستخدام: node tests/uac-env-child.js <out-file> [--data-dir=<path>] */
'use strict';
const fs=require('fs'),{execSync}=require('child_process');
const out=process.argv[2];
const arg=process.argv.find(a=>a.startsWith('--data-dir='));
let level='?';try{level=execSync('whoami /groups | findstr /C:"Mandatory Level"',{encoding:'utf8'}).trim()}catch(e){level='ERR '+String(e.message||e).slice(0,120)}
const lines=[
 'CHILD env_DN_DATA_DIR='+(process.env.DN_DATA_DIR||'<empty>'),
 'CHILD argv_data_dir='+(arg?arg.slice('--data-dir='.length):'<none>'),
 'CHILD level='+level
];
if(out){try{fs.writeFileSync(out,lines.join('\n')+'\n')}catch(e){}}
console.log(lines.join('\n'));
process.exit(0);
