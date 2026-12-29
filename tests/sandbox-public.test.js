/* اختبار عام لـapp/sandbox.js — الدليل السلوكي، مش node --check.
   المفتاح الخاص الحقيقي مش في الريبو ده، فالاختبار بيعمل نسخة مؤقتة من sandbox.js جانبها زوج مفاتيح
   ed25519 مولّد وقت التشغيل (نفس نوع مفتاح الرخصة: ed25519). يعني كل الحالات بتتقاس على نفس الكود بالحرف.
   كل حالة في عملية منفصلة، لأن open() بينتهي بـ process.exit(9) عند الرفض. */
'use strict';
const fs=require('fs'),path=require('path'),os=require('os'),crypto=require('crypto'),{spawnSync}=require('child_process');
const DOMAIN='DN-SANDBOX-V1';
let pass=0,fail=0;
const rec=(n,ok,d)=>{ok?pass++:fail++;console.log((ok?'PASS ':'FAIL ')+n+' :: '+d)};
const note=(n,d)=>console.log('MEASURED '+n+' :: '+d);

const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'sbxpub-'));
const dir=path.join(tmp,'app');
fs.mkdirSync(dir,{recursive:true});
fs.copyFileSync(path.join(__dirname,'..','app','sandbox.js'),path.join(dir,'sandbox.js'));
const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
fs.writeFileSync(path.join(dir,'license-pub.pem'),publicKey.export({type:'spki',format:'pem'}));
const otherKeys=crypto.generateKeyPairSync('ed25519');
const exe=path.join(tmp,'fake.exe');
fs.writeFileSync(exe,'this stands in for the program binary; the grant binds to its sha256');
const exeHash=crypto.createHash('sha256').update(fs.readFileSync(exe)).digest('hex');

const root=path.join(tmp,'sandboxroot');
const rootKey=process.platform==='win32'?path.resolve(root).toLowerCase():path.resolve(root);
const sigFor=(rk,exp,nonce,key)=>crypto.sign(null,Buffer.from(DOMAIN+'\n'+rk+'\n'+exeHash+'\n'+exp+'\n'+nonce),key||privateKey).toString('base64');
function run(env){
  const code=`const s=require(${JSON.stringify(path.join(dir,'sandbox.js'))});`+
    `const g=s.open({exePath:${JSON.stringify(exe)}});`+
    `console.log(JSON.stringify({root:g?g.root:null,env:g?g.env:null,active:s.active(),regRoot:process.env.DN_REG_ROOT||''}))`;
  const r=spawnSync(process.execPath,['-e',code],{env:{...process.env,...env},encoding:'utf8'});
  return {code:r.status,out:(r.stdout||'').trim(),err:(r.stderr||'').trim()};
}
const cleanEnv={DN_SANDBOX_ROOT:'',DN_SANDBOX_SIG:'',DN_SANDBOX_EXP:'',DN_SANDBOX_NONCE:'',DN_REG_ROOT:''};
const base=()=>({...cleanEnv});
const now=Date.now();
const nonce=()=>crypto.randomBytes(8).toString('hex');

{const r=run(base());const j=r.out?JSON.parse(r.out):{};rec('no-grant',r.code===0&&j.root===null&&j.active===false,`exit=${r.code} active=${j.active} regRoot=${JSON.stringify(j.regRoot)}`)}
{const n=nonce(),e=now+60000;const r=run({...base(),DN_SANDBOX_ROOT:root,DN_SANDBOX_EXP:String(e),DN_SANDBOX_NONCE:n});
 rec('missing-signature',r.code===9,`exit=${r.code} err=${r.err.slice(0,90)}`)}
{const n=nonce(),e=now+60000;const r=run({...base(),DN_SANDBOX_ROOT:root,DN_SANDBOX_SIG:sigFor(rootKey,e,n,otherKeys.privateKey),DN_SANDBOX_EXP:String(e),DN_SANDBOX_NONCE:n});
 rec('forged-signature',r.code===9,`exit=${r.code} err=${r.err.slice(0,90)}`)}
{const n=nonce(),e=now-1000;const r=run({...base(),DN_SANDBOX_ROOT:root,DN_SANDBOX_SIG:sigFor(rootKey,e,n),DN_SANDBOX_EXP:String(e),DN_SANDBOX_NONCE:n});
 rec('expired',r.code===9,`exit=${r.code} err=${r.err.slice(0,90)}`)}
{const n=nonce(),e=now+20*60000;const r=run({...base(),DN_SANDBOX_ROOT:root,DN_SANDBOX_SIG:sigFor(rootKey,e,n),DN_SANDBOX_EXP:String(e),DN_SANDBOX_NONCE:n});
 rec('too-long',r.code===9,`exit=${r.code} err=${r.err.slice(0,90)}`)}

let okNonce=nonce(),okExp=now+60000;
{const r=run({...base(),DN_SANDBOX_ROOT:root,DN_SANDBOX_SIG:sigFor(rootKey,okExp,okNonce),DN_SANDBOX_EXP:String(okExp),DN_SANDBOX_NONCE:okNonce});
 const j=r.out?JSON.parse(r.out):{};
 rec('valid-grant',r.code===0&&j.active===true&&j.regRoot==='-',`exit=${r.code} active=${j.active} regRoot=${JSON.stringify(j.regRoot)}`);
 const norm=p=>{try{return (fs.realpathSync.native||fs.realpathSync)(p)}catch(e){return p}};
 const envPd=j.env&&j.env.ProgramData;
 rec('valid-grant-env',!!envPd&&path.resolve(norm(envPd))===path.join(path.resolve(norm(root)),'ProgramData'),`env.ProgramData=${envPd} normalised_root=${norm(root)}`);
 rec('consumption-written',fs.existsSync(path.join(root,'sandbox-used.json')),`sandbox-used.json=${fs.existsSync(path.join(root,'sandbox-used.json'))}`)}

{const r=run({...base(),DN_SANDBOX_ROOT:root,DN_SANDBOX_SIG:sigFor(rootKey,okExp,okNonce),DN_SANDBOX_EXP:String(okExp),DN_SANDBOX_NONCE:okNonce});
 rec('replay-blocked',r.code===9,`exit=${r.code} err=${r.err.slice(0,90)}`)}

{try{fs.rmSync(path.join(root,'sandbox-used.json'),{force:true})}catch(e){}
 const r=run({...base(),DN_SANDBOX_ROOT:root,DN_SANDBOX_SIG:sigFor(rootKey,okExp,okNonce),DN_SANDBOX_EXP:String(okExp),DN_SANDBOX_NONCE:okNonce});
 note('reuse-after-file-deleted',`exit=${r.code} => ${r.code===0?'ACCEPTED (الملف المحلي طبقة إضافية بس — المرجع لازم يبقى استهلاك على السيرفر)':'REJECTED'}`)}

{const n=nonce(),e=now+60000;const raw=process.platform==='win32'?(root.toUpperCase()+path.sep):(root+path.sep);
 const r=run({...base(),DN_SANDBOX_ROOT:raw,DN_SANDBOX_SIG:sigFor(rootKey,e,n),DN_SANDBOX_EXP:String(e),DN_SANDBOX_NONCE:n});
 rec('rootkey-normalised',r.code===0,`raw=${raw} exit=${r.code} err=${r.err.slice(0,70)}`);
 const resolved=process.platform==='win32'?path.resolve(raw).toLowerCase():path.resolve(raw);
 const normRoot=process.platform==='win32'?path.resolve((fs.realpathSync.native||fs.realpathSync)(root)).toLowerCase():path.resolve(root);
 note('rootkey-8.3-shortname',`signed_key=${rootKey} resolve_raw_key=${resolved} realpath_key=${normRoot} same=${resolved===normRoot}`)}

{const inside=path.join(root,'ProgramData','DigitalNerve');
 const code=`const s=require(${JSON.stringify(path.join(dir,'sandbox.js'))});s.verify(${JSON.stringify(root)},[${JSON.stringify(inside)}],'t');console.log('INSIDE-OK')`;
 const r=spawnSync(process.execPath,['-e',code],{encoding:'utf8'});
 rec('verify-inside',r.status===0&&/INSIDE-OK/.test(r.stdout||''),`exit=${r.status}`)}
{const outside=path.join(tmp,'elsewhere','x');
 const code=`const s=require(${JSON.stringify(path.join(dir,'sandbox.js'))});s.verify(${JSON.stringify(root)},[${JSON.stringify(outside)}],'t');console.log('SHOULD-NOT-PRINT')`;
 const r=spawnSync(process.execPath,['-e',code],{encoding:'utf8'});
 rec('verify-outside-exit9',r.status===9,`exit=${r.status} err=${(r.stderr||'').slice(0,70)}`)}

if(process.platform==='win32'){
  const link=path.join(root,'escape');const target=path.join(tmp,'outside-target');
  fs.mkdirSync(target,{recursive:true});
  let made=false;try{fs.symlinkSync(target,link,'junction');made=true}catch(e){}
  if(made){
    const through=path.join(link,'payload.txt');
    const code=`const s=require(${JSON.stringify(path.join(dir,'sandbox.js'))});s.verify(${JSON.stringify(root)},[${JSON.stringify(through)}],'junction');console.log('SHOULD-NOT-PRINT')`;
    const r=spawnSync(process.execPath,['-e',code],{encoding:'utf8'});
    rec('junction-escape-exit9',r.status===9,`exit=${r.status} err=${(r.stderr||'').slice(0,70)}`);
  } else note('junction-escape','could not create a junction on this runner');
} else note('junction-escape','skipped: not Windows');

console.log('---');
console.log(`RESULT ${pass} PASS / ${fail} FAIL  (${process.platform}, node ${process.version})`);
process.exit(fail?1:0);
