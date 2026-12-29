/* شروط #412 الستة (فرح، ٢٩/١٢/٢٠٢٦ ١٢:٤١) — النص بالحرف:
   1. DN_SANDBOX_ROOT fail-closed مقبول، والخمس مسارات تتسمى بالحرف في الـdiff، والفحص قبل أي كتابة
      بما فيها اللوج وrepair، صفر رجوع صامت.
   2. DN_REG_ROOT="-" إلغاء مش تحويل مقبول — بس حارس الإنتاج يتختار واحد بس («علامة أو بناء غير موقّع»
      مش مقبول): سمّوا اللي اخترتوه وليه، وبضابط سالب مقاس.
   3. البوابة تراقب مجلد ProgramData\DigitalNerve كله عددًا وهاشًا لكل ملف، مش lic-shadow.dat بس.
   4. إصلاحا سكربت القياس (vssadmin + الحكم قبل الدليل) يدخلوا في نفس الـdiff، وقاعدة «أمر native مش
      آخر سطر» تتكتب في السكربت.
   5. ضوابط سالبة في خطة القياس: مسار بره الجذر = exit 9 وصفر كتابة · DN_REG_ROOT="-" = هاش HKCU ثابت.
   6. حدود HKCU والآلية الجديدة «لسه مش مقاسة» تفضل مكتوبة كده، صفر وصف «صفر لمس» قبل القياس. */
/* العزل: منح موقّع قصير الأجل.
   المُصدِر: نفس جهة توقيع الرخصة (المفتاح الخاص اللي بيمضي أكواد الترخيص) — مفيش مفتاح جديد ولا سرّ
   جديد ولا ملف يلزم يتضاف. المفتاح العام الموجود أصلًا في الريبو: app/license-pub.pem.
   الفصل بين الغرضين (domain separation): الـpayload بيبدأ بـ'DN-SANDBOX-V1' فمستحيل ظرف ترخيص
   يتقدم كمنح عزل أو العكس.
   الصلاحية: exp في الـpayload، أقصى ١٥ دقيقة من الآن، ومرفوض بعدها. منح صالح للأبد = مفتاح عزل دائم
   في إيد أي حد يشوف اللوج. والـnonce بيطلع في اللوج عشان تشغيلة ماتتكررش بصمت.
   الـpayload = 'DN-SANDBOX-V1' + "\n" + root + "\n" + exeSha256 + "\n" + exp + "\n" + nonce */
const fs=require('fs'),path=require('path'),crypto=require('crypto');
const DOMAIN='DN-SANDBOX-V1';
let ACTIVE=false;
const MAX_AHEAD_MS=15*60*1000;
/* مسار «حقيقي» بقدر المستطاع: realpath لأطول جد موجود + الباقي ملزوق.
   بيقفل junction/symlink جوّه الجذر (شرط د) — اللي بيتقارن هو المسار اللي على القرص فعلًا. */
function realish(p){
  let cur=path.resolve(String(p||''));const tail=[];
  for(let i=0;i<64;i++){
    try{const f=fs.realpathSync.native||fs.realpathSync;return path.join(f(cur),...tail)}catch(e){}
    const up=path.dirname(cur);if(up===cur)break;tail.unshift(path.basename(cur));cur=up;
  }
  return path.resolve(String(p||''));
}
function open({exePath}){
  const raw=String(process.env.DN_SANDBOX_ROOT||'').trim();
  if(!raw)return null;                     /* مفيش منح = السلوك الافتراضي بالحرف، صفر تغيير */
  const root=realish(raw);
  /* (٥) الصيغة الموقّعة = lowercase(resolve(root)) — **نفس الصيغة على السيرفر بالحرف** (تصميم المصادقة).
     realish() بتفضل للمقارنة والاحتواء بس، مش للتوقيع. */
  const rootKey=process.platform==='win32'?path.resolve(raw).toLowerCase():path.resolve(raw);
  const sig=String(process.env.DN_SANDBOX_SIG||'').trim();
  const exp=Number(process.env.DN_SANDBOX_EXP||0);
  const nonce=String(process.env.DN_SANDBOX_NONCE||'').trim();
  const refuse=m=>{try{console.error('DN_SANDBOX: '+m)}catch(e){};process.exit(9)};
  if(!sig||!exp||!nonce)refuse('منح ناقص (توقيع/انتهاء/nonce) — البرنامج مش هيشتغل');
  const left=exp-Date.now();
  if(!(left>0))refuse('المنح منتهي');
  if(left>MAX_AHEAD_MS)refuse('المنح أطول من ١٥ دقيقة — مرفوض');
  let exeHash='';try{exeHash=crypto.createHash('sha256').update(fs.readFileSync(exePath)).digest('hex')}catch(e){refuse('مش قادر أقرا الـexe')}
  let ok=false;
  try{const pub=crypto.createPublicKey(fs.readFileSync(path.join(__dirname,'license-pub.pem')));
    ok=crypto.verify(null,Buffer.from(DOMAIN+'\n'+rootKey+'\n'+exeHash+'\n'+exp+'\n'+nonce),pub,Buffer.from(sig,'base64'))}catch(e){ok=false}
  if(!ok)refuse('توقيع المنح غلط أو المفتاح العام مش موجود');
  /* (أ) الـnonce: يتفحص قبل ويتستهلك هنا في open() — يعني **قبل** فحص المسارات في main.js.
     فشل فحص المسارات بعد كده بيحرق المنح، وده fail-closed مقصود: منح بيرجع exit 9 مايتعادش استخدامه.
     لو مش قادر أسجّل الاستهلاك = refuse (مش بلع صامت)، وإلا نفس المنح يشتغل مرتين. */
  /* منع إعادة التشغيل: سجل إصدار السيرفر بيمنع إصدار **نفس الـnonce مرتين**، لكنه **مابيمنعش إعادة
     تشغيل نفس المنح الصادر مرتين** لحد انتهاء الـ١٥ دقيقة. الحارس الوحيد على إعادة التشغيل هو استهلاك
     محلي **إجباري**: لو مش قادر أسجّل الاستهلاك، البرنامج يرفض (exit 9) — مش يكمل. */
  let used=[];try{const u=JSON.parse(fs.readFileSync(path.join(root,'sandbox-used.json'),'utf8'))||{};used=Array.isArray(u.nonces)?u.nonces:(u.nonce?[u.nonce]:[])}catch(e){}
  if(used.includes(nonce))refuse('الـnonce مستخدم قبل كده في نفس الجذر — إعادة تشغيل نفس المنح مرفوضة');
  try{fs.mkdirSync(root,{recursive:true})}catch(e){refuse('جذر العزل مش موجود ومش قادر أعمله: '+root+' — '+String(e&&e.message||e))}
  try{fs.writeFileSync(path.join(root,'sandbox-used.json'),JSON.stringify({nonces:[...used,nonce].slice(-64),ts:Date.now()}))}
  catch(e){refuse('مش قادر أسجّل استهلاك المنح في الجذر — fail-closed: '+String(e&&e.message||e))}
  /* (شرط أ) الإلغاء بيتفعّل من open() الناجح نفسه — والحالة دي هي اللي shadow.js بيسألها، مش متغير بيئة */
  ACTIVE=true;
  process.env.DN_REG_ROOT='-';
  return {root,nonce,exp,env:{
    ProgramData:path.join(root,'ProgramData'),
    LOCALAPPDATA:path.join(root,'LocalAppData'),
    APPDATA:path.join(root,'AppData'),
    TEMP:path.join(root,'Temp'),
    DN_DATA_DIR:path.join(root,'ProgramData','DigitalNerve','data'),
    DN_REPAIR_CACHE:path.join(root,'ProgramData','DigitalNerve','repair')
  }};
}
/* الفحص قبل أي كتابة: كل مسار (بعد realpath) لازم يبقى تحت الجذر، وإلا exit 9. */
function verify(root,paths,tag){
  const b=realish(root);
  const bad=paths.filter(p=>{try{const r=realish(p);return !(r===b||r.startsWith(b+path.sep))}catch(e){return true}});
  if(bad.length){try{console.error('DN_SANDBOX: مسار بره الجذر ['+String(tag||'paths')+'] — '+bad.join(' | '))}catch(e){};process.exit(9)}
}
module.exports={open,verify,realish,active:()=>ACTIVE};
