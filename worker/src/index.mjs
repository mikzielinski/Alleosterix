import {randomHex,sha256,hmac,code6,equal,adminIdentity} from './security.mjs';
import {socialImage,qrImage} from './social.mjs';
import {emailCode} from './mail.mjs';
import {page,publicPage,clientJS,publicJS,adminJS,adminPage,portalPage} from './ui.mjs';

const TEN=600, HOUR=3600, VERSION='publication-v2';
const CONSENT='Wyrażam zgodę na publiczne udostępnienie mojego imienia i nazwiska, tytułu szkolenia, dat szkolenia, przypisanych umiejętności, numeru i obrazu certyfikatu oraz plików PDF/PNG w serwisie Alleosterix. Wiem, że każdy posiadający link może je pobrać. Zgodę mogę wycofać w panelu; wycofanie nie usuwa już pobranych kopii ani wcześniejszych podglądów. / I consent to public disclosure of my name, training title and dates, associated skills, credential number, image and PDF/PNG files in Alleosterix. Anyone with the link may download them. I may withdraw consent; withdrawal does not erase previously downloaded copies or cached previews.';
const now=()=>Math.floor(Date.now()/1000);
const validId=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,80}$/.test(s);
const validEmail=s=>typeof s==='string'&&s.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const cleanEmail=s=>String(s||'').trim().toLowerCase();
const esc=s=>String(s??'').replace(/[&<>"']/g,x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]));
const ASSET_NAMES=['pl.pdf','pl.png','en.pdf','en.png'];
const SESSION='__Host-alx_session';
const safeHeaders={'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",'Cache-Control':'no-store'};
const reply=(body,status=200,extra={})=>new Response(JSON.stringify(body),{status,headers:{...safeHeaders,'Content-Type':'application/json; charset=utf-8',...extra}});
const html=(s,status=200)=>new Response(s,{status,headers:{...safeHeaders,'Content-Type':'text/html; charset=utf-8'}});
const js=s=>new Response(s,{headers:{...safeHeaders,'Content-Type':'text/javascript; charset=utf-8'}});
const fail=(msg,status=400)=>reply({error:msg},status);
const query=(env,sql,...params)=>env.DB.prepare(sql).bind(...params);
const read=(env,sql,...params)=>query(env,sql,...params).first();
const run=(env,sql,...params)=>query(env,sql,...params).run();
const all=async(env,sql,...params)=>(await query(env,sql,...params).all()).results;
export function parseSkills(raw){
 if(raw==null||raw==='')return [];
 if(typeof raw!=='string'||raw.length>1200)throw Error('Invalid skills');
 const result=[],seen=new Set();
 for(const v of raw.split(/[;\r\n]+/).map(x=>x.trim()).filter(Boolean)){
  if(v.length>80||/[\x00-\x1f\x7f]/.test(v))throw Error('Invalid skill');
  const key=v.toLowerCase();if(!seen.has(key)){seen.add(key);result.push(v)}
 }
 if(result.length>15)throw Error('Max 15 skills');
 return result;
}
const docHash=async(r)=>sha256(JSON.stringify([r.id,r.recipient,r.title_pl,r.title_en,r.hours,r.start,r.end,r.issued,JSON.parse(r.assets),JSON.parse(r.skills)]));
const cookie=(value='',max=HOUR)=>SESSION+'='+value+'; Path=/; Max-Age='+max+'; HttpOnly; Secure; SameSite=Strict';
const getCookie=r=>r.headers.get('Cookie')?.split(';').map(s=>s.trim()).find(s=>s.startsWith(SESSION+'='))?.slice(SESSION.length+1)||'';
const cookieHash=async r=>{const t=getCookie(r);return /^[a-f0-9]{64}$/.test(t)?sha256(t):null};
async function session(request,env){
 const hash=await cookieHash(request);if(!hash)return null;
 return read(env,'SELECT s.hash AS session_hash,c.* FROM sessions s JOIN credentials c ON c.id=s.credential_id WHERE s.hash=? AND s.expires>? AND c.status=?',hash,now(),'issued');
}
async function limit(env,key,max,seconds){
 const t=now(),bucket=Math.floor(t/seconds),k=await hmac(env.OTP_HMAC_KEY,key+':'+bucket);
 const row=await query(env,'INSERT INTO limits(key,count,expires) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=count+1 RETURNING count',k,(bucket+1)*seconds).first();
 return row?.count<=max;
}
async function allowedRequest(env,request,identity,kind){
 const ip=request.headers.get('CF-Connecting-IP')||'unknown';
 return (await limit(env,kind+':ip:'+ip,15,600))&&(await limit(env,kind+':identity:'+identity,3,600));
}
async function challenge(env,r,purpose,sessionHash=null){
 const id=randomHex(24),code=code6(),digest=await hmac(env.OTP_HMAC_KEY,id+':'+code),hash=purpose==='publish'?await docHash(r):null;
 if(purpose==='publish'){
  // Claim the send atomically: a double click, retry or second tab in the same session
  // must reuse the recent challenge rather than send a second code.
  const t=now(),recent=t+TEN-60;
  const match='credential_id=? AND purpose=? AND session_hash=? AND consent_version=? AND document_hash=? AND consumed=0 AND expires>?';
  const params=[r.id,purpose,sessionHash,VERSION,hash,recent];
  const claim=await run(env,'INSERT INTO otp(id,credential_id,purpose,digest,session_hash,consent_version,document_hash,expires) SELECT ?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM otp WHERE '+match+')',id,r.id,purpose,digest,sessionHash,VERSION,hash,t+TEN,...params);
  if(claim.meta.changes!==1){
   const existing=await read(env,'SELECT id FROM otp WHERE '+match+' ORDER BY expires DESC LIMIT 1',...params);
   if(existing)return existing.id;
   throw Error('Consent challenge changed; try again');
  }
 }else{
  await run(env,'INSERT INTO otp(id,credential_id,purpose,digest,session_hash,consent_version,document_hash,expires) VALUES(?,?,?,?,?,?,?,?)',id,r.id,purpose,digest,sessionHash,null,hash,now()+TEN);
 }
 try{await emailCode(env,r.email,code,purpose)}catch{await run(env,'UPDATE otp SET consumed=1 WHERE id=?',id);throw Error('Mail service unavailable')}
 if(purpose==='publish'){
  // Keep the previous code until delivery succeeds, then retire older challenges.
  await run(env,'UPDATE otp SET consumed=1 WHERE credential_id=? AND purpose=? AND session_hash=? AND id<>? AND expires<=(SELECT expires FROM otp WHERE id=?)',r.id,purpose,sessionHash,id,id);
 }
 return id;
}
async function verifyChallenge(env,id,code,purpose,scope=null){
 if(!/^[a-f0-9]{48}$/.test(id||'')||!/^\d{6}$/.test(code||''))return null;
 const row=await query(env,'UPDATE otp SET attempts=attempts+1 WHERE id=? AND purpose=? AND consumed=0 AND expires>? AND attempts<5 AND (session_hash IS ? OR session_hash=?) RETURNING *',id,purpose,now(),scope,scope).first();
 if(!row)return null;
 const digest=await hmac(env.OTP_HMAC_KEY,id+':'+code);
 if(!equal(digest,row.digest))return null;
 const claim=await run(env,'UPDATE otp SET consumed=1 WHERE id=? AND consumed=0 AND expires>?',id,now());
 if(claim.meta.changes!==1)return null;return row;
}
function safeCredential(r){return {id:r.id,recipient:r.recipient,title_pl:r.title_pl,title_en:r.title_en,hours:r.hours,start:r.start,end:r.end,issued:r.issued,status:r.status,skills:JSON.parse(r.skills),public_slug:r.public_slug}}
function isOrigin(request,env){return request.headers.get('Origin')===env.PUBLIC_ORIGIN}
function configured(env){return env.DB&&env.FILES&&env.PUBLIC_ORIGIN&&env.OTP_HMAC_KEY?.length>=32&&(env.MAIL_PROVIDER==='proton'?(env.SMTP_USER&&env.SMTP_TOKEN):(env.RESEND_API_KEY&&env.MAIL_FROM))}
async function serveAsset(env,r,name,publicView=false){
 if(!ASSET_NAMES.includes(name))return new Response('Not found',{status:404,headers:safeHeaders});
 const entry=JSON.parse(r.assets)[name];if(!entry)return new Response('Not found',{status:404,headers:safeHeaders});
 const object=await env.FILES.get(entry.key);if(!object)return new Response('Not found',{status:404,headers:safeHeaders});
 const ext=name.split('.').pop(),type=ext==='pdf'?'application/pdf':'image/png';
 return new Response(object.body,{headers:{...safeHeaders,'Content-Type':type,'Content-Disposition':(ext==='pdf'?'attachment':'inline')+'; filename="'+r.id+'_'+name+'"','X-Robots-Tag':'noindex, nofollow','Content-Length':String(object.size)}});
}
const event=(env,id,action,actor,version=null,hash=null)=>query(env,'INSERT INTO audit(id,credential_id,action,actor,at,consent_version,consent_text,document_hash) VALUES(?,?,?,?,?,?,?,?)',randomHex(24),id,action,actor,now(),version,version?CONSENT:null,hash);
async function admin(request,env,url){
 const identity=await adminIdentity(request,env);if(!identity)return html(page('Access denied','<h1>Brak dostępu / Access denied</h1><p>Administrator musi zalogować się przez Cloudflare Access.</p>'),403);
 const path=url.pathname;
 if(path==='/admin/'||path==='/admin')return html(adminPage());
 if(path==='/admin/client.js')return js(adminJS);
 if(path==='/api/admin/list'&&request.method==='GET'){
  const rows=await all(env,'SELECT id,recipient,email,title_pl,status,public_slug,issued,skills FROM credentials ORDER BY created DESC LIMIT 500');return reply({items:rows});
 }
 if(path==='/api/admin/audit'&&request.method==='GET'){
  const id=url.searchParams.get('id');if(!validId(id))return fail('Invalid certificate');
  const offsetRaw=url.searchParams.get('offset')||'0';if(!/^\d{1,7}$/.test(offsetRaw))return fail('Invalid offset');const offset=Number(offsetRaw);
  const items=await all(env,'SELECT action,actor,at,consent_version,document_hash,consent_text FROM audit WHERE credential_id=? ORDER BY at DESC,rowid DESC LIMIT 51 OFFSET ?',id,offset);
  return reply({items:items.slice(0,50),next_offset:items.length>50?offset+50:null});
 }
 if(request.method!=='POST'||!isOrigin(request,env))return fail('Forbidden',403);
 if(path==='/api/admin/create'||path==='/api/admin/replace-originals'){
  const replace=path.endsWith('/replace-originals');
  const f=await request.formData();
  const id=String(f.get('id')||'').trim()||'ALX-'+new Date().getUTCFullYear()+'-'+randomHex(6).toUpperCase();
  const email=cleanEmail(f.get('email')),recipient=String(f.get('recipient')||'').trim(),title_pl=String(f.get('title_pl')||'').trim(),title_en=String(f.get('title_en')||'').trim(),hours=Number(f.get('hours')),start=String(f.get('start')||''),end=String(f.get('end')||''),issued=String(f.get('issued')||'');
  if(!validId(id)||!validEmail(email)||!recipient||recipient.length>150||!title_pl||title_pl.length>260||!title_en||title_en.length>260||!Number.isFinite(hours)||hours<=0||hours>10000||![start,end,issued].every(s=>/^\d{4}-\d{2}-\d{2}$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s)||start>end||end>issued)return fail('Invalid certificate fields');
  const existing=await read(env,'SELECT * FROM credentials WHERE id=?',id);
  if(!replace&&existing)return fail('Certificate ID already exists',409);
  if(replace&&(!existing||existing.status!=='issued'||existing.public_slug||await read(env,"SELECT id FROM audit WHERE credential_id=? AND action='published' LIMIT 1",id)))return fail('Only active, never-published certificates may be replaced',409);
  let skills;try{skills=JSON.stringify(parseSkills(f.get('skills')))}catch(e){return fail(e.message)}
  if(replace&&[email,recipient,title_pl,title_en,hours,start,end,issued,skills].some((v,i)=>v!==[existing.email,existing.recipient,existing.title_pl,existing.title_en,existing.hours,existing.start,existing.end,existing.issued,existing.skills][i]))return fail('CSV metadata does not match existing certificate',409);
  const files={};for(const name of ASSET_NAMES){const file=f.get(name);if(!file||typeof file==='string'||file.size<8||file.size>10*1024*1024)return fail('Provide all 4 original assets, max 10 MB each');const bytes=await file.arrayBuffer();const b=new Uint8Array(bytes);const pdf=name.endsWith('.pdf');if(pdf?new TextDecoder().decode(b.slice(0,5))!=='%PDF-':![137,80,78,71,13,10,26,10].every((v,i)=>b[i]===v))return fail('Invalid asset: '+name);files[name]={bytes,type:pdf?'application/pdf':'image/png',hash:await sha256(bytes)}}
  const assets={},version=randomHex(16);try{
   for(const [name,v] of Object.entries(files)){const key='credentials/'+id+'/'+version+'/'+name;await env.FILES.put(key,v.bytes,{httpMetadata:{contentType:v.type}});assets[name]={key,sha256:v.hash};}
   if(replace){
    const next=JSON.stringify(assets),hash=await docHash({...existing,assets:next});
    const result=await env.DB.batch([
     query(env,"UPDATE credentials SET assets=? WHERE id=? AND status='issued' AND public_slug IS NULL AND assets=? AND NOT EXISTS (SELECT 1 FROM audit WHERE credential_id=? AND action='published')",next,id,existing.assets,id),
     query(env,"INSERT INTO audit(id,credential_id,action,actor,at,document_hash) SELECT ?,id,'originals_replaced',?,?,? FROM credentials WHERE id=? AND assets=?",randomHex(24),identity,now(),hash,id,next),
     query(env,"UPDATE otp SET consumed=1 WHERE credential_id=? AND purpose='publish' AND EXISTS (SELECT 1 FROM credentials WHERE id=? AND assets=?)",id,id,next)
    ]);
    if(result[0].meta.changes!==1){await Promise.all(Object.values(assets).map(a=>env.FILES.delete(a.key)));return fail('Certificate changed; retry after checking status',409)}
    // Keep previous R2 versions for recovery and never change recipient or original ID.
    return reply({id,status:'issued',replaced:true});
   }
   await env.DB.batch([query(env,'INSERT INTO credentials(id,email,recipient,title_pl,title_en,hours,start,end,issued,status,assets,created,skills) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',id,email,recipient,title_pl,title_en,hours,start,end,issued,'issued',JSON.stringify(assets),now(),skills),event(env,id,'issued',identity)]);
  }catch(e){try{await Promise.all(Object.values(assets).map(a=>env.FILES.delete(a.key)))}catch{}throw e;}
  return reply({id,status:'issued'},201);
 }
 if(path==='/api/admin/revoke'){
  const {id}=await request.json();if(!validId(id))return fail('Invalid certificate');const r=await read(env,'SELECT id FROM credentials WHERE id=? AND status=?',id,'issued');if(!r)return fail('Not found',404);
  await env.DB.batch([query(env,'UPDATE credentials SET status=?,public_slug=NULL WHERE id=?','revoked',id),query(env,'DELETE FROM sessions WHERE credential_id=?',id),query(env,'UPDATE otp SET consumed=1 WHERE credential_id=?',id),event(env,id,'revoked',identity)]);return reply({ok:true});
 }
 return fail('Not found',404);
}
async function handle(request,env){
 const url=new URL(request.url),path=url.pathname;
 if(path.startsWith('/assets/')){
  const name=path.slice(8);if(!['wordmark.png','symbol.png','brand-background.jpg','site.css'].includes(name))return new Response('Not found',{status:404});
  const result=await env.ASSETS.fetch(new Request(new URL('/'+name,url),request));return new Response(result.body,{status:result.status,headers:{...safeHeaders,'Content-Type':result.headers.get('Content-Type')||'application/octet-stream'}});
 }
 if(!configured(env))return html(page('Setup','<h1>Portal w przygotowaniu / Setup required</h1><p>Backend nie został jeszcze skonfigurowany.</p>'),503);
 if(url.origin!==env.PUBLIC_ORIGIN)return fail('Wrong origin',403);
 if(path==='/admin'||path.startsWith('/admin/')||path.startsWith('/api/admin/'))return admin(request,env,url);
 if(path==='/'||path==='/certificates/'||path==='/certificates')return html(portalPage());
 if(path==='/client.js')return js(clientJS);
 if(path==='/public.js')return js(publicJS);
 const publicMatch=path.match(/^\/c\/([a-f0-9]{48})\/(?:((?:pl|en)\.(?:png|pdf)|share-(?:pl|en)\.png|qr\.png))?$/);
 if(publicMatch&&request.method==='GET'){
  const r=await read(env,'SELECT * FROM credentials WHERE public_slug=? AND status=?',publicMatch[1],'issued');if(!r)return html(page('Unavailable','<h1>Certyfikat niepubliczny lub niedostępny</h1>'),404);
  const name=publicMatch[2],link=env.PUBLIC_ORIGIN+'/c/'+r.public_slug+'/';
  if(name==='qr.png'||name?.startsWith('share-')){
   const bytes=name==='qr.png'?await qrImage(link):await socialImage(r,link,name.includes('-pl')?'pl':'en');
   return new Response(bytes,{headers:{...safeHeaders,'Content-Type':'image/png','Content-Length':String(bytes.length),'Content-Disposition':'inline; filename="'+r.id+'_'+name+'"','X-Robots-Tag':'noindex, nofollow'}});
  }
  return name?serveAsset(env,r,name,true):html(publicPage(r,env.PUBLIC_ORIGIN,url.searchParams.get('lang')==='en'?'en':'pl',env.LINKEDIN_COMPANY_ID));
 }
 if(path.startsWith('/api/')){
  if(request.method==='POST'&&!isOrigin(request,env))return fail('Forbidden',403);
  if(path==='/api/login/start'&&request.method==='POST'){
   const {email:raw,id}=await request.json(),email=cleanEmail(raw);
   const generic={challenge:randomHex(24),message:'Jeżeli dane są poprawne, kod został wysłany.'};
   if(!validEmail(email)||!validId(id))return reply(generic);
   if(!await allowedRequest(env,request,email+':'+id,'login'))return reply(generic);
   const r=await read(env,'SELECT * FROM credentials WHERE id=? AND email=? AND status=?',id,email,'issued');
   if(r){try{generic.challenge=await challenge(env,r,'login')}catch{}}
   return reply(generic);
  }
  if(path==='/api/login/verify'&&request.method==='POST'){
   const {challenge:id,code}=await request.json();if(!await limit(env,'verify:'+String(request.headers.get('CF-Connecting-IP')),40,600))return fail('Try again later',429);
   const claim=await verifyChallenge(env,id,code,'login');if(!claim)return fail('Kod nieprawidłowy, wykorzystany lub wygasł.',401);
   const r=await read(env,'SELECT * FROM credentials WHERE id=? AND status=?',claim.credential_id,'issued');if(!r)return fail('Certificate unavailable',401);
   const raw=randomHex(32),hash=await sha256(raw);await run(env,'INSERT INTO sessions(hash,credential_id,expires) VALUES(?,?,?)',hash,r.id,now()+HOUR);return reply({ok:true},200,{'Set-Cookie':cookie(raw)});
  }
  if(path==='/api/logout'&&request.method==='POST'){const h=await cookieHash(request);if(h)await run(env,'DELETE FROM sessions WHERE hash=?',h);return reply({ok:true},200,{'Set-Cookie':cookie('',0)});}
  const r=await session(request,env);if(!r)return fail('Zaloguj się.',401);
  if(path==='/api/me'&&request.method==='GET')return reply({credential:safeCredential(r),consent:CONSENT,version:VERSION});
  if(path.startsWith('/api/files/')&&request.method==='GET')return serveAsset(env,r,path.slice('/api/files/'.length));
  if(path==='/api/publish/start'&&request.method==='POST'){
   const {accepted,version}=await request.json();if(accepted!==true||version!==VERSION)return fail('Consent required');
   if(r.public_slug)return fail('Already published',409);
   // Repeated requests for a recent challenge should not exhaust the resend quota.
   const recent=await read(env,'SELECT id FROM otp WHERE credential_id=? AND purpose=? AND session_hash=? AND consent_version=? AND document_hash=? AND consumed=0 AND expires>? ORDER BY expires DESC LIMIT 1',r.id,'publish',r.session_hash,VERSION,await docHash(r),now()+TEN-60);
   if(recent)return reply({challenge:recent.id});
   if(!await allowedRequest(env,request,r.id,'publish'))return fail('Try again later',429);
   return reply({challenge:await challenge(env,r,'publish',r.session_hash)});
  }
  if(path==='/api/publish/verify'&&request.method==='POST'){
   const {challenge:id,code}=await request.json();if(r.public_slug)return fail('Already published',409);
   if(!await limit(env,'publish-verify:'+r.session_hash,30,600))return fail('Try again later',429);
   const c=await verifyChallenge(env,id,code,'publish',r.session_hash);
   const hash=await docHash(r);if(!c||c.credential_id!==r.id||c.consent_version!==VERSION||c.document_hash!==hash)return fail('Nieprawidłowy lub wygasły kod.',401);
   const slug=randomHex(24);
   // Audit only if the conditional publication succeeded. D1 batch is atomic.
   const update=query(env,'UPDATE credentials SET public_slug=? WHERE id=? AND status=? AND public_slug IS NULL AND assets=? AND skills=?',slug,r.id,'issued',r.assets,r.skills);
   const audit=query(env,'INSERT INTO audit(id,credential_id,action,actor,at,consent_version,consent_text,document_hash) SELECT ?,id,?,?,?,?,?,? FROM credentials WHERE id=? AND public_slug=?',randomHex(24),'published','recipient:'+r.id,now(),VERSION,CONSENT,hash,r.id,slug);
   const result=await env.DB.batch([update,audit]);if(result[0].meta.changes!==1)return fail('Publication conflict',409);
   return reply({url:env.PUBLIC_ORIGIN+'/c/'+slug+'/'});
  }
  if(path==='/api/unpublish'&&request.method==='POST'){
   if(!r.public_slug)return fail('Not published',409);
   const audit=query(env,"INSERT INTO audit(id,credential_id,action,actor,at,consent_version,consent_text,document_hash) SELECT ?,a.credential_id,'withdrawn',?,?,a.consent_version,a.consent_text,a.document_hash FROM audit a JOIN credentials c ON c.id=a.credential_id WHERE a.credential_id=? AND a.action='published' AND c.public_slug=? ORDER BY a.at DESC,a.rowid DESC LIMIT 1",randomHex(24),'recipient:'+r.id,now(),r.id,r.public_slug);
   await env.DB.batch([audit,query(env,'UPDATE credentials SET public_slug=NULL WHERE id=? AND public_slug=?',r.id,r.public_slug),query(env,'UPDATE otp SET consumed=1 WHERE credential_id=? AND purpose=?',r.id,'publish')]);return reply({ok:true});
  }
  return fail('Not found',404);
 }
 return html(page('Not found','<h1>Nie znaleziono strony / Not found</h1>'),404);
}
export default {async fetch(request,env){try{return await handle(request,env)}catch(e){return fail('Operacja niedostępna. Spróbuj ponownie później.',503)}},async scheduled(_event,env){await env.DB.batch([query(env,'DELETE FROM sessions WHERE expires<?',now()),query(env,'DELETE FROM otp WHERE expires<?',now()-86400),query(env,'DELETE FROM limits WHERE expires<?',now())])}};
