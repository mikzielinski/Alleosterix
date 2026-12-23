import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import worker,{parseSkills} from '../src/index.mjs';
import {sha256,randomHex,code6,equal} from '../src/security.mjs';
import {clientJS,adminJS,publicJS} from '../src/ui.mjs';
const schema=['0001_init.sql','0002_skills.sql'].map(f=>readFileSync(new URL('../migrations/'+f,import.meta.url),'utf8')).join('\n');
test('scripts parse and cryptographic helpers',async()=>{new Function(clientJS);new Function(adminJS);new Function(publicJS);assert.match(code6(),/^\d{6}$/);assert.equal(randomHex(24).length,48);assert(equal('abc','abc'));assert(!equal('abc','abd'));assert.equal(await sha256('abc'),'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')});
test('private certificate, OTP, consent, public file, withdrawal, expiry, admin denial',async()=>{
 const sql=new DatabaseSync(':memory:');sql.exec(schema);
 const wrap=(s,p=[])=>({bind(...p){return wrap(s,p)},first(){return Promise.resolve(sql.prepare(s).get(...p)||null)},run(){const r=sql.prepare(s).run(...p);return Promise.resolve({meta:{changes:Number(r.changes)}})},all(){return Promise.resolve({results:sql.prepare(s).all(...p)})}});
 const DB={prepare:s=>wrap(s),async batch(statements){sql.exec('BEGIN');try{const results=[];for(const q of statements)results.push(await q.run());sql.exec('COMMIT');return results}catch(e){sql.exec('ROLLBACK');throw e}}};
 const data=new TextEncoder().encode('%PDF-1.4 example');const hash=await sha256(data);const assets=JSON.stringify({'pl.pdf':{key:'test/private',sha256:hash},'pl.png':{key:'test/private',sha256:hash},'en.pdf':{key:'test/private',sha256:hash},'en.png':{key:'test/private',sha256:hash}});
 sql.prepare('INSERT INTO credentials(id,email,recipient,title_pl,title_en,hours,start,end,issued,status,public_slug,assets,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run('ALX-TEST','fake@example.com','Demo Participant','Przykład','Example',24,'2026-01-01','2026-01-02','2026-01-02','issued',null,assets,1);
 assert.equal(sql.prepare('SELECT skills FROM credentials').get().skills,'[]');
 sql.prepare('UPDATE credentials SET skills=?').run(JSON.stringify(['REST APIs','<script>']));
 const env={DB,FILES:{get:async()=>({body:data,size:data.length})},PUBLIC_ORIGIN:'https://credentials.example.com',OTP_HMAC_KEY:'test-secret-not-production-'.repeat(3),RESEND_API_KEY:'fake-test-key',MAIL_FROM:'sender@example.com',MAIL_PROVIDER:'resend'};
 const old=globalThis.fetch,mail=[];globalThis.fetch=async(url,options)=>{assert.equal(url,'https://api.resend.com/emails');mail.push(JSON.parse(options.body));return new Response('{}')};
 const get=(path,cookie='')=>worker.fetch(new Request(env.PUBLIC_ORIGIN+path,{headers:{Cookie:cookie,'cf-connecting-ip':'127.0.0.1'}}),env);
 const post=(path,body,cookie='',origin=env.PUBLIC_ORIGIN)=>worker.fetch(new Request(env.PUBLIC_ORIGIN+path,{method:'POST',headers:{'Content-Type':'application/json','Origin':origin,Cookie:cookie,'cf-connecting-ip':'127.0.0.1'},body:JSON.stringify(body)}),env);
 try{
  assert.equal((await get('/api/admin/list')).status,403);
  assert.equal((await get('/api/admin/audit?id=ALX-TEST')).status,403);
  assert.equal((await get('/api/me')).status,401);
  assert.equal((await post('/api/login/start',{email:'fake@example.com',id:'ALX-TEST'},'','https://evil.example')).status,403);
  const missing=await (await post('/api/login/start',{email:'wrong@example.com',id:'ALX-TEST'})).json();assert.match(missing.challenge,/^[a-f0-9]{48}$/);assert.equal(mail.length,0);
  const {challenge}=await(await post('/api/login/start',{email:'fake@example.com',id:'ALX-TEST'})).json();assert.equal(mail.length,1);const code=mail[0].text.match(/\b\d{6}\b/)[0];assert.equal((await post('/api/login/verify',{challenge,code:code==='000000'?'111111':'000000'})).status,401);
  const login=await post('/api/login/verify',{challenge,code});assert.equal(login.status,200);const cookie=login.headers.get('Set-Cookie').split(';')[0];assert.match(login.headers.get('Set-Cookie'),/HttpOnly; Secure; SameSite=Strict/);
  assert.equal((await post('/api/login/verify',{challenge,code})).status,401);
  const me=await(await get('/api/me',cookie)).json();assert.equal(me.credential.public_slug,null);assert(!('email' in me.credential));assert.deepEqual(me.credential.skills,['REST APIs','<script>']);assert.equal(me.version,'publication-v2');assert(me.consent.includes('associated skills'));
  assert.equal((await get('/api/files/pl.pdf',cookie)).status,200);
  assert.equal((await post('/api/publish/start',{accepted:false,version:me.version},cookie)).status,400);
  const starts=await Promise.all([post('/api/publish/start',{accepted:true,version:me.version},cookie),post('/api/publish/start',{accepted:true,version:me.version},cookie)]);
  assert.deepEqual(starts.map(r=>r.status),[200,200]);const [pub,duplicate]=await Promise.all(starts.map(r=>r.json()));
  assert.equal(duplicate.challenge,pub.challenge);assert.equal(mail.length,2);assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM otp WHERE purpose='publish'").get().n,1);
  // A retry arriving after the first response should also reuse the same code.
  const retry=await(await post('/api/publish/start',{accepted:true,version:me.version},cookie)).json();assert.equal(retry.challenge,pub.challenge);assert.equal(mail.length,2);
  const other=await post('/api/publish/verify',{challenge:pub.challenge,code},'');assert.equal(other.status,401);
  // A deliberate resend after the cooldown is still possible.
  sql.prepare('UPDATE otp SET expires=expires-61 WHERE id=?').run(pub.challenge);
  const resend=await(await post('/api/publish/start',{accepted:true,version:me.version},cookie)).json();
  assert.notEqual(resend.challenge,pub.challenge);assert.equal(mail.length,3);
  assert.equal((await post('/api/publish/verify',{challenge:pub.challenge,code:mail[1].text.match(/\b\d{6}\b/)[0]},cookie)).status,401);
  const publish=await post('/api/publish/verify',{challenge:resend.challenge,code:mail[2].text.match(/\b\d{6}\b/)[0]},cookie);assert.equal(publish.status,200);
  assert.equal(mail.length,3);
  const url=(await publish.json()).url;const path=new URL(url).pathname;
  for(const f of ['qr.png','share-en.png','share-pl.png'])assert.equal((await get('/c/'+'0'.repeat(48)+'/'+f)).status,404);
  const page=await get(path);assert.equal(page.status,200);const markup=await page.text();assert(markup.includes('og:image'));assert(markup.includes('REST APIs'));assert(markup.includes('&lt;script&gt;'));assert(!markup.includes('<script>'));assert(markup.includes('data-copy'));assert(markup.includes('en.png'));
  assert(markup.includes('share-pl.png'));assert(markup.includes('lang="pl"'));assert(markup.includes('Kopiuj wszystkie umiejętności'));assert(markup.includes('Kopiuj treść posta (PL)'));
  env.LINKEDIN_COMPANY_ID='123456';const en=await(await get(path+'?lang=en')).text();assert(en.includes('lang="en"'));assert(en.includes('share-en.png'));assert(en.includes('organizationId=123456'));assert(!en.includes('organizationName='));
  for(const [f,w,h] of [['qr.png',360,360],['share-pl.png',1200,630],['share-en.png',1200,630]]){const image=await get(path+f);assert.equal(image.status,200);assert.equal(image.headers.get('Content-Type'),'image/png');assert.equal(image.headers.get('Cache-Control'),'no-store');const bytes=await image.arrayBuffer(),dv=new DataView(bytes);assert.equal(dv.getUint32(0),0x89504e47);assert.equal(dv.getUint32(16),w);assert.equal(dv.getUint32(20),h)}
  assert.equal(await sha256(await(await get(path+'pl.pdf')).arrayBuffer()),hash);
  assert.equal((await post('/api/unpublish',{},cookie)).status,200);assert.equal((await get(path)).status,404);assert.equal((await get(path+'pl.pdf')).status,404);for(const f of ['qr.png','share-en.png','share-pl.png'])assert.equal((await get(path+f)).status,404);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM audit WHERE action='published'").get().n,1);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM audit WHERE action='withdrawn'").get().n,1);assert.equal(sql.prepare("SELECT count(DISTINCT document_hash) AS n FROM audit WHERE action IN ('published','withdrawn')").get().n,1);
  const exp=await(await post('/api/login/start',{email:'fake@example.com',id:'ALX-TEST'})).json();sql.prepare('UPDATE otp SET expires=0 WHERE id=?').run(exp.challenge);assert.equal((await post('/api/login/verify',{challenge:exp.challenge,code:mail[3].text.match(/\b\d{6}\b/)[0]})).status,401);
 }finally{globalThis.fetch=old;sql.close()}
});

test('skills validation and deduplication',()=>{assert.deepEqual(parseSkills(' REST APIs; Postman; rest apis\nUiPath '),['REST APIs','Postman','UiPath']);assert.deepEqual(parseSkills(null),[]);assert.throws(()=>parseSkills('a'.repeat(81)));assert.throws(()=>parseSkills(Array.from({length:16},(_,i)=>'skill'+i).join(';')));});

test('admin replaces private originals without altering identity or consent history',async()=>{
 const sql=new DatabaseSync(':memory:');sql.exec(schema);
 const wrap=(s,p=[])=>({bind(...p){return wrap(s,p)},first(){return Promise.resolve(sql.prepare(s).get(...p)||null)},run(){const r=sql.prepare(s).run(...p);return Promise.resolve({meta:{changes:Number(r.changes)}})},all(){return Promise.resolve({results:sql.prepare(s).all(...p)})}});
 const DB={prepare:s=>wrap(s),async batch(statements){sql.exec('BEGIN');try{const results=[];for(const q of statements)results.push(await q.run());sql.exec('COMMIT');return results}catch(e){sql.exec('ROLLBACK');throw e}}};
 const objects=new Map([['old/private',new Uint8Array([1])]]);
 const FILES={put:async(k,v)=>objects.set(k,v),delete:async(k)=>objects.delete(k)};
 const env={DB,FILES,PUBLIC_ORIGIN:'https://credentials.example.com',OTP_HMAC_KEY:'test-secret-not-production-'.repeat(3),RESEND_API_KEY:'fake-test-key',MAIL_FROM:'sender@example.com',MAIL_PROVIDER:'resend',ACCESS_TEAM:'https://test-alleosterix.cloudflareaccess.com',ACCESS_AUD:'test-aud',ADMIN_EMAIL:'owner@example.com'};
 const keys=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',keys.publicKey);jwk.kid='test-key';
 const encode=x=>Buffer.from(JSON.stringify(x)).toString('base64url'),now=Math.floor(Date.now()/1000);
 const unsigned=encode({alg:'RS256',kid:jwk.kid})+'.'+encode({iss:env.ACCESS_TEAM,aud:[env.ACCESS_AUD],email:env.ADMIN_EMAIL,exp:now+3600,nbf:now-10});
 const jwt=unsigned+'.'+Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',keys.privateKey,new TextEncoder().encode(unsigned))).toString('base64url');
 const oldFetch=globalThis.fetch;globalThis.fetch=async(url)=>{assert.equal(url,env.ACCESS_TEAM+'/cdn-cgi/access/certs');return Response.json({keys:[jwk]})};
 const fields={id:'ALX-ORIGINAL',email:'fake@example.com',recipient:'Demo Participant',title_pl:'Przykład',title_en:'Example',hours:'24',start:'2026-01-01',end:'2026-01-02',issued:'2026-01-02',skills:'REST APIs'};
 const assets=JSON.stringify({'pl.pdf':{key:'old/private',sha256:'old'}});
 sql.prepare('INSERT INTO credentials(id,email,recipient,title_pl,title_en,hours,start,end,issued,status,assets,created,skills) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run(...Object.values(fields).slice(0,9),'issued',assets,123,JSON.stringify(['REST APIs']));
 sql.prepare("INSERT INTO otp(id,credential_id,purpose,digest,expires) VALUES('pending','ALX-ORIGINAL','publish','test',9999999999),('login','ALX-ORIGINAL','login','test',9999999999)").run();
 const form=(changes={})=>{const f=new FormData();for(const [k,v] of Object.entries({...fields,...changes}))f.set(k,v);for(const l of ['pl','en']){f.set(l+'.pdf',new Blob(['%PDF-1.4 '+l]),l+'.pdf');f.set(l+'.png',new Blob([new Uint8Array([137,80,78,71,13,10,26,10,1])]),l+'.png')}return f};
 const post=(path,f,token=jwt)=>worker.fetch(new Request(env.PUBLIC_ORIGIN+'/api/admin/'+path,{method:'POST',headers:{Origin:env.PUBLIC_ORIGIN,'Cf-Access-Jwt-Assertion':token},body:f}),env);
 const row=()=>sql.prepare('SELECT * FROM credentials').get();
 try{
  const before=row();assert.equal((await post('replace-originals',form(),'' )).status,403);
  assert.equal((await post('create',form())).status,409);
  assert.equal((await post('replace-originals',form({recipient:'Wrong'}))).status,409);
  const incomplete=form();incomplete.delete('en.png');assert.equal((await post('replace-originals',incomplete)).status,400);
  assert.equal(objects.size,1);assert.deepEqual(row(),before);
  const r=await post('replace-originals',form());assert.equal(r.status,200);assert.equal((await r.json()).replaced,true);
  const after=row();assert.deepEqual({...after,assets:before.assets},{...before});assert.equal(objects.size,5);assert(objects.has('old/private'));
  for(const entry of Object.values(JSON.parse(after.assets)))assert.equal(await sha256(objects.get(entry.key)),entry.sha256);
  const audit=sql.prepare('SELECT * FROM audit').all();assert.equal(audit.length,1);assert.equal(audit[0].action,'originals_replaced');assert.equal(audit[0].actor,env.ADMIN_EMAIL);assert.match(audit[0].document_hash,/^[a-f0-9]{64}$/);
  assert.equal(sql.prepare("SELECT consumed FROM otp WHERE id='pending'").get().consumed,1);assert.equal(sql.prepare("SELECT consumed FROM otp WHERE id='login'").get().consumed,0);
  sql.exec("UPDATE credentials SET public_slug='public'");assert.equal((await post('replace-originals',form())).status,409);
  sql.exec("UPDATE credentials SET public_slug=NULL,status='revoked'");assert.equal((await post('replace-originals',form())).status,409);
  sql.exec("UPDATE credentials SET status='issued'; INSERT INTO audit(id,credential_id,action,actor,at) VALUES('past','ALX-ORIGINAL','published','recipient',2)");assert.equal((await post('replace-originals',form())).status,409);
  assert.equal(objects.size,5);
 }finally{globalThis.fetch=oldFetch;sql.close()}
});
