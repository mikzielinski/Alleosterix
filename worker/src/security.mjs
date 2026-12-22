export const encoder = new TextEncoder();
export const randomHex = (n=32) => Array.from(crypto.getRandomValues(new Uint8Array(n)), x=>x.toString(16).padStart(2,'0')).join('');
export const sha256 = async(data) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',typeof data==='string'?encoder.encode(data):data)),x=>x.toString(16).padStart(2,'0')).join('');
export async function hmac(secret,text) { if(!secret || secret.length<32) throw Error('OTP_HMAC_KEY is missing or too short'); const k=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',k,encoder.encode(text))),x=>x.toString(16).padStart(2,'0')).join('') }
export function code6(){const a=new Uint32Array(1);do{crypto.getRandomValues(a)}while(a[0]>=4294000000);return String(a[0]%1000000).padStart(6,'0')}
export function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}
const b64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),x=>x.charCodeAt(0));
const decode=s=>JSON.parse(new TextDecoder().decode(b64(s)));
let cached=null;
export async function adminIdentity(request,env){
 try {
  if(!env.ACCESS_TEAM||!env.ACCESS_AUD||!env.ADMIN_EMAIL)return null;
  if(!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(env.ACCESS_TEAM))return null;
  const jwt=request.headers.get('Cf-Access-Jwt-Assertion');if(!jwt||jwt.length>12000)return null;
  const [a,b,c,...extra]=jwt.split('.');if(extra.length||!a||!b||!c)return null;
  const head=decode(a),payload=decode(b),now=Math.floor(Date.now()/1000);
  if(head.alg!=='RS256'||typeof head.kid!=='string'||payload.iss!==env.ACCESS_TEAM||!Array.isArray(payload.aud)||!payload.aud.includes(env.ACCESS_AUD)||!Number.isFinite(payload.exp)||payload.exp<=now||!Number.isFinite(payload.nbf)||payload.nbf>now+5||String(payload.email).toLowerCase()!==env.ADMIN_EMAIL.toLowerCase())return null;
  if(!cached||cached.issuer!==env.ACCESS_TEAM||cached.until<now||!cached.keys.some(k=>k.kid===head.kid)){
   const r=await fetch(env.ACCESS_TEAM+'/cdn-cgi/access/certs');if(!r.ok)return null;cached={issuer:env.ACCESS_TEAM,keys:(await r.json()).keys,until:now+300};
  }
  const jwk=cached.keys.find(k=>k.kid===head.kid);if(!jwk)return null;
  const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,b64(c),encoder.encode(a+'.'+b)))return null;return payload.email;
 }catch{return null}
}
