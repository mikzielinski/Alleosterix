import {glyphs,glyphData} from './vendor/glyphs.mjs';
import {brand} from './vendor/brand.mjs';
import {qrMatrix} from './vendor/qr.mjs';

const W=1200,H=630;
const navy=[10,31,55], teal=[8,127,133], white=[255,255,255], muted=[64,86,107], pale=[232,246,246];
const inflate=base64=>new Response(new Blob([Uint8Array.from(atob(base64),c=>c.charCodeAt(0))]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer().then(b=>new Uint8Array(b));
let fonts, logos;
const crcTable=Uint32Array.from({length:256},(_,i)=>{let c=i;for(let j=0;j<8;j++)c=c&1?0xedb88320^(c>>>1):c>>>1;return c>>>0});
const u32=n=>Uint8Array.of(n>>>24,n>>>16,n>>>8,n);
const concat=(...xs)=>{const a=new Uint8Array(xs.reduce((n,x)=>n+x.length,0));let p=0;for(const x of xs){a.set(x,p);p+=x.length}return a};
function chunk(name,data){const x=concat(new TextEncoder().encode(name),data);let c=0xffffffff;for(const b of x)c=crcTable[(c^b)&255]^(c>>>8);return concat(u32(data.length),x,u32((c^0xffffffff)>>>0))}
async function png(w,h,rgb){const raw=new Uint8Array(h*(w*3+1));for(let y=0;y<h;y++){const p=y*(w*3+1),off=y*w*3;raw[p]=1;for(let x=0;x<w*3;x++)raw[p+1+x]=(rgb[off+x]-(x>=3?rgb[off+x-3]:0))&255}const compressed=new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(new CompressionStream('deflate'))).arrayBuffer());return concat(Uint8Array.of(137,80,78,71,13,10,26,10),chunk('IHDR',concat(u32(w),u32(h),Uint8Array.of(8,2,0,0,0))),chunk('IDAT',compressed),chunk('IEND',new Uint8Array()))}
function surface(w,h,bg){const pixels=new Uint8Array(w*h*3);function rect(x,y,ww,hh,color){for(let j=Math.max(0,y);j<Math.min(h,y+hh);j++)for(let i=Math.max(0,x);i<Math.min(w,x+ww);i++){const p=(j*w+i)*3;pixels[p]=color[0];pixels[p+1]=color[1];pixels[p+2]=color[2]}}
 function dot(x,y,c,a){if(x<0||y<0||x>=w||y>=h||a===0)return;const p=(y*w+x)*3;for(let k=0;k<3;k++)pixels[p+k]=Math.round((c[k]*a+pixels[p+k]*(255-a))/255)}
 rect(0,0,w,h,bg);return {pixels,rect,dot,png:()=>png(w,h,pixels)}
}
const glyph=c=>glyphs[c]||glyphs['?'];
const measure=(text,size)=>Array.from(text).reduce((w,c)=>w+glyph(c)[5]*size/48,0);
function fit(text,size,max){while(size>10&&measure(text,size)>max)size--;return size}
function wrap(text,size,max,maxLines){
 const lines=[];let line='';
 for(const word of String(text).split(/\s+/)){const next=line?line+' '+word:word;if(measure(next,size)<=max){line=next;continue}if(line){lines.push(line);line=''}let part='';for(const c of word){if(part&&measure(part+c,size)>max){lines.push(part);part=''}part+=c}line=part}
 if(line)lines.push(line);
 if(lines.length>maxLines){lines.length=maxLines;let s=lines[maxLines-1];while(s&&measure(s+'…',size)>max)s=s.slice(0,-1);lines[maxLines-1]=s+'…'}
 return lines;
}
function drawText(s,atlas,text,x,base,size,color){const scale=size/48;let left=x;for(const c of text){const [off,w,h,dx,dy,adv]=glyph(c);const ox=Math.round(left+dx*scale),oy=Math.round(base+dy*scale);for(let y=0;y<Math.round(h*scale);y++)for(let j=0;j<Math.round(w*scale);j++){const sx=Math.min(w-1,Math.floor(j/scale)),sy=Math.min(h-1,Math.floor(y/scale));s.dot(ox+j,oy+y,color,atlas[off+sy*w+sx])}left+=adv*scale}}
function qr(s,url,x,y,size){const matrix=qrMatrix(url),n=matrix.length,step=Math.floor(size/(n+8)),side=(n+8)*step;const startX=x+Math.floor((size-side)/2),startY=y+Math.floor((size-side)/2);s.rect(x,y,size,size,white);for(let row=0;row<n;row++)for(let col=0;col<n;col++)if(matrix[row][col])s.rect(startX+(col+4)*step,startY+(row+4)*step,step,step,[0,0,0]);}
export async function qrImage(url){const s=surface(360,360,white);qr(s,url,0,0,360);return s.png()}
export async function socialImage(r,url,lang='en'){
 const en=lang==='en',s=surface(W,H,white),atlas=await (fonts??=inflate(glyphData)),draw=(t,x,y,size,color=navy)=>drawText(s,atlas,t,x,y,size,color);
 s.rect(0,0,1200,12,teal);s.rect(0,560,1200,70,pale);s.rect(865,12,335,548,navy);s.rect(865,12,8,548,teal);
 const images=await (logos??=Promise.all(brand.map(async b=>({...b,pixels:await inflate(b.rgba)}))));
 for(const [i,b] of images.entries()){const x=i===0?48:155,y=i===0?31:50;for(let j=0;j<b.h;j++)for(let k=0;k<b.w;k++){const p=(j*b.w+k)*4;s.dot(x+k,y+j,b.pixels.subarray(p,p+3),b.pixels[p+3])}}draw(en?'CERTIFICATE OF COMPLETION':'CERTYFIKAT UKOŃCZENIA SZKOLENIA',58,137,23,muted);
 const name=wrap(r.recipient,48,745,2);name.forEach((v,i)=>draw(v,58,208+i*53,48));const title=wrap(r['title_'+lang],35,745,4);title.forEach((v,i)=>draw(v,58,208+(name.length-1)*53+65+i*43,35));
 const id=String(r.id),idSize=fit(id,21,730);
 draw(en?'CREDENTIAL ID':'NUMER CERTYFIKATU',58,486,17,muted);draw(id,58,522,idSize);
 draw(String(r.issued)+'  ·  '+String(r.hours)+' h',58,604,24,teal);
 draw(en?'VERIFY ONLINE':'SPRAWDŹ ONLINE',904,101,24,white);
 qr(s,url,915,139,235);
 draw('credentials.',918,427,25,white);draw('alleosterix.pl',918,463,25,white);
 return s.png();
}
