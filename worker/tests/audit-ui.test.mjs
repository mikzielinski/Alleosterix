import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {adminJS} from '../src/ui.mjs';

// Minimal DOM adapter for admin event handlers; no external dependencies.
class El {
 constructor(tag='div'){this.tag=tag;this.children=[];this.attrs={};this.handlers={};this.hidden=false;this.disabled=false;this.className='';this.value='';this.isConnected=true;this.classList={add:(s)=>{this.className+=' '+s}}}
 set textContent(v){this.value=String(v);this.children=[]}
 get textContent(){return this.value+this.children.map(x=>typeof x==='string'?x:x.textContent).join('')}
 append(...children){this.children.push(...children)}
 replaceChildren(...children){this.value='';this.children=children}
 setAttribute(k,v){this.attrs[k]=v}
 addEventListener(event,fn){this.handlers[event]=fn}
 focus(){this.focused=true}
 scrollIntoView(){}
}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
test('audit timeline supports local time, details, pagination, switching and retry',async()=>{
 const nodes=new Map();
 const get=s=>{if(!nodes.has(s))nodes.set(s,new El());return nodes.get(s)};
 const records=[{id:'ALX-1',recipient:'Uczestnik Testowy',status:'revoked',public_slug:null,issued:'2026-12-23',title_pl:'API'}, {id:'ALX-2',recipient:'Drugi uczestnik',status:'issued',public_slug:'slug',issued:'2026-12-23',title_pl:'RPA'}];
 const event={action:'published',actor:'recipient:ALX-1',at:Date.parse('2026-12-23T00:11:13Z')/1000,consent_version:'publication-v1',document_hash:'a'.repeat(64),consent_text:'<script> test'};
 const issued={action:'issued',actor:'admin@example.com',at:event.at-60};
 let rejectSecond=true;
 const fetch=async path=>{
  const u=new URL(path,'https://example.test');
  if(u.pathname.endsWith('/list'))return {ok:true,json:async()=>({items:records})};
  if(u.searchParams.get('id')==='ALX-2'){if(rejectSecond){rejectSecond=false;throw Error('Network error')}return {ok:true,json:async()=>({items:[issued],next_offset:null})}}
  const offset=u.searchParams.get('offset');
  return {ok:true,json:async()=>offset==='0'?{items:[event],next_offset:50}:{items:[issued],next_offset:null}};
 };
 const context={document:{querySelector:get,createElement:t=>new El(t),createTextNode:s=>String(s)},fetch,TextEncoder,URLSearchParams,FormData,confirm:()=>true};
 vm.runInNewContext(adminJS,context);await tick();
 const first=get('#records').children[0].children[1].children[0];
 const second=get('#records').children[1].children[1].children[0];
 first.onclick();await tick();
 assert.equal(get('#audit-id').textContent,'ALX-1');
 assert.match(get('#audit').textContent,/Udzielono zgody na publikację/);
 assert.match(get('#audit').textContent,/01:11:13/);
 assert.match(get('#audit').textContent,/publication-v1/);
 assert.match(get('#audit').textContent,/<script> test/);
 assert.equal(get('#audit-more').hidden,false);
 get('#audit-more').handlers.click();await tick();
 assert.equal(get('#audit').children.length,2);
 assert.equal(get('#audit-more').hidden,true);
 second.onclick();await tick();
 assert.match(get('#audit-status').textContent,/Network error/);
 assert.equal(get('#audit-more').hidden,false);
 get('#audit-more').handlers.click();await tick();
 assert.equal(get('#audit').children.length,1);
 assert.equal(get('#audit-id').textContent,'ALX-2');
 assert.equal(first.attrs['aria-expanded'],'false');
 assert.equal(second.attrs['aria-expanded'],'true');
 get('#audit-close').handlers.click();
 assert.equal(get('#audit-panel').hidden,true);
 assert.equal(second.focused,true);
});
