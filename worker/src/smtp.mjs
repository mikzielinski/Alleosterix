// Proton SMTP submission via an explicitly upgraded TLS socket. No authentication before TLS.
const enc = new TextEncoder();
const addr = x => typeof x==='string' && /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+$/.test(x);
function b64(s){return btoa(String.fromCharCode(...enc.encode(s)))}
export async function protonSend(env,to,subject,text){
 const from=env.SMTP_USER, pass=env.SMTP_TOKEN;
 if(!addr(from)||!addr(to)||!pass)throw Error('SMTP not configured');
 const {connect}=await import('cloudflare:sockets');
 let socket=connect({hostname:'smtp.protonmail.ch',port:587},{secureTransport:'starttls'}),reader,writer,buffer='';
 const timer=setTimeout(()=>{socket.close().catch(()=>{})},20000);
 const streams=()=>{reader=socket.readable.getReader();writer=socket.writable.getWriter();buffer=''};
 const line=async()=>{while(!buffer.includes('\r\n')){const {value,done}=await reader.read();if(done)throw Error('SMTP closed');buffer+=new TextDecoder().decode(value);if(buffer.length>65536)throw Error('SMTP response too long')}const end=buffer.indexOf('\r\n'),s=buffer.slice(0,end);buffer=buffer.slice(end+2);return s};
 const response=async(expected)=>{let l,lines=[];do{l=await line();if(!/^\d{3}[- ]/.test(l))throw Error('Invalid SMTP response');lines.push(l);if(lines.length>100)throw Error('Invalid SMTP reply')}while(l[3]==='-');if(!expected.includes(+l.slice(0,3)))throw Error('SMTP command rejected');return lines.join('\n')};
 const cmd=async(s,expected)=>{await writer.write(enc.encode(s+'\r\n'));return response(expected)};
 try {
  streams();await response([220]);const hello=await cmd('EHLO alleosterix.local',[250]);if(!/STARTTLS/i.test(hello))throw Error('SMTP TLS unavailable');await cmd('STARTTLS',[220]);
  if(buffer.length)throw Error('Unexpected SMTP data');reader.releaseLock();writer.releaseLock();reader=writer=null;socket=socket.startTls();streams();await socket.opened;
  const secureHello=await cmd('EHLO alleosterix.local',[250]);if(!/AUTH[^\n]*PLAIN/i.test(secureHello))throw Error('AUTH PLAIN unavailable');
  const login=await cmd('AUTH PLAIN '+b64('\0'+from+'\0'+pass),[235,334]);if(login.startsWith('334'))await cmd(b64('\0'+from+'\0'+pass),[235]);
  await cmd('MAIL FROM:<'+from+'>',[250]);await cmd('RCPT TO:<'+to+'>',[250,251]);await cmd('DATA',[354]);
  const body=b64(text).match(/.{1,76}/g).join('\r\n');
  await cmd('From: Alleosterix <'+from+'>\r\nTo: <'+to+'>\r\nSubject: =?UTF-8?B?'+b64(subject)+'?=\r\nDate: '+new Date().toUTCString()+'\r\nMessage-ID: <'+crypto.randomUUID()+'@'+from.split('@')[1]+'>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'+body+'\r\n.',[250]);
  try{await cmd('QUIT',[221])}catch{}
 }finally{clearTimeout(timer);try{reader?.releaseLock()}catch{}try{writer?.releaseLock()}catch{}try{await socket.close()}catch{}}
}
