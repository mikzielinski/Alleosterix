import {protonSend} from './smtp.mjs';
export async function emailCode(env,to,code,purpose){
 const publication=purpose==='publish';
 const subject=publication?'Alleosterix – potwierdź publikację / confirm publication':'Alleosterix – kod logowania / sign-in code';
 const text=(publication?'Kod potwierdzający zgodę na publikację certyfikatu / code confirming certificate publication: ':'Kod odbioru certyfikatu / certificate access code: ')+code+'\n\nKod jest ważny 10 minut i można użyć go tylko raz. / The code expires in 10 minutes and can be used once.\nJeżeli nie wysłałeś prośby, zignoruj tę wiadomość. / If you did not request this, ignore this email.';
 if(env.MAIL_PROVIDER==='proton')return protonSend(env,to,subject,text);
 if(!env.RESEND_API_KEY||!env.MAIL_FROM)throw Error('Mail service not configured');
 const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({from:env.MAIL_FROM,to:[to],subject,text})});
 if(!response.ok)throw Error('Mail delivery failed');
}
