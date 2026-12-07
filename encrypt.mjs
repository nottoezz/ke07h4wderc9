// Encrypts message.json with the password and writes it into index.html.
// Usage: node encrypt.mjs 08/12/2024
import {readFileSync,writeFileSync} from 'node:fs';
import {webcrypto as c} from 'node:crypto';
const norm=v=>{const p=v.split(/\D+/).filter(Boolean);return p.length===3?p.map((s,i)=>i<2?s.padStart(2,'0'):s).join(''):v.replace(/\D/g,'')};
const pw=process.argv[2];if(!pw){console.error('usage: node encrypt.mjs <password>');process.exit(1)}
const salt=c.getRandomValues(new Uint8Array(16)),iv=c.getRandomValues(new Uint8Array(12));
const base=await c.subtle.importKey('raw',new TextEncoder().encode(norm(pw)),'PBKDF2',false,['deriveKey']);
const key=await c.subtle.deriveKey({name:'PBKDF2',salt,iterations:200000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt']);
const ct=new Uint8Array(await c.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(readFileSync('message.json','utf8'))));
const b=u=>Buffer.from(u).toString('base64');
const line=`const SEALED={s:'${b(salt)}',i:'${b(iv)}',c:'${b(ct)}'};`;
const html=readFileSync('index.html','utf8');
if(!/const SEALED=\{[^\n]*\};/.test(html)){console.error('SEALED line not found in index.html');process.exit(1)}
writeFileSync('index.html',html.replace(/const SEALED=\{[^\n]*\};/,line));
console.log('sealed',ct.length,'bytes');
