import {spawn} from 'node:child_process';
import {once} from 'node:events';
import assert from 'node:assert/strict';
export async function start(t){
  const child=spawn(process.execPath,['server.mjs'],{env:{...process.env,PORT:'0',HOST:'127.0.0.1',DB_PATH:':memory:',ADMIN_EMAIL:'admin@example.com',ADMIN_PASSWORD:'PrototypeAdmin123!',COOKIE_SECURE:'false'},stdio:['ignore','pipe','pipe']});
  t.after(async()=>{if(child.exitCode===null){child.kill();await once(child,'exit');}});
  const port=await new Promise((resolve,reject)=>{
    let output='',err='';const timeout=setTimeout(()=>reject(Error('Startup timeout: '+output+err)),10000);
    child.stdout.on('data',chunk=>{output+=chunk;const match=output.match(/ready at http:\/\/localhost:(\d+)/);if(match){clearTimeout(timeout);resolve(+match[1]);}});
    child.stderr.on('data',chunk=>err+=chunk);
    child.on('exit',code=>{clearTimeout(timeout);reject(Error('Server exited: '+code+' '+output+err));});
  });
  const base='http://127.0.0.1:'+port;
  return async function call(path,{method='GET',body,session,csrf=true,headers={}}={}){
    const h={...headers};
    if(body!==undefined)h['Content-Type']='application/json';
    if(session){h.Cookie=session.cookie;if(csrf)h['X-CSRF-Token']=session.csrf;}
    const response=await fetch(base+path,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body)});
    const content=response.headers.get('content-type');
    const data=content?.includes('json')?await response.json():await response.text();
    return {status:response.status,data,headers:response.headers,cookie:response.headers.get('set-cookie')?.split(';')[0]};
  };
}
export async function login(call,email='admin@example.com',password='PrototypeAdmin123!'){
  const r=await call('/api/auth/login',{method:'POST',body:{email,password}});
  assert.equal(r.status,200,JSON.stringify(r.data));
  assert.match(r.headers.get('set-cookie'),/HttpOnly/i);
  assert.match(r.headers.get('set-cookie'),/SameSite=Strict/i);
  return {cookie:r.cookie,csrf:r.data.csrf,user:r.data.user};
}
