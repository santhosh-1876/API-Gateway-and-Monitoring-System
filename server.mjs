import express from 'express';
import {createHmac} from 'node:crypto';
import {setup,here,random,digest,same,fail,clean,rateLimiter} from './common.mjs';
const folder=here(import.meta.url);
const {app,db,audit,auth,admin,csrf,finish}=setup({name:'Project 9 API Gateway',folder,beforeBody:(req,res,db)=>{
  if(!/^\/gateway(?:\/|$)/.test(req.path))return;
  const start=performance.now();
  const path=['/gateway/products','/gateway/orders','/gateway/health'].includes(req.path)?req.path:'/gateway/(unknown)';
  res.on('finish',()=>db.prepare('INSERT INTO requests(method,path,status,client,mode,duration) VALUES(?,?,?,?,?,?)').run(req.method,path,res.statusCode,req.apiClient?.name||'Anonymous',req.mode||'None',Math.max(0,Math.round(performance.now()-start))));
},schema:`
CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY,name TEXT NOT NULL,secret_hash TEXT NOT NULL,scopes TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY,method TEXT NOT NULL,path TEXT NOT NULL,status INTEGER NOT NULL,client TEXT NOT NULL,mode TEXT NOT NULL,duration INTEGER NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,product TEXT NOT NULL,quantity INTEGER NOT NULL,client TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`});
const SCOPES=['products:read','orders:write','health:read'];
db.prepare('INSERT OR IGNORE INTO settings VALUES(?,?)').run('jwt-secret',random(48));
const jwtSecret=db.prepare('SELECT value FROM settings WHERE key=?').get('jwt-secret').value;
const enc=obj=>Buffer.from(JSON.stringify(obj)).toString('base64url');
const signature=data=>createHmac('sha256',jwtSecret).update(data).digest('base64url');
function sign(client){
  const now=Math.floor(Date.now()/1000);
  const data=enc({alg:'HS256',typ:'JWT'})+'.'+enc({iss:'local-gateway',aud:'local-services',sub:client.id,scope:client.scopes,iat:now,exp:now+900,jti:random(12)});
  return data+'.'+signature(data);
}
function verify(token){
  try{
    if(token.length>4096)return null;
    const parts=token.split('.');
    if(parts.length!==3||!same(signature(parts[0]+'.'+parts[1]),parts[2]))return null;
    const h=JSON.parse(Buffer.from(parts[0],'base64url')), p=JSON.parse(Buffer.from(parts[1],'base64url')),now=Math.floor(Date.now()/1000);
    if(h.alg!=='HS256'||p.iss!=='local-gateway'||p.aud!=='local-services'||typeof p.sub!=='string'||!Number.isInteger(p.exp)||p.exp<=now||p.iat>now||typeof p.scope!=='string')return null;
    const c=db.prepare('SELECT * FROM clients WHERE id=? AND active=1').get(p.sub);
    if(!c)return null;
    return {...c,scopes:c.scopes.split(' ').filter(s=>p.scope.split(' ').includes(s)).join(' ')};
  }catch{return null;}
}
function clientKey(raw){
  if(typeof raw!=='string'||raw.length>180)return null;
  const [id,secret,...rest]=raw.split('.');
  if(!id||!secret||rest.length)return null;
  const c=db.prepare('SELECT * FROM clients WHERE id=? AND active=1').get(id);
  return c&&same(c.secret_hash,digest(secret))?c:null;
}
app.get('/api/clients',auth,admin,(req,res)=>res.json(db.prepare('SELECT id,name,scopes,active,created_at FROM clients ORDER BY created_at DESC').all()));
app.post('/api/clients',auth,admin,csrf,(req,res)=>{
  const name=clean(req.body?.name,2,80),scopes=req.body?.scopes;
  if(!name||!Array.isArray(scopes)||!scopes.length||!scopes.every(s=>SCOPES.includes(s)))return fail(res,400,'Provide a client name and at least one valid scope.');
  const id='client_'+random(9),secret=random(32),scope=[...new Set(scopes)].join(' ');
  db.prepare('INSERT INTO clients(id,name,secret_hash,scopes) VALUES(?,?,?,?)').run(id,name,digest(secret),scope);
  audit(req.user.email,'CLIENT_CREATED',name+' ('+id+')');
  res.status(201).json({id,name,scopes:scope,secret,apiKey:id+'.'+secret});
});
app.post('/api/clients/:id/revoke',auth,admin,csrf,(req,res)=>{
  const c=db.prepare('SELECT * FROM clients WHERE id=? AND active=1').get(req.params.id);
  if(!c)return fail(res,404,'Active client not found.');
  db.prepare('UPDATE clients SET active=0 WHERE id=?').run(c.id);
  audit(req.user.email,'CLIENT_REVOKED',c.name+' ('+c.id+')');
  res.json({message:'Client revoked. Its API keys and JWTs are now invalid.'});
});
app.get('/api/requests',auth,admin,(req,res)=>{
  const status=String(req.query.status||'');
  const rows=status&&/^[2345]xx$/.test(status)?db.prepare('SELECT * FROM requests WHERE status>=? AND status<? ORDER BY id DESC LIMIT 150').all(+status[0]*100,(+status[0]+1)*100):db.prepare('SELECT * FROM requests ORDER BY id DESC LIMIT 150').all();
  res.json(rows);
});
app.get('/api/overview',auth,admin,(req,res)=>{
  const counts=db.prepare('SELECT COUNT(*) total, SUM(CASE WHEN status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) successful, SUM(CASE WHEN status>=400 THEN 1 ELSE 0 END) blocked, SUM(CASE WHEN status=429 THEN 1 ELSE 0 END) limited, ROUND(AVG(duration),1) latency FROM requests').get();
  res.json({...counts,clients:db.prepare('SELECT COUNT(*) n FROM clients WHERE active=1').get().n,statuses:db.prepare('SELECT status,COUNT(*) n FROM requests GROUP BY status ORDER BY status').all(),routes:db.prepare('SELECT path,COUNT(*) n FROM requests GROUP BY path ORDER BY n DESC LIMIT 6').all(),recent:db.prepare('SELECT * FROM requests ORDER BY id DESC LIMIT 8').all()});
});
const tokenLimit=rateLimiter({windowMs:60000,limit:25});
app.post('/oauth/token',tokenLimit,(req,res)=>{
  const header=req.get('Authorization')||'';
  if(req.body?.grant_type!=='client_credentials')return fail(res,400,'Only client_credentials is supported.');
  let c=null;
  if(header.startsWith('Basic ')){
    const parts=Buffer.from(header.slice(6),'base64').toString('utf8').split(':');
    if(parts.length===2)c=clientKey(parts[0]+'.'+parts[1]);
  }
  if(!c){res.set('WWW-Authenticate','Basic realm="gateway"');return fail(res,401,'Invalid client credentials.');}
  const requested=req.body.scope;
  if(requested!==undefined){
    if(typeof requested!=='string'||!requested.trim()||!requested.split(' ').every(s=>c.scopes.split(' ').includes(s)))return fail(res,400,'Invalid scope.');
    c={...c,scopes:requested};
  }
  audit(c.id,'TOKEN_ISSUED','Client credentials grant');
  res.json({access_token:sign(c),token_type:'Bearer',expires_in:900,scope:c.scopes});
});
const upstreamSecret=random();
const service=express();
service.disable('x-powered-by');
service.use(express.json({limit:'32kb'}));
service.use((req,res,next)=>same(req.get('X-Internal-Secret')||'',upstreamSecret)?next():fail(res,403,'Internal service only.'));
const products=[{id:'P-101',name:'Network sensor',price:1299},{id:'P-102',name:'Security key',price:2499},{id:'P-103',name:'Access reader',price:1899}];
service.get('/products',(req,res)=>res.json({service:'catalog',products}));
service.get('/health',(req,res)=>res.json({service:'demo-upstream',status:'healthy'}));
service.post('/orders',(req,res)=>{
  const result=db.prepare('INSERT INTO orders(product,quantity,client) VALUES(?,?,?)').run(req.body.product,req.body.quantity,req.get('X-Client-Id'));
  res.status(201).json({orderId:Number(result.lastInsertRowid),product:req.body.product,quantity:req.body.quantity,status:'accepted'});
});
const upstream=service.listen(0,'127.0.0.1');
await new Promise((resolve,reject)=>{upstream.once('listening',resolve);upstream.once('error',reject);});
const upstreamURL='http://127.0.0.1:'+upstream.address().port;
const routeMap={'GET /products':'products:read','POST /orders':'orders:write','GET /health':'health:read'};
app.use('/gateway',rateLimiter({windowMs:60000,limit:120}));
app.use('/gateway',(req,res,next)=>{
  const raw=req.get('X-API-Key'), bearer=req.get('Authorization');
  if(raw&&bearer)return fail(res,400,'Use one authentication method at a time.');
  if(raw){req.apiClient=clientKey(raw);req.mode='API key';}
  else if(bearer?.startsWith('Bearer ')){req.apiClient=verify(bearer.slice(7));req.mode='JWT';}
  if(!req.apiClient)return fail(res,401,'Valid API key or bearer token required.');
  next();
});
app.use('/gateway',rateLimiter({windowMs:60000,limit:10,key:req=>req.apiClient.id}));
app.use('/gateway',async(req,res)=>{
  const scope=routeMap[req.method+' '+req.path];
  if(!scope)return fail(res,404,'Gateway route not found.');
  if(!req.apiClient.scopes.split(' ').includes(scope))return fail(res,403,'Missing required scope: '+scope);
  if(Object.keys(req.query).length)return fail(res,400,'Query parameters are not supported.');
  let body;
  if(req.method==='POST'){
    if(!req.is('application/json'))return fail(res,415,'Content-Type application/json required.');
    const {product,quantity}=req.body||{};
    if(!products.some(p=>p.id===product)||!Number.isInteger(quantity)||quantity<1||quantity>100||Object.keys(req.body||{}).some(k=>!['product','quantity'].includes(k)))return fail(res,400,'Use a valid product ID and integer quantity from 1 to 100.');
    body=JSON.stringify({product,quantity});
  }
  try{
    const result=await fetch(upstreamURL+req.path,{method:req.method,headers:{'Content-Type':'application/json','X-Internal-Secret':upstreamSecret,'X-Client-Id':req.apiClient.id},body,signal:AbortSignal.timeout(4000)});
    res.status(result.status).json(await result.json());
  }catch{fail(res,502,'Upstream service unavailable.');}
});
finish();
const port=Number(process.env.PORT||3009);
const listener=app.listen(port,process.env.HOST||'127.0.0.1',()=>console.log('API Gateway ready at http://localhost:'+listener.address().port));
