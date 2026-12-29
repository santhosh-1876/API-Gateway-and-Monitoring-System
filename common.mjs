import express from 'express';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scryptSync, timingSafeEqual, createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const random = (n=32) => randomBytes(n).toString('base64url');
export const digest = value => createHash('sha256').update(value).digest('hex');
export const same = (a,b) => {
  const x=Buffer.from(String(a)), y=Buffer.from(String(b));
  return x.length===y.length && timingSafeEqual(x,y);
};
export const fail = (res,status,message) => res.status(status).json({error:message});
export const clean = (v,min,max) => typeof v==='string' && v.trim().length>=min && v.trim().length<=max ? v.trim() : null;
export function passwordHash(password){
  const salt=random(16);
  return salt+':'+scryptSync(password,salt,64).toString('hex');
}
function passwordMatches(password, stored){
  const [salt,hash]=stored.split(':');
  return same(scryptSync(password,salt,64).toString('hex'),hash);
}
export function rateLimiter({windowMs,limit,key=req=>req.ip}){
  const buckets=new Map();
  let nextCleanup=0;
  return (req,res,next)=>{
    const now=Date.now();
    if(now>nextCleanup){
      for(const [k,v] of buckets) if(v.until<=now) buckets.delete(k);
      nextCleanup=now+windowMs;
    }
    const id=key(req), old=buckets.get(id);
    const b=old && old.until>now?old:{until:now+windowMs,count:0};
    b.count++; buckets.set(id,b);
    res.set('RateLimit-Limit',String(limit));
    res.set('RateLimit-Remaining',String(Math.max(0,limit-b.count)));
    res.set('RateLimit-Reset',String(Math.ceil((b.until-now)/1000)));
    if(b.count>limit){res.set('Retry-After',String(Math.ceil((b.until-now)/1000)));return fail(res,429,'Rate limit reached. Try again shortly.');}
    next();
  };
}
export function setup({name, registration=false, folder, schema='', beforeBody}){
  const dataPath=process.env.DB_PATH || resolve(folder,'data','app.sqlite');
  if(dataPath!==':memory:') mkdirSync(dirname(dataPath),{recursive:true});
  const db=new DatabaseSync(dataPath);
  db.exec(`PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','reporter')), created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,csrf TEXT NOT NULL,expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    ${schema}`);
  const audit=(actor,action,detail='')=>db.prepare('INSERT INTO audit(actor,action,detail) VALUES(?,?,?)').run(actor,action,detail);
  const adminEmail=(process.env.ADMIN_EMAIL||'admin@example.com').toLowerCase();
  if(!db.prepare("SELECT id FROM users WHERE role='admin'").get()){
    const password=process.env.ADMIN_PASSWORD || random(15);
    if(password.length<12) throw new Error('ADMIN_PASSWORD must be at least 12 characters.');
    db.prepare("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'admin')").run('Administrator',adminEmail,passwordHash(password));
    console.log(`\nFirst-run admin for ${name}: ${adminEmail}\nPassword: ${process.env.ADMIN_PASSWORD?'(from ADMIN_PASSWORD)':password}\nSave this password before closing the terminal.\n`);
  }
  const dummyHash=passwordHash(random());
  const app=express();
  app.disable('x-powered-by');
  app.use((req,res,next)=>{
    res.set({
      'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
      'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
      'Permissions-Policy':'camera=(), microphone=(), geolocation=()'
    });
    if(process.env.COOKIE_SECURE==='true') res.set('Strict-Transport-Security','max-age=31536000');
    if(req.path.startsWith('/api/')||req.path.startsWith('/gateway/')||req.path.startsWith('/oauth/'))res.set('Cache-Control','no-store');
    next();
  });
  if(beforeBody) app.use((req,res,next)=>{beforeBody(req,res,db);next();});
  app.use(express.json({limit:'32kb'}));
  app.use(express.urlencoded({extended:false,limit:'8kb'}));
  const originCheck=(req,res,next)=>{
    const origin=req.get('Origin');
    if(origin){
      const expected=process.env.PUBLIC_ORIGIN || `${process.env.COOKIE_SECURE==='true'?'https':'http'}://${req.get('Host')}`;
      if(origin!==expected)return fail(res,403,'Cross-origin request blocked.');
    }
    next();
  };
  const sessionCookie='prototype_session';
  const getCookie=req=>(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(sessionCookie+'='))?.slice(sessionCookie.length+1);
  const cookieOptions={httpOnly:true,secure:process.env.COOKIE_SECURE==='true',sameSite:'strict',path:'/',maxAge:8*3600000};
  app.use((req,res,next)=>{
    const token=getCookie(req);
    if(token && token.length<=100){
      const hash=digest(token);
      const s=db.prepare('SELECT s.csrf,s.expires,u.id,u.name,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?').get(hash,Date.now());
      if(s){req.user={id:s.id,name:s.name,email:s.email,role:s.role};req.csrf=s.csrf;req.sessionHash=hash;}
    }
    next();
  });
  const auth=(req,res,next)=>req.user?next():fail(res,401,'Sign in required.');
  const admin=(req,res,next)=>req.user?.role==='admin'?next():fail(res,403,'Administrator access required.');
  const csrf=(req,res,next)=>{
    if(!req.csrf || !same(req.get('X-CSRF-Token')||'',req.csrf))return fail(res,403,'Invalid CSRF token.');
    originCheck(req,res,next);
  };
  const authLimit=rateLimiter({windowMs:15*60000,limit:20});
  app.get('/api/session',(req,res)=>res.json({user:req.user||null,csrf:req.csrf||null,registration}));
  app.post('/api/auth/login',originCheck,authLimit,(req,res)=>{
    const email=clean(req.body?.email,3,254)?.toLowerCase(), password=typeof req.body?.password==='string'&&req.body.password.length>=1&&req.body.password.length<=128?req.body.password:null;
    if(!email||!password)return fail(res,400,'Enter your email and password.');
    const user=db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if(!passwordMatches(password,user?.password||dummyHash)||!user){
      audit('anonymous','LOGIN_FAILED','Invalid credentials');return fail(res,401,'Invalid email or password.');
    }
    if(req.sessionHash)db.prepare('DELETE FROM sessions WHERE token=?').run(req.sessionHash);
    db.prepare('DELETE FROM sessions WHERE expires<=?').run(Date.now());
    const token=random(), csrfToken=random();
    db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(digest(token),user.id,csrfToken,Date.now()+8*3600000);
    res.cookie(sessionCookie,token,cookieOptions);
    audit(user.email,'LOGIN','Signed in');
    res.json({user:{id:user.id,name:user.name,email:user.email,role:user.role},csrf:csrfToken});
  });
  if(registration)app.post('/api/auth/register',originCheck,authLimit,(req,res)=>{
    const name=clean(req.body?.name,2,80),email=clean(req.body?.email,3,254)?.toLowerCase(),password=typeof req.body?.password==='string'&&req.body.password.length>=12&&req.body.password.length<=128?req.body.password:null;
    if(!name||!email||!/^\S+@\S+\.\S+$/.test(email)||!password)return fail(res,400,'Use a valid name, email, and password of 12–128 characters.');
    if(db.prepare('SELECT id FROM users WHERE email=?').get(email))return fail(res,409,'Account already exists.');
    db.prepare("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'reporter')").run(name,email,passwordHash(password));
    audit(email,'REGISTER','Reporter account created');res.status(201).json({message:'Account created. Sign in to continue.'});
  });
  app.post('/api/auth/logout',auth,csrf,(req,res)=>{
    db.prepare('DELETE FROM sessions WHERE token=?').run(req.sessionHash);
    res.clearCookie(sessionCookie,{httpOnly:true,sameSite:'strict',secure:cookieOptions.secure,path:'/'});
    audit(req.user.email,'LOGOUT','Signed out');res.json({message:'Signed out.'});
  });
  app.get('/api/audit',auth,admin,(req,res)=>res.json(db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 100').all()));
  const finish=()=>{
    app.use(express.static(resolve(folder,'public'),{index:'index.html',dotfiles:'deny'}));
    app.use((req,res)=>fail(res,404,'Not found.'));
    app.use((err,req,res,next)=>{
      if(res.headersSent)return next(err);
      if(err.type==='entity.too.large')return fail(res,413,'Request body is too large.');
      if(err instanceof SyntaxError && err.status===400)return fail(res,400,'Malformed request body.');
      console.error(err);return fail(res,500,'Internal server error.');
    });
  };
  return {app,db,audit,auth,admin,csrf,finish};
}
export const here = url=>dirname(fileURLToPath(url));
