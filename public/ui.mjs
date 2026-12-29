export const $=s=>document.querySelector(s);
export const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export const fmt=v=>v?new Date(v.replace(' ','T')+'Z').toLocaleString():'—';
export const pill=(value,kind='')=>'<span class="pill '+kind+'">'+esc(value)+'</span>';
export const stat=(label,value,note='')=>'<div class="stat"><div class="label">'+esc(label)+'</div><div class="value">'+esc(value??0)+'</div><div class="note">'+esc(note)+'</div></div>';
export const empty=text=>'<div class="empty">'+esc(text)+'</div>';
export const table=(headers,rows)=>rows.length?'<div class="table-wrap"><table><thead><tr>'+headers.map(x=>'<th>'+esc(x)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(row=>'<tr>'+row.map(cell=>'<td>'+cell+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>':empty('No records yet.');
export const bars=(rows,label)=>rows.length?rows.map(r=>'<div class="bar-row"><span>'+esc(r[label])+'</span><div class="track"><div class="bar" data-level="'+Math.round((r.n/Math.max(1,...rows.map(x=>x.n)))*10)*10+'"></div></div><strong>'+esc(r.n)+'</strong></div>').join(''):empty('No activity yet.');
export const panel=(title,body,subtitle='')=>'<section class="panel"><div class="panel-heading"><div><h2>'+esc(title)+'</h2>'+(subtitle?'<p>'+esc(subtitle)+'</p>':'')+'</div></div>'+body+'</section>';
export const heading=(title,sub,action='')=>'<div class="heading"><div><h1>'+esc(title)+'</h1><p>'+esc(sub)+'</p></div>'+action+'</div>';
export const action=(label,cmd,classes='secondary')=>'<button type="button" class="btn '+classes+'" data-action="'+esc(cmd)+'">'+esc(label)+'</button>';
export let currentUser=null,csrf=null;
export async function api(path,{method='GET',body,headers={}}={}){
  const h={...headers};
  if(body!==undefined)h['Content-Type']='application/json';
  if(method!=='GET'&&csrf)h['X-CSRF-Token']=csrf;
  const response=await fetch(path,{method,headers:h,...(body!==undefined?{body:JSON.stringify(body)}:{})});
  const data=await response.json();
  if(!response.ok)throw Error(data.error||'Request failed.');
  return data;
}
export function msg(text,error=false,selector='#message'){
  const e=$(selector);if(!e)return;e.textContent=text;e.className='message'+(error?' error':'');e.hidden=false;
}
export const formData=form=>Object.fromEntries(new FormData(form));
export function options(items,value){return items.map(x=>'<option'+(x===value?' selected':'')+'>'+esc(x)+'</option>').join('');}
export const field=(label,name,html)=>'<label class="field">'+esc(label)+html+'</label>';
export const input=(name,placeholder='',type='text',value='')=>'<input name="'+esc(name)+'" type="'+type+'" placeholder="'+esc(placeholder)+'" value="'+esc(value)+'" required>';
export const formMessage='<div id="message" class="message" hidden></div>';
export const auditTable=rows=>table(['Time','Actor','Action','Detail'],rows.map(r=>[esc(fmt(r.created_at)),esc(r.actor),'<span class="code">'+esc(r.action)+'</span>',esc(r.detail)]));
export async function boot({brand,headline,description,nav,render,handleAction,handleSubmit,onLogout=()=>{},register=false}){
  const mount=$('#app');let view='overview';
  let registration=false;
  async function switchView(next){view=next;await draw();}
  function loginPage(){
    mount.innerHTML='<div class="auth-page"><section class="auth-intro"><div class="brand"><span class="brand-mark">◆</span>'+esc(brand)+'</div><div><h1>'+esc(headline)+'</h1><p>'+esc(description)+'</p></div><div class="auth-foot">WEB APPLICATION SECURITY · COLLEGE PROJECT</div></section><section class="auth-form"><div class="auth-card"><h2>'+(registration?'Create account':'Welcome back')+'</h2><p class="muted">'+(registration?'Register as an incident reporter.':'Sign in to access your workspace.')+'</p><form id="auth-form">'+formMessage+(registration?field('Full name','name',input('name','Your name')):'')+field('Email address','email',input('email','name@example.com','email'))+field('Password','password','<input name="password" type="password" autocomplete="'+(registration?'new-password':'current-password')+'" placeholder="'+(registration?'At least 12 characters':'Enter password')+'" required maxlength="128">')+'<button class="btn full" type="submit">'+(registration?'Create account':'Sign in')+'</button></form>'+(register?'<p class="spaced muted">'+(registration?'Already registered? ':'New reporter? ')+'<button class="link-btn" data-action="toggle-register">'+(registration?'Sign in':'Create an account')+'</button></p>':'')+'<p class="small muted spaced">Administrator credentials are printed in the terminal on first launch.</p></div></section></div>';
  }
  async function draw(){
    if(!currentUser){loginPage();return;}
    const available=nav(currentUser);if(!available.some(n=>n.id===view))view='overview';
    mount.innerHTML='<div class="shell"><aside class="sidebar"><div class="brand"><span class="brand-mark">◆</span>'+esc(brand)+'</div><div><div class="nav-label">Workspace</div><nav class="nav">'+available.map(n=>'<button data-view="'+esc(n.id)+'" class="'+(view===n.id?'active':'')+'"><span class="nav-icon">'+esc(n.icon)+'</span>'+esc(n.label)+'</button>').join('')+'</nav></div><div class="sidebar-bottom"><div class="identity"><span class="avatar">'+esc(currentUser.name[0].toUpperCase())+'</span><div><strong>'+esc(currentUser.name)+'</strong><div class="small">'+esc(currentUser.role)+'</div></div></div><button class="signout" data-action="logout">↪ Sign out</button></div></aside><main class="main"><header class="topbar"><span class="crumb">'+esc(brand)+' / '+esc(available.find(n=>n.id===view)?.label)+'</span><span class="status-dot">Local workspace</span></header><div id="content">Loading…</div></main></div>';
    try{await render(view,$('#content'),switchView);}catch(e){const content=$('#content');if(content)content.innerHTML='<div class="message error">'+esc(e.message)+'</div>';}
  }
  mount.addEventListener('click',async e=>{
    const b=e.target.closest('button');if(!b)return;
    if(b.dataset.view){await switchView(b.dataset.view);return;}
    const cmd=b.dataset.action;if(!cmd)return;
    try{
      if(cmd==='toggle-register'){registration=!registration;loginPage();}
      else if(cmd==='logout'){await api('/api/auth/logout',{method:'POST'});onLogout();currentUser=null;csrf=null;registration=false;view='overview';loginPage();}
      else if(cmd==='refresh')await draw();
      else await handleAction(cmd,{view,draw,switchView,button:b});
    }catch(e){msg(e.message,true);}
  });
  mount.addEventListener('submit',async e=>{
    e.preventDefault();const form=e.target,button=form.querySelector('button[type=submit]');
    if(button)button.disabled=true;
    try{
      if(form.getAttribute('id')==='auth-form'){
        const d=formData(form);
        if(registration){await api('/api/auth/register',{method:'POST',body:d});registration=false;loginPage();msg('Account created. Sign in to continue.');}
        else{const s=await api('/api/auth/login',{method:'POST',body:d});currentUser=s.user;csrf=s.csrf;view='overview';await draw();}
      }else await handleSubmit(form,{view,draw,switchView});
    }catch(e){msg(e.message,true);}finally{if(button)button.disabled=false;}
  });
  try{const s=await api('/api/session');currentUser=s.user;csrf=s.csrf;await draw();}catch(e){loginPage();msg('Unable to reach server: '+e.message,true);}
}
