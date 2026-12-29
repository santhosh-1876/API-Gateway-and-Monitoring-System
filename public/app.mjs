import {$,esc,fmt,pill,stat,table,bars,panel,heading,action,api,msg,formData,field,input,options,formMessage,auditTable,boot} from './ui.mjs';
const nav=()=>[{id:'overview',icon:'▦',label:'Overview'},{id:'clients',icon:'◇',label:'API clients'},{id:'sandbox',icon:'▷',label:'Request console'},{id:'requests',icon:'≡',label:'Request history'},{id:'audit',icon:'◷',label:'Audit log'}];
let generated=null,selectedStatus='',lastKey='',lastId='',lastSecret='',lastToken='';
const requestTable=rows=>table(['Time','Method / route','Status','Client','Auth','Latency'],rows.map(r=>[esc(fmt(r.created_at)),'<strong>'+esc(r.method)+'</strong><div class="code">'+esc(r.path)+'</div>',pill(r.status,r.status<300?'ok':r.status===429?'warn':'bad'),esc(r.client),esc(r.mode),esc(r.duration)+' ms']));
const clientTable=rows=>table(['Client','Client ID','Scopes','Status','Action'],rows.map(r=>[esc(r.name),'<span class="code">'+esc(r.id)+'</span>',esc(r.scopes),pill(r.active?'Active':'Revoked',r.active?'ok':'bad'),r.active?action('Revoke','revoke:'+r.id,'danger small-btn'):'—']));
const paths=['GET /gateway/products','POST /gateway/orders','GET /gateway/health','GET /gateway/unknown'];
async function render(view,el){
  if(view==='overview'){
    const d=await api('/api/overview');
    el.innerHTML=heading('Gateway overview','Monitor traffic, authentication, and service activity.',action('Refresh','refresh'))+'<div class="stats">'+stat('Total requests',d.total,'All recorded gateway traffic')+stat('Successful',d.successful,'HTTP 2xx responses')+stat('Errors / blocked',d.blocked,'HTTP 4xx and 5xx')+stat('Active API clients',d.clients,'Authorized integrations')+'</div><div class="two-col">'+panel('Response codes',bars(d.statuses,'status'),'Request volume by HTTP status')+panel('Gateway routes',bars(d.routes.map(r=>({...r,path:r.path.replace('/gateway/','')})),'path'),'All recorded requests')+'</div><div class="stats">'+stat('Rate limited',d.limited,'HTTP 429 responses')+stat('Average latency',(d.latency??0)+' ms','Gateway processing time')+'</div>'+panel('Recent requests',requestTable(d.recent));
  }else if(view==='clients'){
    const rows=await api('/api/clients');
    el.innerHTML=heading('API clients','Issue credentials, define permissions, and revoke access.')+formMessage+'<div class="two-col wide-left">'+panel('Registered clients',clientTable(rows))+panel('Create API client','<form id="create-client">'+field('Client name','name',input('name','e.g. Inventory service'))+'<h3>Permissions</h3><div class="spaced"><label><input type="checkbox" name="scope" value="products:read" checked> Read products</label><br><label><input type="checkbox" name="scope" value="orders:write" checked> Create orders</label><br><label><input type="checkbox" name="scope" value="health:read" checked> Read service health</label></div><button class="btn full spaced" type="submit">Generate credentials</button></form>','Choose the minimum scopes needed.')+'</div>'+
    (generated?panel('New client credentials','<p class="muted">Save these now. Secrets are stored as hashes and cannot be retrieved later. They are available for the request console in this browser until refresh.</p><pre class="pre">Client ID: '+esc(generated.id)+'\nClient secret: '+esc(generated.secret)+'\nAPI key: '+esc(generated.apiKey)+'</pre><div class="actions">'+action('Copy API key','copy-key')+action('Hide credentials','hide-credentials')+'</div>'):'');
  }else if(view==='sandbox'){
    el.innerHTML=heading('Request console','Test real gateway routes using API keys, JWTs, or no credentials.')+formMessage+'<div class="two-col">'+panel('Send gateway request','<form id="gateway-form">'+field('Route','route','<select name="route">'+options(paths)+'</select>')+field('Authentication','mode','<select name="mode">'+options(['API key','JWT Bearer','None'])+'</select>')+field('API key or bearer token','credential','<input name="credential" placeholder="Paste credential" value="'+esc(lastKey)+'">')+field('JSON body (POST only)','body','<textarea name="body">{"product":"P-101","quantity":1}</textarea>')+'<div class="actions"><button type="submit" class="btn">Send request</button>'+action('Use latest API key','use-key')+action('Use latest JWT','use-jwt')+'</div></form>')+panel('OAuth 2.0 token','<form id="token-form">'+field('Client ID','id',input('id','client_…','text',lastId))+field('Client secret','secret',input('secret','Client secret','password',lastSecret))+'<button type="submit" class="btn">Request JWT</button></form><p class="small muted spaced">Client credentials grant; token expires after 15 minutes. This local demo is not a complete OAuth identity provider.</p>')+'</div>'+panel('Response','<pre class="pre" id="response">Send a request to inspect the response.</pre>')+panel('Demonstrate the security controls','<ol class="check-list"><li>Send a request with authentication set to None → 401.</li><li>Create a scoped client and request a permitted route → 200.</li><li>Try an ungranted route → 403.</li><li>Send invalid order JSON → 400.</li><li>Send more than 10 gateway calls per client in a minute → 429.</li><li>Revoke a client → both its API key and JWT stop working.</li></ol>');
  }else if(view==='requests'){
    const rows=await api('/api/requests'+(selectedStatus?'?status='+selectedStatus:''));
    el.innerHTML=heading('Request history','Inspect status, authentication method, and gateway latency.',action('Refresh','refresh'))+formMessage+panel('Recorded traffic','<form class="search-row" id="filter"><select name="status"><option value="">All status codes</option>'+['2xx','4xx','5xx'].map(s=>'<option'+(s===selectedStatus?' selected':'')+'>'+s+'</option>').join('')+'</select><button type="submit" class="btn secondary">Filter</button></form>'+requestTable(rows));
  }else if(view==='audit'){
    el.innerHTML=heading('Audit log','Review account and credential management activity.',action('Refresh','refresh'))+panel('Security events',auditTable(await api('/api/audit')));
  }
}
async function handleAction(cmd,{draw}){
  if(cmd.startsWith('revoke:')){if(!confirm('Revoke this client? All its credentials will stop working.'))return;await api('/api/clients/'+cmd.slice(7)+'/revoke',{method:'POST'});await draw();msg('Client revoked.');}
  if(cmd==='hide-credentials'){generated=null;await draw();}
  if(cmd==='copy-key'){await navigator.clipboard.writeText(generated.apiKey);msg('API key copied.');}
  if(cmd==='use-key'||cmd==='use-jwt'){const value=cmd==='use-key'?lastKey:lastToken;if(!value)return msg('Generate the credential first.',true);$('#gateway-form [name=credential]').value=value;$('#gateway-form [name=mode]').value=cmd==='use-key'?'API key':'JWT Bearer';}
}
async function handleSubmit(form,{draw}){
  const d=formData(form);
  if(form.getAttribute('id')==='create-client'){
    generated=await api('/api/clients',{method:'POST',body:{name:d.name,scopes:new FormData(form).getAll('scope')}});
    lastKey=generated.apiKey;lastId=generated.id;lastSecret=generated.secret;lastToken='';await draw();msg('Client created. Copy the credentials below.');
  }else if(form.getAttribute('id')==='filter'){selectedStatus=d.status;await draw();}
  else if(form.getAttribute('id')==='token-form'){
    const result=await fetch('/oauth/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Authorization:'Basic '+btoa(d.id+':'+d.secret)},body:'grant_type=client_credentials'});
    const json=await result.json();$('#response').textContent='HTTP '+result.status+'\n'+JSON.stringify(json,null,2);
    if(result.ok){lastToken=json.access_token;$('#gateway-form [name=mode]').value='JWT Bearer';$('#gateway-form [name=credential]').value=lastToken;msg('JWT obtained. Send a request with it.');}
  }else if(form.getAttribute('id')==='gateway-form'){
    const [method,path]=d.route.split(' '),headers={};let body;
    if(d.mode==='API key')headers['X-API-Key']=d.credential;
    if(d.mode==='JWT Bearer')headers.Authorization='Bearer '+d.credential;
    if(method==='POST'){headers['Content-Type']='application/json';body=d.body;}
    const start=performance.now(),result=await fetch(path,{method,headers,body});
    const json=await result.json();
    $('#response').textContent='HTTP '+result.status+' · '+Math.round(performance.now()-start)+' ms\nRate limit remaining: '+(result.headers.get('RateLimit-Remaining')??'—')+'\n'+JSON.stringify(json,null,2);
  }
}
boot({brand:'Gatewatch',headline:'Secure every API request.',description:'An API gateway and monitoring workspace for authentication, access control, rate limiting and service visibility.',nav,render,handleAction,handleSubmit,onLogout:()=>{generated=null;lastKey=lastId=lastSecret=lastToken='';selectedStatus='';}});
