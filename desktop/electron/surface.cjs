// One-click, bounded surface assessment. Only an exact, user-authorized URL is
// requested. Discovered URLs and network resources are inventoried, never visited.
const http=require('node:http');
const https=require('node:https');
const {normalizeUrl,evaluate}=require('./audit.cjs');
const MAX_BODY=256*1024;
const COVERAGE_NOT_TESTED=[
 'SQL injection and database behavior','XSS execution and DOM behavior','Command/template injection',
 'File inclusion and file upload behavior','SSRF and internal service behavior','API/GraphQL authorization',
 'IDOR and business-logic authorization','JWT and authenticated session validation','Exposed files, secrets and backup discovery',
 'Port/service scanning and CVE verification'
];
function request(raw,signal){
 return new Promise((resolve,reject)=>{
  let req,timer,settled=false;
  const finish=(fn,value)=>{if(settled)return;settled=true;clearTimeout(timer);fn(value);};
  const transport=raw.startsWith('https:')?https:http;
  req=transport.request(raw,{method:'GET',agent:false,signal,headers:{'User-Agent':'RASK/0.3 Authorized-Surface-Audit','Accept':'text/html,application/json;q=0.9,*/*;q=0.1','Accept-Encoding':'identity'}},res=>{
   const cert=typeof res.socket.getPeerCertificate==='function'?res.socket.getPeerCertificate():null;
   const chunks=[];let length=0;
   const done=()=>finish(resolve,{status:res.statusCode||0,headers:res.headers,expires:cert?.valid_to||null,body:Buffer.concat(chunks).toString('utf8'),truncated:length>=MAX_BODY});
   if(res.statusCode<200||res.statusCode>=300 || (res.headers['content-encoding'] && res.headers['content-encoding']!=='identity')) {done();res.destroy();return;}
   res.on('data',chunk=>{const remaining=MAX_BODY-length;if(remaining>0){const b=chunk.subarray(0,remaining);chunks.push(b);length+=b.length;}if(length>=MAX_BODY){done();res.destroy();}});
   res.on('end',done);
   res.on('error',e=>finish(reject,e));res.on('aborted',()=>finish(reject,new Error('Response interrupted.')));
  });
  timer=setTimeout(()=>req.destroy(new Error('Surface assessment timed out after 12 seconds.')),12000);
  req.on('error',e=>finish(reject,e));req.end();
 });
}
function headerValue(headers,key){return String(headers[key]||'');}
function attr(node,key){return node?.attrs?.find(a=>a.name===key)?.value;}
function nodes(root){const stack=[root];const out=[];while(stack.length){const node=stack.pop();if(node.tagName)out.push(node);if(node.childNodes)for(let i=node.childNodes.length-1;i>=0;i--)stack.push(node.childNodes[i]);}return out;}
function link(raw,base){if(!raw)return null;try{const u=new URL(raw,base);if(['http:','https:'].includes(u.protocol)&&!u.username&&!u.password)return u;}catch{}return null;}
async function inspect(url,response){
 url=normalizeUrl(url);
 const target=new URL(url),base=evaluate(url,response),findings=[...base.findings],checks=[...base.checks],observations=[...base.observations.filter(x=>!x.startsWith('One GET request'))];
 const coverage=[
  {category:'HTTP transport & TLS',state:base.status==='completed'?'Checked':'Limited'},
  {category:'Response security headers',state:base.status==='completed'?'Checked':'Limited'}
 ];
 const add=(key,title,severity,evidence,remediation,confidence='Moderate')=>findings.push({key,title,severity,evidence,remediation,confidence});
 const record=(label,applicable,needsReview)=>checks.push({label,outcome:!applicable?'Not applicable':needsReview?'Review':'Pass'});
 if(base.status!=='completed')return {...base,coverage:[...coverage,...COVERAGE_NOT_TESTED.map(category=>({category,state:'Not tested'}))],message:'All-in-one surface assessment: limited response'};
 const headers=response.headers||{};
 const cookies=Array.isArray(headers['set-cookie'])?headers['set-cookie']:headers['set-cookie']?[headers['set-cookie']]:[];
 let cookieSecure=0,cookieHttpOnly=0,cookieSameSite=0;
 for(const value of cookies){
  const flags=String(value).split(';').slice(1).map(s=>s.trim().toLowerCase());
  if(target.protocol==='https:'&&!flags.includes('secure'))cookieSecure++;
  if(!flags.includes('httponly'))cookieHttpOnly++;
  if(!flags.some(v=>v.startsWith('samesite=')))cookieSameSite++;
 }
 record('Cookie Secure attribute',cookies.length>0&&target.protocol==='https:',cookieSecure>0);
 record('Cookie HttpOnly attribute',cookies.length>0,cookieHttpOnly>0);
 record('Cookie SameSite attribute',cookies.length>0,cookieSameSite>0);
 coverage.push({category:'Cookie attributes',state:cookies.length?'Checked':'Not observed'});
 if(cookieSecure)add('cookie-secure','Cookie Secure attribute not observed','Low',cookieSecure+' response cookie(s) lack the Secure attribute. Cookie names and values were not recorded.','Require Secure for cookies that carry authentication or sensitive state.');
 if(cookieHttpOnly)add('cookie-httponly','Cookie HttpOnly attribute not observed','Info',cookieHttpOnly+' response cookie(s) lack HttpOnly; cookie purpose unknown.','Review whether cookies contain sensitive state and can use HttpOnly.','Low');
 if(cookieSameSite)add('cookie-samesite','Cookie SameSite attribute not explicit','Info',cookieSameSite+' response cookie(s) do not explicitly set SameSite. Browser defaults and application behavior vary.','Set an appropriate SameSite policy for security-sensitive cookies.','Low');
 const cors=headerValue(headers,'access-control-allow-origin');
 const credentials=headerValue(headers,'access-control-allow-credentials').toLowerCase().trim();
 const corsConflict=cors.trim()==='*'&&credentials==='true';
 record('Observed CORS policy consistency',!!cors,corsConflict);
 coverage.push({category:'CORS response policy',state:cors?'Observed':'Not observed'});
 if(corsConflict)add('cors-conflict','Wildcard CORS with credentials declared','Info','Response declares wildcard origin and credentials. Browsers do not permit credentialed wildcard reads; this is a policy configuration signal.','Review the intended CORS allowlist and credential policy.','Low');
 const server=headerValue(headers,'server')||headerValue(headers,'x-powered-by');
 coverage.push({category:'Technology disclosure indicators',state:server?'Observed':'Not observed'});
 if(server&&/\d+\.\d+/.test(server)){
  add('version-header','Version-like technology disclosure','Info','A server or framework response header contains a version-like value. The value was not retained and no CVE lookup was performed.','Review banner disclosure policies; verify patch status from authoritative asset inventory.','Low');
 }
 const contentType=headerValue(headers,'content-type');
 const htmlApplicable=/\btext\/html\b/i.test(contentType)&&!!response.body;
 let links=0,queries=0,forms=0,external=0;
 if(htmlApplicable){
  const {parse}=await import('parse5');
  const list=nodes(parse(response.body));
  let baseUrl=url;const baseTag=list.find(n=>n.tagName==='base'&&attr(n,'href'));const baseCandidate=link(attr(baseTag,'href'),url);
  if(baseCandidate)baseUrl=baseCandidate.href;
  const uniquePaths=new Set(),uniqueInputs=new Set();
  let passwordForms=0,insecureForms=0,queryPassword=0,crossForms=0,mixedActive=0,crossScripts=0,noIntegrity=0;
  for(const n of list){
   if(n.tagName==='a'){
    const u=link(attr(n,'href'),baseUrl);
    if(u?.origin===target.origin){if(uniquePaths.size<500)uniquePaths.add(u.pathname);for(const [p] of u.searchParams){if(uniqueInputs.size<500)uniqueInputs.add(u.pathname+'\0'+p);}}
    else if(u)external++;
   }
   if(n.tagName==='form'){
    forms++;
    const action=link(attr(n,'action')||url,baseUrl);
    const password=nodes(n).some(x=>x.tagName==='input'&&attr(x,'type')?.toLowerCase()==='password');
    if(password)passwordForms++;
    if(password&&action?.protocol==='http:')insecureForms++;
    if(password&&(attr(n,'method')||'get').toLowerCase()==='get')queryPassword++;
    if(password&&action&&action.origin!==target.origin)crossForms++;
   }
   const raw=n.tagName==='script'||n.tagName==='iframe'||n.tagName==='img'?attr(n,'src'):n.tagName==='link'&&attr(n,'rel')?.toLowerCase().split(/\s+/).includes('stylesheet')?attr(n,'href'):undefined;
   const resource=link(raw,baseUrl);
   if(resource){
    if(target.protocol==='https:'&&resource.protocol==='http:'&&['script','iframe','link'].includes(n.tagName))mixedActive++;
    if(n.tagName==='script'&&resource.origin!==target.origin){crossScripts++;if(!attr(n,'integrity'))noIntegrity++;}
   }
  }
  links=uniquePaths.size;queries=uniqueInputs.size;
  record('Password form transport',passwordForms>0,insecureForms>0);
  record('Password form request method',passwordForms>0,queryPassword>0);
  record('Password form destination',passwordForms>0,crossForms>0);
  record('Active mixed-content references',target.protocol==='https:',mixedActive>0);
  record('Third-party script integrity declaration',crossScripts>0,noIntegrity>0);
  if(insecureForms)add('password-http','Password form references an HTTP destination','High',insecureForms+' password form(s) reference HTTP. No form was submitted.','Serve authentication pages and submit credentials over HTTPS.');
  if(queryPassword)add('password-get','Password form declares GET submission','Medium',queryPassword+' password form(s) use GET or omit the method. No form was submitted.','Use POST over HTTPS; avoid credentials in URLs and logs.');
  if(crossForms)add('external-password','Password form references a different origin','Info',crossForms+' password form(s) reference another origin. No destination visited. Legitimate identity services can do this.','Validate approved identity-service destinations and use restrictive form-action policy.','Low');
  if(mixedActive)add('mixed-active','HTTPS page references insecure active resources','Medium',mixedActive+' script, stylesheet or iframe reference(s) use HTTP. No resources loaded.','Serve active resources over HTTPS and review mixed-content policy.');
  if(noIntegrity)add('external-sri','Third-party script integrity declaration absent','Info',noIntegrity+' external script reference(s) lack an integrity attribute. This does not prove compromise.','Review third-party dependency policy, CSP and integrity controls where applicable.','Low');
  coverage.push({category:'HTML form & resource configuration',state:response.truncated?'Partially checked':'Checked'},{category:'Same-origin endpoint & query input inventory',state:response.truncated?'Partially observed':'Observed'});
  observations.push('HTML sample: '+links+' distinct same-origin linked paths, '+queries+' distinct path/input pairs, '+forms+' form elements, '+external+' other-origin links. No linked pages or external resources requested.');
 }else coverage.push({category:'HTML form & resource configuration',state:'Not applicable'},{category:'Same-origin endpoint & query input inventory',state:'Not applicable'});
 if(/json/i.test(contentType))coverage.push({category:'API response format',state:'Observed'});
 if(response.truncated)observations.push('Response sample capped at 256 KiB. Content inspection is incomplete.');
 if(headers['content-encoding']&&headers['content-encoding']!=='identity')observations.push('Unexpected compressed response: body inspection skipped.');
 observations.push('One exact-URL GET request. Body and cookie contents were processed transiently; no content, credentials, query values or external destinations retained.');
 coverage.push(...COVERAGE_NOT_TESTED.map(category=>({category,state:'Not tested'})));
 return {status:'completed',message:'All-in-one surface assessment — validated observational checks only',findings,checks,observations,coverage};
}
async function surfaceAudit(url,{signal,progress=()=>{}}={}){
 url=normalizeUrl(url);progress('Reading the authorized response');
 const response=await request(url,signal);if(signal?.aborted)throw new Error('Cancelled');
 progress('Reviewing transport, policy and application surface');
 return inspect(url,response);
}
module.exports={surfaceAudit,inspect};
