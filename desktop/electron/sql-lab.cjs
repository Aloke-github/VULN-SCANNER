// Bounded diagnostic for specifically authorized training labs.
// No SQL statements, UNION probes, data extraction, authentication, or cross-origin requests.
const http=require('node:http');
const https=require('node:https');
const {createHash,randomUUID}=require('node:crypto');
const {normalizeUrl}=require('./audit.cjs');
const MAX_BODY=160*1024;
const SENSITIVE=/pass(word)?|secret|token|auth|session|csrf|api.?key|email|bearer|account|cookie/i;
const MUTATING=/(?:^|[\/_-])(?:logout|delete|remove|update|reset|purchase|checkout|cart|admin|transfer)(?:[\/_-]|$)/i;
const ERROR_MARKERS=[
 /\bSQL syntax\b/i,/\bunclosed quotation mark\b/i,/\bunterminated quoted string\b/i,
 /\b(?:SQLSTATE\[[0-9A-Z]+\]|ORA-01756|sqlite3\.OperationalError|mysqli_sql_exception)\b/i,
 /\bsyntax error (?:at or near|near)\b/i
];
function labOrigin(raw) {
 const u=new URL(normalizeUrl(raw));
 const local=['localhost','127.0.0.1','[::1]'].includes(u.hostname);
 const academy=u.protocol==='https:' && !u.port && /^[a-z0-9-]+\.web-security-academy\.net$/i.test(u.hostname);
 if(!local&&!academy)throw new Error('The SQL lab diagnostic is restricted to loopback test apps and individual Web Security Academy lab hosts.');
 return u.origin;
}
function requestPage(raw,signal) {
 return new Promise((resolve,reject)=>{
  let timer,req,settled=false;
  const finish=(fn,value)=>{if(settled)return;settled=true;clearTimeout(timer);fn(value);};
  const transport=raw.startsWith('https:')?https:http;
  req=transport.request(raw,{method:'GET',agent:false,signal,headers:{'User-Agent':'RASK/0.2 Authorized-Lab-Diagnostic','Accept':'text/html,application/json;q=0.9,*/*;q=0.1','Accept-Encoding':'identity'}},res=>{
   const chunks=[];let size=0;
   const settle=()=>finish(resolve,{status:res.statusCode||0,body:Buffer.concat(chunks).toString('utf8'),contentType:String(res.headers['content-type']||''),truncated:size>=MAX_BODY});
   res.on('data',chunk=>{
    const room=MAX_BODY-size;if(room>0){const c=chunk.subarray(0,room);chunks.push(c);size+=c.length;}
    if(size>=MAX_BODY){settle();res.destroy();}
   });
   res.on('end',settle);
   res.on('error',e=>finish(reject,e));
   res.on('aborted',()=>finish(reject,new Error('Response interrupted.')));
   // Never follow redirects or retain redirect destinations.
   if(res.statusCode>=300&&res.statusCode<400){settle();res.destroy();}
  });
  timer=setTimeout(()=>req.destroy(new Error('Diagnostic request timed out after 10 seconds.')),10000);
  req.on('error',e=>finish(reject,e));
  req.end();
 });
}
const decodeHref=s=>s.replace(/&amp;|&#38;|&#x26;/gi,'&').replace(/&quot;|&#34;|&#x22;/gi,'"').replace(/&#39;|&apos;|&#x27;/gi,"'");
function collectCandidates(pageUrl,html,cap=16) {
 const origin=labOrigin(pageUrl);
 const seen=new Set(),list=[];
 // Inspect literal hyperlinks only; no rendering, JavaScript, form submission or crawling.
 for(const m of html.matchAll(/<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)){
  let u;try{u=new URL(decodeHref(m[1]??m[2]??m[3]??''),pageUrl);}catch{continue;}
  if(u.origin!==origin||MUTATING.test(u.pathname)||u.username||u.password||!['http:','https:'].includes(u.protocol)||!u.search||u.href.length>2048)continue;
  u.hash='';
  const params=[...u.searchParams.entries()];
  if(params.length>6||params.some(([key,value])=>SENSITIVE.test(key)||!key||key.length>64||value.length>120))continue;
  for(const [parameter] of params){
   if(u.searchParams.getAll(parameter).length!==1)continue;
   const key=u.pathname+'\0'+parameter;if(seen.has(key))continue;
   seen.add(key);
   list.push({id:randomUUID(),url:u.href,endpoint:u.pathname,parameter});
   if(list.length>=cap)return list;
  }
 }
 return list;
}
async function discover(pageUrl,{signal,progress=()=>{}}={}) {
 labOrigin(pageUrl);
 progress('Reading one scoped lab page');
 const response=await requestPage(pageUrl,signal);
 if(signal?.aborted)throw new Error('Cancelled');
 if(response.status<200||response.status>=300)return {candidates:[],message:'Lab page returned HTTP '+response.status+'. No redirects were followed.'};
 if(!/text\/html/i.test(response.contentType))return {candidates:[],message:'The selected URL did not return an HTML page.'};
 const candidates=collectCandidates(pageUrl,response.body);
 return {candidates,message:candidates.length?'Select one discovered same-origin GET input. RASK will test only that input.':'No eligible query inputs were found in the bounded HTML sample. This is a coverage limitation, not a security result.'};
}
function markers(body){return ERROR_MARKERS.some(re=>re.test(body));}
function ok(response){return response.status>=200&&response.status<300;}
function serverError(response){return response.status>=500&&response.status<600;}
function candidateUrl(pageUrl,candidate) {
 const origin=labOrigin(pageUrl),u=new URL(candidate.url);
 const entries=[...u.searchParams.entries()];
 if(u.origin!==origin || MUTATING.test(u.pathname) || u.hash || u.username || u.password || !candidate.parameter ||
  u.href.length>2048 || entries.length>6 || entries.some(([key,v])=>SENSITIVE.test(key)||!key||key.length>64||v.length>120) ||
  u.searchParams.getAll(candidate.parameter).length!==1)throw new Error('Selected endpoint is outside the permitted lab input scope.');
 return u;
}
async function inspect(pageUrl,candidate,{signal,progress=()=>{}}={}) {
 const base=candidateUrl(pageUrl,candidate),parameter=candidate.parameter;
 const original=base.searchParams.get(parameter);
 const variant=value=>{const u=new URL(base);u.searchParams.set(parameter,value);return u.href;};
 const observations=['Authorized lab diagnostic: '+base.pathname+' · parameter '+parameter,'Only GET requests. No redirects, SQL statements, data extraction or state-changing HTTP methods.'];
 const checks=[],findings=[];
 const result=(status,message)=>({status,message,checks,observations,findings});
 const request=async(url,label)=>{progress(label);const response=await requestPage(url,signal);if(signal?.aborted)throw new Error('Cancelled');return response;};
 const baseline=await request(base.href,'Establishing the normal lab response');
 checks.push({label:'Normal input response',outcome:ok(baseline)?'Pass':'Limited'});
 observations.push('Normal input: HTTP '+baseline.status+'.');
 if(!ok(baseline)||markers(baseline.body))return result('limited','Normal input did not produce a clean baseline; no injection conclusion.');
 const control=await request(variant(original+'-rask-check'),'Checking a harmless control value');
 checks.push({label:'Harmless control response',outcome:ok(control)?'Pass':'Limited'});
 observations.push('Control input: HTTP '+control.status+'.');
 if(!ok(control)||markers(control.body))return result('limited','Harmless control did not produce a clean comparison; no injection conclusion.');
 const probe=await request(variant(original+"'"),'Checking for input-sensitive syntax errors');
 const repeat=await request(variant(original+"'"),'Repeating the same bounded diagnostic');
 const markerBoth=markers(probe.body)&&markers(repeat.body);
 const serverBoth=serverError(probe)&&serverError(repeat);
 const observed=markerBoth||serverBoth;
 checks.push({label:'Repeatable SQL-related error signal',outcome:markerBoth?'Review':serverBoth?'Review':'Not observed'});
 checks.push({label:'Diagnostic request budget',outcome:'4 requests'});
 observations.push('Syntax diagnostic: HTTP '+probe.status+' and HTTP '+repeat.status+'.');
 observations.push(markerBoth?'A recognisable database/syntax error pattern appeared in both diagnostic responses, but not the normal or control response.':serverBoth?'Both diagnostic requests returned server errors while normal and control requests succeeded. A server error alone is not proof of SQL injection.':'No repeatable targeted error signal was observed. This does not exclude SQL injection.');
 if(observed){
  const key='sql-lab:'+createHash('sha256').update(base.pathname+'\0'+parameter).digest('hex').slice(0,24);
  findings.push({key,title:markerBoth?'Potential SQL injection: database error signal':'Potential SQL injection: input-sensitive server error',
   severity:markerBoth?'High':'Medium',confidence:markerBoth?'Moderate':'Low',
   evidence:'Endpoint '+base.pathname+'; input '+parameter+'. Normal/control HTTP '+baseline.status+'/'+control.status+'; repeated diagnostics HTTP '+probe.status+'/'+repeat.status+'. '+(markerBoth?'Recognisable SQL error pattern repeated.':'Generic repeatable server error; low confidence.'),
   remediation:'Review how the input reaches database queries. Use parameterized statements and safe error handling; reproduce only in the authorized lab. No database data was retrieved.'});
 }
 return result('completed',observed?'Potential SQL injection candidate — manual validation required.':'Diagnostic completed — no repeatable error signal; SQL injection not ruled out.');
}
module.exports={labOrigin,collectCandidates,discover,inspect};
