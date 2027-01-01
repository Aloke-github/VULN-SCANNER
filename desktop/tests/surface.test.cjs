const {test}=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {surfaceAudit,inspect}=require('../electron/surface.cjs');
async function fixture(t,handler){let count=0;const s=http.createServer((req,res)=>{count++;assert.equal(req.method,'GET');handler(req,res);});await new Promise(r=>s.listen(0,'127.0.0.1',r));t.after(()=>s.close());return{url:'http://127.0.0.1:'+s.address().port+'/',count:()=>count};}
test('one click inventories inputs and checks forms and cookies without crawling, submitting, or persisting sensitive response data',async t=>{
 const f=await fixture(t,(_req,res)=>{
  res.writeHead(200,{'content-type':'text/html','set-cookie':['session=PRIVATE_COOKIE'],'access-control-allow-origin':'*','access-control-allow-credentials':'true','server':'App/1.2.3'});
  res.end('<a href="/filter?category=PRIVATE_QUERY">filter</a><script src="https://outside.invalid/app.js"></script><form action="/login"><input type="password" value="PRIVATE_FIELD"></form>');
 });
 const r=await surfaceAudit(f.url);
 assert.equal(f.count(),1);assert.equal(r.status,'completed');
 assert.ok(r.findings.some(f=>f.key==='password-http'));assert.ok(r.findings.some(f=>f.key==='password-get'));
 assert.ok(r.findings.some(f=>f.key==='cookie-httponly'));assert.ok(r.findings.some(f=>f.key==='cors-conflict'));assert.ok(r.findings.some(f=>f.key==='version-header'));
 assert.ok(r.observations.some(o=>o.includes('1 distinct path/input pairs')));
 assert.ok(r.coverage.some(c=>c.category.includes('SQL injection')&&c.state==='Not tested'));
 assert.ok(!JSON.stringify(r).includes('PRIVATE_'));assert.ok(!JSON.stringify(r).includes('outside.invalid'));
});
test('HTTPS fixture: mixed-content and external password form candidate accurately reported without requesting destinations',async()=>{
 const r=await inspect('https://test.local/',{status:200,headers:{'content-type':'text/html','set-cookie':['a=PRIVATE; Secure; HttpOnly; SameSite=Lax']},expires:null,body:'<script src="http://different.local/script.js"></script><form action="https://identity.local/" method="post"><input type="password"></form>',truncated:false});
 assert.ok(r.findings.some(f=>f.key==='mixed-active'));assert.ok(r.findings.some(f=>f.key==='external-password'));
 assert.ok(!r.findings.some(f=>f.key==='password-get'));assert.ok(!r.findings.some(f=>f.key==='cookie-httponly'));
 assert.ok(!JSON.stringify(r).includes('identity.local'));assert.ok(!JSON.stringify(r).includes('PRIVATE'));
});
test('all-in-one refuses to follow redirects and reports limited coverage',async t=>{
 const f=await fixture(t,(_req,res)=>{res.writeHead(302,{Location:'/elsewhere'});res.end()});
 const r=await surfaceAudit(f.url);assert.equal(f.count(),1);assert.equal(r.status,'limited');
 assert.ok(r.coverage.some(c=>c.state==='Not tested'));
});
test('non HTML responses and pages without password inputs do not claim password treatment passed',async()=>{
 const json=await inspect('https://test.local/',{status:200,headers:{'content-type':'application/json'},body:'{}',truncated:false});
 assert.ok(json.coverage.some(c=>c.category==='HTML form & resource configuration'&&c.state==='Not applicable'));
 const html=await inspect('https://test.local/',{status:200,headers:{'content-type':'text/html'},body:'<form><input name="q"></form>',truncated:false});
 assert.equal(html.checks.find(c=>c.label==='Password form transport').outcome,'Not applicable');
});
