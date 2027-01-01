const {test}=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {normalizeUrl,evaluate,audit}=require('../electron/audit.cjs');
const {Store,csv}=require('../electron/store.cjs');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');

test('scope rejects credentials, parameters and non HTTP URLs',()=>{
 assert.equal(normalizeUrl('http://localhost:8080'),'http://localhost:8080/');
 for(const s of ['file:///etc/passwd','https://a:b@example.com','https://example.com/?token=x','https://example.com/#fragment','example.com']) assert.throws(()=>normalizeUrl(s));
});
test('read-only fixture: one GET, no body or cookie storage',async t=>{
 let requests=0;
 const server=http.createServer((req,res)=>{
   requests++;assert.equal(req.method,'GET');
   res.writeHead(200,{'Content-Type':'text/html','Set-Cookie':'secret=DO_NOT_SAVE'});
   res.end('DO_NOT_SAVE');
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(()=>server.close());
 const url='http://127.0.0.1:'+server.address().port+'/';
 const result=await audit(url);
 assert.equal(result.status,'completed');
 assert.equal(requests,1);
 assert.ok(result.findings.some(f=>f.key==='transport'));
 assert.ok(result.findings.some(f=>f.key==='csp'));
 assert.ok(!JSON.stringify(result).includes('DO_NOT_SAVE'));
});
test('scope refuses to follow redirects',async t=>{
 let requests=0;
 const server=http.createServer((req,res)=>{
   requests++;res.writeHead(302,{Location:'/elsewhere'});res.end();
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(()=>server.close());
 const result=await audit('http://127.0.0.1:'+server.address().port+'/');
 assert.equal(result.status,'limited');assert.equal(requests,1);assert.equal(result.findings.length,0);
});
test('complete header fixture produces no baseline candidates',()=>{
 const result=evaluate('https://test.local/',{status:200,headers:{'content-type':'text/html','content-security-policy':"default-src 'self'; frame-ancestors 'none'","strict-transport-security":'max-age=31536000','x-content-type-options':'nosniff'},expires:new Date(Date.now()+86400000*50).toISOString()});
 assert.equal(result.findings.length,0);assert.ok(result.checks.every(c=>c.outcome==='Pass'));
});
test('non HTML skips framing and CSP; unsuccessful responses are limited',()=>{
 assert.equal(evaluate('https://test.local/',{status:404,headers:{}}).status,'limited');
 const a=evaluate('https://test.local/',{status:200,headers:{'content-type':'application/json'}});
 assert.ok(!a.findings.some(f=>['csp','frame'].includes(f.key)));
});
test('cancel a pending local request',async t=>{
 const server=http.createServer(()=>{});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(()=>server.close());
 const controller=new AbortController();
 const pending=audit('http://127.0.0.1:'+server.address().port+'/',{signal:controller.signal});
 controller.abort();
 await assert.rejects(pending);
});
test('persist targets and findings; deduplicate, reopen and track manual status',t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rask-test-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const db=new Store(dir);
 assert.throws(()=>db.addTarget({url:'http://localhost/',authorized:false}));
 const target=db.addTarget({url:'http://localhost/',authorized:true});
 assert.throws(()=>db.addTarget({url:'http://localhost/',authorized:true}));
 const finding={key:'csp',title:'CSP',severity:'Low',evidence:'Missing',remediation:'Review'};
 const run=()=>db.finishScan(db.startScan(target.id).id,{status:'completed',findings:[finding]});
 run();db.setStatus(db.state.findings[0].id,'Remediated');run();
 assert.equal(db.state.findings.length,1);assert.equal(db.state.findings[0].occurrences,2);assert.equal(db.state.findings[0].status,'Needs review');
 const manual=db.addFinding({targetId:target.id,title:'=FORMULA',severity:'High',evidence:'Manual note'});
 db.setStatus(manual.id,'Confirmed');
 assert.ok(csv(db.snapshot()).includes("'=FORMULA"));
 const reload=new Store(dir);
 assert.equal(reload.state.findings.length,2);assert.equal(reload.state.scans.length,2);
});
test('import legacy counts without copying payloads or inventing findings',t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rask-test-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const db=new Store(dir);
 const target=db.addTarget({url:'http://localhost/',authorized:true});
 assert.throws(()=>db.importLegacy(target.id,[{url:'http://elsewhere/'}]));
 const result=db.importLegacy(target.id,[{url:target.url,xss:[{payload:'DO_NOT_SAVE'}],recon:{subdomains:['private']}}]);
 assert.equal(result.status,'imported');assert.equal(db.state.findings.length,0);
 assert.ok(result.observations.some(x=>x==='XSS: 1 legacy records'));
 assert.ok(!JSON.stringify(db.state).includes('DO_NOT_SAVE'));
 assert.ok(!JSON.stringify(db.state).includes('private'));
 db.startScan(target.id);
 assert.equal(new Store(dir).state.scans[0].status,'interrupted');
});
test('revoked scope blocks assessment and may be explicitly reauthorized',t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'rask-test-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const db=new Store(dir);
 const target=db.addTarget({url:'http://localhost/',authorized:true});
 db.revokeTarget(target.id);
 assert.throws(()=>db.startScan(target.id));
 assert.throws(()=>db.addTarget({url:target.url,authorized:false}));
 const newTarget=db.addTarget({url:target.url,authorized:true});
 assert.equal(newTarget.id,target.id);
 assert.equal(newTarget.revokedAt,null);
 assert.equal(db.startScan(target.id).status,'running');
});
