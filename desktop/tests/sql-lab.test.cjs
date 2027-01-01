const {test}=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {labOrigin,collectCandidates,discover,inspect}=require('../electron/sql-lab.cjs');
async function fixture(t,handler){
 let count=0;
 const server=http.createServer((req,res)=>{count++;assert.equal(req.method,'GET');handler(req,res);});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(()=>server.close());
 return {url:'http://127.0.0.1:'+server.address().port+'/',count:()=>count};
}
function html(res,code,body){res.writeHead(code,{'Content-Type':'text/html; charset=utf-8'});res.end(body);}
test('SQL lab scope excludes general public targets and lookalike hosts',()=>{
 assert.equal(labOrigin('http://127.0.0.1:8080/'),'http://127.0.0.1:8080');
 assert.equal(labOrigin('https://example-lab.web-security-academy.net/'),'https://example-lab.web-security-academy.net');
 for(const u of ['https://example.com/','https://web-security-academy.net/','https://abc.web-security-academy.net.example.com/','http://abc.web-security-academy.net/','https://abc.web-security-academy.net:444/'])assert.throws(()=>labOrigin(u));
});
test('discovery only returns distinct same-origin non-sensitive GET inputs',()=>{
 const result=collectCandidates('http://localhost:8080/',`
 <a href="/filter?category=Gifts">one</a>
 <a href="/filter?category=Food">duplicate input</a>
 <a href="https://outside.example/?category=Food">out of scope</a>
 <a href="/account?token=secret">sensitive</a>
 <a href="/filter?q=x&amp;lang=en">query</a>
 <a href="/duplicate?x=1&amp;x=2">ambiguous</a>
 <a href="/plain">no query</a>`);
 assert.deepEqual(result.map(x=>[x.endpoint,x.parameter]),[['/filter','category'],['/filter','q'],['/filter','lang']]);
});
test('one discovery GET then four diagnostic GETs produces a candidate when a simulated SQL error repeats',async t=>{
 const f=await fixture(t,(req,res)=>{
  const u=new URL(req.url,'http://localhost');
  if(u.pathname==='/')return html(res,200,'<a href="/filter?category=Gifts">Gifts</a>');
  if(u.searchParams.get('category').includes("'"))return html(res,500,'SQL syntax error: PRIVATE_RESPONSE_MARKER');
  return html(res,200,'Normal PRIVATE_RESPONSE_MARKER');
 });
 const found=await discover(f.url);assert.equal(f.count(),1);assert.equal(found.candidates.length,1);
 const result=await inspect(f.url,found.candidates[0]);assert.equal(f.count(),5);
 assert.equal(result.status,'completed');assert.equal(result.findings.length,1);
 assert.match(result.findings[0].title,/Potential SQL injection/);
 assert.equal(result.findings[0].severity,'High');
 assert.ok(!JSON.stringify(result).includes('PRIVATE_RESPONSE_MARKER'));
});
test('repeatable generic server errors are only unverified medium candidates',async t=>{
 const f=await fixture(t,(req,res)=>{
  const u=new URL(req.url,'http://localhost');
  html(res,u.searchParams.get('category')?.includes("'")?500:200,'generic response');
 });
 const result=await inspect(f.url,{url:f.url+'filter?category=Gifts',parameter:'category'});
 assert.equal(result.findings.length,1);assert.equal(result.findings[0].severity,'Medium');
 assert.match(result.findings[0].evidence,/low confidence/);assert.equal(f.count(),4);
});
test('safe fixture: normal comparison and diagnostic responses do not produce a candidate',async t=>{
 const f=await fixture(t,(_req,res)=>html(res,200,'No error'));
 const result=await inspect(f.url,{url:f.url+'filter?category=Food',parameter:'category'});
 assert.equal(result.findings.length,0);assert.match(result.message,/not ruled out/);assert.equal(f.count(),4);
});
test('control failure limits coverage without producing a finding',async t=>{
 const f=await fixture(t,(req,res)=>{
  const u=new URL(req.url,'http://localhost');
  html(res,u.searchParams.get('item')==='a'?200:500,'response');
 });
 const result=await inspect(f.url,{url:f.url+'filter?item=a',parameter:'item'});
 assert.equal(result.status,'limited');assert.equal(result.findings.length,0);assert.equal(f.count(),2);
});
test('no redirects followed, endpoints on other origins rejected',async t=>{
 const f=await fixture(t,(_req,res)=>{res.writeHead(302,{Location:'/elsewhere?x=y'});res.end();});
 const found=await discover(f.url);assert.equal(found.candidates.length,0);assert.equal(f.count(),1);
 await assert.rejects(inspect(f.url,{url:'http://example.com/filter?item=a',parameter:'item'}));
});
