import React,{useEffect,useMemo,useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
import {Globe} from './Globe';

type Severity='Critical'|'High'|'Medium'|'Low'|'Info';
type Status='Needs review'|'Confirmed'|'Remediated'|'Dismissed'|'Accepted';
type Target={id:string;name:string;url:string;authorizedAt:string;createdAt:string;revokedAt?:string|null};
type Finding={id:string;targetId:string;title:string;severity:Severity;confidence?:string;evidence:string;remediation:string;source:string;status:Status;firstSeen:string;lastSeen:string;occurrences:number};
type Profile='surface'|'baseline'|'sql-lab'|'legacy-import';
type Candidate={id:string;endpoint:string;parameter:string};
type Scan={profile?:Profile;id:string;targetId:string;targetName:string;url:string;startedAt:string;finishedAt:string|null;status:string;checks:{label:string;outcome:string}[];coverage?:{category:string;state:string}[];observations:string[];findingIds:string[];message:string};
type State={version:number;targets:Target[];findings:Finding[];scans:Scan[]};
type API={state:()=>Promise<State>;target:(input:{name:string;url:string;authorized:boolean})=>Promise<State>;revoke:(id:string)=>Promise<State>;finding:(input:{targetId:string;title:string;severity:Severity;evidence:string;remediation:string})=>Promise<State>;status:(id:string,status:Status)=>Promise<State>;scan:(id:string,profile:'surface'|'baseline')=>Promise<State>;labDiscover:(id:string,authorized:boolean)=>Promise<{message:string;candidates:Candidate[]}>;labScan:(id:string,candidateId:string,authorized:boolean)=>Promise<State>;cancel:()=>Promise<boolean>;importReport:(id:string)=>Promise<State>;export:(format:'json'|'csv')=>Promise<boolean>;storage:()=>Promise<string>;openData:()=>Promise<boolean>;onProgress:(cb:(phase:string)=>void)=>()=>void};
declare global {interface Window {rask?:API}}
const empty:State={version:1,targets:[],scans:[],findings:[]};
const severityList:Severity[]=['Critical','High','Medium','Low','Info'];
const statusList:Status[]=['Needs review','Confirmed','Remediated','Dismissed','Accepted'];
const pages=['Overview','New scan','Targets','Findings','Scan history','Module catalog','Reports','Settings'] as const;
type Page=typeof pages[number];
const navIcons:Record<Page,string>={'Overview':'◫','New scan':'◎','Targets':'⌖','Findings':'◇','Scan history':'◷','Module catalog':'▦','Reports':'▤','Settings':'≡'};
const modules=[
 ['Security headers','HTTP response headers, framing policies and TLS expiry','Baseline available','Configuration'],
 ['Reconnaissance','Same-page links, query input and technology inventory','Surface inventory','Discovery'],
 ['XSS','Cross-site scripting','Not validated','Application'],
 ['SQL injection','Bounded diagnostic for selected training-lab GET inputs','Lab diagnostic','Application'],
 ['Command injection','Operating system input validation','Not validated','Application'],
 ['LFI / RFI','File inclusion','Not validated','Application'],
 ['Exposed files','Sensitive file disclosure','Not validated','Discovery'],
 ['JWT','Token configuration','Not validated','Authentication'],
 ['API security','API authorization and configuration','Not validated','API'],
 ['CORS','Observed response policy consistency','Surface check','Configuration'],
 ['SSRF','Server-side request forgery','Not validated','Application'],
 ['Secret detection','Potential secrets in resources','Not validated','Discovery'],
 ['GraphQL','GraphQL configuration','Not validated','API'],
 ['SSTI','Server-side template injection','Not validated','Application'],
 ['File upload','Upload validation','Not validated','Application'],
 ['JavaScript analysis','Script reference and integrity inventory; no execution','Surface inventory','Discovery'],
 ['IDOR','Object-level authorization','Not validated','Authentication']
];
const fmt=(s:string|null)=>s?new Date(s).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'}):'—';
const slug=(s:string)=>s.toLowerCase().replace(/\s+/g,'-');
const cx=(...c:(string|boolean|undefined)[])=>c.filter(Boolean).join(' ');
function Pill({value}:{value:string}) {return <span className={cx('pill',slug(value))}><i/>{value}</span>}
function Button({children,onClick,secondary=false,disabled=false,type='button'}:{children:React.ReactNode;onClick?:()=>void;secondary?:boolean;disabled?:boolean;type?:'button'|'submit'}) {return <button type={type} className={cx('button',secondary?'secondary':'primary')} onClick={onClick} disabled={disabled}>{children}</button>}
function Empty({title,description,action}:{title:string;description:string;action?:React.ReactNode}){return <div className="empty"><span className="empty-icon">◇</span><strong>{title}</strong><p>{description}</p>{action}</div>}
function Header({title,sub,action}:{title:string;sub:string;action?:React.ReactNode}) {return <div className="page-header"><div><h1>{title}</h1><p>{sub}</p></div>{action}</div>}
function Panel({title,sub,children,action,className}:{title:string;sub?:string;children:React.ReactNode;action?:React.ReactNode;className?:string}) {return <section className={cx('panel',className)}><div className="panel-head"><div><h2>{title}</h2>{sub&&<p>{sub}</p>}</div>{action}</div>{children}</section>}
function Logo(){return <div className="brand"><Globe/><div><strong>RASK</strong><small>RAPID ATTACK SURFACE KEEPER</small></div></div>}

function App(){
 const [state,setState]=useState<State>(empty);
 const [page,setPage]=useState<Page>('Overview');
 const [error,setError]=useState('');
 const [notice,setNotice]=useState('');
 const [running,setRunning]=useState(false);
 const [phase,setPhase]=useState('');
 const [ready,setReady]=useState(false);
 const [storage,setStorage]=useState('');
 const [targetId,setTargetId]=useState('');
 const [authorized,setAuthorized]=useState(false);
 const [scanAuth,setScanAuth]=useState(false);
 const [profile,setProfile]=useState<'surface'|'baseline'|'sql-lab'>('surface');
 const [labCandidates,setLabCandidates]=useState<Candidate[]>([]);
 const [labMessage,setLabMessage]=useState('');
 const [candidateId,setCandidateId]=useState('');
 const [candidateAuth,setCandidateAuth]=useState(false);
 const [targetName,setTargetName]=useState('');
 const [targetUrl,setTargetUrl]=useState('');
 const [search,setSearch]=useState('');
 const [severity,setSeverity]=useState('All severities');
 const [status,setStatusFilter]=useState('All statuses');
 const [selectedFinding,setSelectedFinding]=useState('');
 const [selectedScan,setSelectedScan]=useState('');
 const [showFinding,setShowFinding]=useState(false);
 const [manual,setManual]=useState({title:'',severity:'Medium' as Severity,evidence:'',remediation:'',targetId:''});
 const [moduleFilter,setModuleFilter]=useState('All categories');
 const api=window.rask;
 useEffect(()=>{
   if(!api){setError('Launch RASK through the desktop application to use the workspace.');return;}
   api.state().then(s=>{setState(s);setReady(true);}).catch(e=>setError(e.message));
   api.storage().then(setStorage).catch(()=>{});
   return api.onProgress(setPhase);
 },[api]);
 useEffect(()=>{const active=state.targets.filter(t=>!t.revokedAt);if(!active.some(t=>t.id===targetId))setTargetId(active[0]?.id||'');},[state.targets,targetId]);
 useEffect(()=>{window.scrollTo(0,0);},[page]);
 useEffect(()=>{setLabCandidates([]);setLabMessage('');setCandidateId('');setCandidateAuth(false);setScanAuth(false);},[targetId,profile]);
 useEffect(()=>{if(!notice)return;const timer=setTimeout(()=>setNotice(''),4500);return()=>clearTimeout(timer);},[notice]);
 function navigate(p:Page){setPage(p);setError('');setNotice('');}
 async function apply(operation:()=>Promise<State>,success?:string){try{setError('');const s=await operation();setState(s);if(success)setNotice(success);return true;}catch(e){setError(e instanceof Error?e.message:String(e));return false;}}
 async function addTarget(e:React.FormEvent){e.preventDefault();if(!api)return;if(await apply(()=>api.target({name:targetName,url:targetUrl,authorized}),'Target saved')){setTargetName('');setTargetUrl('');setAuthorized(false);}}
 async function start(){if(!api||!targetId||!scanAuth||running)return;setRunning(true);setPhase('Preparing scoped request');try{await apply(()=>api.scan(targetId,profile==='surface'?'surface':'baseline'),'Scan finished. Review the scan history for the outcome.');}finally{setRunning(false);setScanAuth(false);setPhase('');}}
 async function discoverLab(){if(!api||!targetId||!scanAuth||running)return;setError('');setRunning(true);setPhase('Reading the lab page');setLabCandidates([]);setCandidateId('');setCandidateAuth(false);setLabMessage('');try{const result=await api.labDiscover(targetId,scanAuth);setLabCandidates(result.candidates);setLabMessage(result.message);}catch(e){setError(e instanceof Error?e.message:String(e));}finally{setRunning(false);setPhase('');}}
 async function startLab(){if(!api||!targetId||!candidateId||!candidateAuth||running)return;setRunning(true);setPhase('Preparing selected lab input');try{await apply(()=>api.labScan(targetId,candidateId,candidateAuth),'Diagnostic finished. Review scan history and findings.');}finally{setRunning(false);setScanAuth(false);setCandidateAuth(false);setCandidateId('');setLabCandidates([]);setLabMessage('');setPhase('');}}
 async function exportFile(format:'json'|'csv'){if(!api)return;try{if(await api.export(format))setNotice('Report saved.');}catch(e){setError(String(e));}}
 async function saveManual(e:React.FormEvent){e.preventDefault();if(!api)return;if(await apply(()=>api.finding({...manual,targetId:manual.targetId||targetId}),'Finding saved')){setShowFinding(false);setManual({title:'',severity:'Medium',evidence:'',remediation:'',targetId:''});}}
 const unresolved=state.findings.filter(f=>f.status==='Needs review'||f.status==='Confirmed');
 const closed=state.findings.filter(f=>f.status==='Remediated'||f.status==='Dismissed'||f.status==='Accepted');
 const counts=severityList.map(s=>({s,n:unresolved.filter(f=>f.severity===s).length}));
 const activeTargets=state.targets.filter(t=>!t.revokedAt);
 const target=activeTargets.find(t=>t.id===targetId);
 const finding=state.findings.find(f=>f.id===selectedFinding);
 const scan=state.scans.find(s=>s.id===selectedScan);
 const filtered=useMemo(()=>state.findings.filter(f=>(severity==='All severities'||f.severity===severity)&&(status==='All statuses'||f.status===status)&&[f.title,f.evidence,state.targets.find(t=>t.id===f.targetId)?.url||''].join(' ').toLowerCase().includes(search.toLowerCase())),[state,search,severity,status]);
 function showScan(id:string){setSelectedScan(id);navigate('Scan history');}
 function showFindingDetail(id:string){setSelectedFinding(id);navigate('Findings');}
 const targetOptions=activeTargets.map(t=><option key={t.id} value={t.id}>{t.name} — {t.url}</option>);
 const profileName=(s:Scan)=>s.profile==='surface'?'All-in-one surface audit':s.profile==='sql-lab'?'SQL lab diagnostic':s.profile==='legacy-import'||s.status==='imported'?'Legacy import':'Headers / TLS';
 const scanTable=(scans:Scan[])=>scans.length?<div className="table-wrap"><table><thead><tr><th>Target</th><th>Profile</th><th>Started</th><th>Status</th><th>Review items</th></tr></thead><tbody>{scans.map(s=><tr className="clickable" key={s.id}><td><button className="text-button table-link" onClick={()=>showScan(s.id)}>{s.targetName}<small>{s.url}</small></button></td><td><span className="profile-name">{profileName(s)}</span></td><td>{fmt(s.startedAt)}</td><td><Pill value={s.status}/></td><td>{s.findingIds.length}</td></tr>)}</tbody></table></div>:<Empty title="No scan runs yet" description="Start a scoped assessment to see completed, limited and failed scans here." action={<Button secondary onClick={()=>navigate('New scan')}>Start a scan →</Button>}/>;

 return <div className="app"><aside className="sidebar">
  <Logo/>
  <div className="side-section"><label>WORKSPACE</label>{pages.slice(0,5).map(p=><button key={p} className={cx('nav',page===p&&'active')} onClick={()=>navigate(p)}><span className="nav-icon">{navIcons[p]}</span>{p}{p==='Findings'&&unresolved.length>0&&<span className="nav-count">{unresolved.length}</span>}</button>)}</div>
  <div className="side-section management"><label>MANAGE</label>{pages.slice(5).map(p=><button key={p} className={cx('nav',page===p&&'active')} onClick={()=>navigate(p)}><span className="nav-icon">{navIcons[p]}</span>{p}</button>)}</div>
  <div className="side-bottom"><div className="local-status"><i className={ready?'online':'offline'}/><div><strong>{ready?'Local workspace':'Desktop connection'}</strong><small>{ready?'Data stays on this device':'Not connected'}</small></div></div><div className="build-version">RASK Desktop <span>v0.3.0</span></div></div>
 </aside><div className="workspace"><header className="topbar"><div className="breadcrumbs"><span>Workspace</span><b> / </b>{page}</div><div className="top-right"><span className="scope-label"><i/> Authorized scope only</span></div></header>
 <main>
 {error&&<div className="alert error" role="alert"><span>{error}</span><button onClick={()=>setError('')} aria-label="Dismiss error">×</button></div>}
 {notice&&<div className="alert notice" role="status"><span>{notice}</span><button onClick={()=>setNotice('')} aria-label="Dismiss notification">×</button></div>}
 {page==='Overview'&&<>
  <Header title="Security overview" sub="Find the risk before they do." action={<Button onClick={()=>navigate('New scan')}>＋ New scan</Button>}/>
  <div className="overview-strip"><div className="overview-icon">◎</div><div><strong>Attack surface workspace</strong><p>Run the all-in-one surface audit for headers, TLS, cookies, forms, CORS and application input inventory.</p></div><button className="text-button" onClick={()=>navigate('Module catalog')}>Module status ↗</button></div>
  <div className="metrics">{[['Scoped targets',activeTargets.length,'Authorized URLs','⌖'],['Open findings',unresolved.length,'Needs review or confirmed','◇'],['Scan runs',state.scans.length,'Includes failed and limited runs','◷'],['Closed / accepted',closed.length,'Remediated, dismissed or accepted','✓']].map(([label,n,detail,icon])=><div className={cx('metric',label==='Open findings'&&'important')} key={label}><div>{label}<span>{icon}</span></div><strong>{n}</strong><small>{detail}</small></div>)}</div>
  <div className="overview-grid"><Panel title="Risk distribution" sub="Open findings by estimated severity"><div className="risk-bars">{counts.map(({s,n})=><div className="risk-row" key={s}><span><i className={'dot '+slug(s)}/>{s}</span><div className="track"><div className={slug(s)} style={{width:unresolved.length?(n/unresolved.length*100)+'%':'0%'}}/></div><b>{n}</b></div>)}</div><div className="panel-foot">Counts reflect tracked findings, not confirmed vulnerabilities.</div></Panel>
  <Panel title="Getting started" sub="Set the scope before assessing a target."><div className="steps"><div><span className={cx('step-marker',activeTargets.length>0&&'done')}>{activeTargets.length?'✓':'1'}</span><div><strong>Register an authorized URL</strong><p>Define an exact target and confirm permission.</p></div></div><div><span className={cx('step-marker',state.scans.length>0&&'done')}>{state.scans.length?'✓':'2'}</span><div><strong>Run an all-in-one assessment</strong><p>Run all validated observational checks for the selected URL.</p></div></div><div><span className={cx('step-marker',state.findings.length>0&&'done')}>{state.findings.length?'✓':'3'}</span><div><strong>Review and track findings</strong><p>Validate evidence and update remediation status.</p></div></div></div><Button secondary onClick={()=>navigate(activeTargets.length?'New scan':'Targets')}>{activeTargets.length?'Start assessment':'Register a target'} →</Button></Panel></div>
  <Panel title="Recent activity" sub="Your latest scan runs" action={<button className="text-button" onClick={()=>navigate('Scan history')}>View history →</button>}>{scanTable(state.scans.slice(0,4))}</Panel>
 </>}
 {page==='Targets'&&<>
  <Header title="Target manager" sub="Register the exact URLs you are authorized to assess."/>
  <div className="split"><Panel title="Add a target" sub="Only HTTP(S) URLs without credentials or query strings."><form onSubmit={addTarget} className="form"><label>Target name<input value={targetName} onChange={e=>setTargetName(e.target.value)} placeholder="e.g. Local test application" maxLength={160}/></label><label>Authorized URL<input value={targetUrl} onChange={e=>setTargetUrl(e.target.value)} placeholder="http://localhost:8080/" required maxLength={2048}/></label><label className="check"><input type="checkbox" checked={authorized} onChange={e=>setAuthorized(e.target.checked)}/> I own this target or have explicit authorization to assess this exact URL.</label><Button type="submit" disabled={!ready||!authorized||!targetUrl}>＋ Save target</Button></form></Panel><Panel title="Scope inventory" sub={state.targets.length+' saved targets'}>{state.targets.length?<div className="target-list">{state.targets.map(t=><div className="target-card" key={t.id}><span className="target-symbol">⌖</span><div><strong>{t.name}</strong><p>{t.url}</p><small>{t.revokedAt?'Scope revoked '+fmt(t.revokedAt):'Authorization recorded '+fmt(t.authorizedAt)}</small></div>{t.revokedAt?<Pill value="Revoked"/>:<div className="scope-actions"><Button secondary onClick={()=>{setTargetId(t.id);navigate('New scan');}}>Scan</Button><button className="text-button revoke" disabled={running} onClick={()=>api&&apply(()=>api.revoke(t.id),'Scope revoked. History retained.')}>Revoke</button></div>}</div>)}</div>:<Empty title="No targets registered" description="Add your local lab or an explicitly authorized application."/>}</Panel></div>
 </>}
 {page==='New scan'&&<>
  <Header title="New assessment" sub="Choose the security checks to run for your authorized target."/>
  <div className="split"><Panel title="Scan configuration" sub="Select a target, scan profile and confirm permission."><div className="form"><label>Target<select value={targetId} onChange={e=>setTargetId(e.target.value)} disabled={running}><option value="">Select a target</option>{targetOptions}</select></label>{!activeTargets.length&&<button className="text-button" onClick={()=>navigate('Targets')}>＋ Register an authorized target</button>}
    <div className="profile-options" role="group" aria-label="Scan profile">
      <button disabled={running} aria-pressed={profile==='surface'} className={cx('profile',profile==='surface'&&'selected')} onClick={()=>setProfile('surface')}><div><strong>All-in-one surface audit</strong><p>Run all available observational checks together</p></div><span className="profile-radio"/></button>
      <button disabled={running} aria-pressed={profile==='baseline'} className={cx('profile',profile==='baseline'&&'selected')} onClick={()=>setProfile('baseline')}><div><strong>Headers &amp; TLS baseline</strong><p>Read-only configuration audit</p></div><span className="profile-radio"/></button>
      <button disabled={running} aria-pressed={profile==='sql-lab'} className={cx('profile',profile==='sql-lab'&&'selected')} onClick={()=>setProfile('sql-lab')}><div><strong>SQL injection lab diagnostic</strong><p>Loopback labs and Web Security Academy only</p></div><span className="profile-radio"/></button>
    </div>
    <label className="check"><input type="checkbox" checked={scanAuth} onChange={e=>setScanAuth(e.target.checked)} disabled={running}/> I confirm that my authorization for this exact URL is current.</label>
    {profile!=='sql-lab'?<div className="row-actions"><Button disabled={!ready||!target||!scanAuth||running} onClick={start}>{running?'Running…':profile==='surface'?'◎ Run all-in-one audit':'◎ Start assessment'}</Button></div>:<>
      <Button secondary disabled={!ready||!target||!scanAuth||running} onClick={discoverLab}>Discover lab inputs</Button>
      {labMessage&&<p className="hint lab-message">{labMessage}</p>}
      {labCandidates.length>0&&<>
        <label>Discovered endpoint &amp; input<select disabled={running} value={candidateId} onChange={e=>{setCandidateId(e.target.value);setCandidateAuth(false)}}><option value="">Select one input</option>{labCandidates.map(c=><option key={c.id} value={c.id}>{c.endpoint} · {c.parameter}</option>)}</select></label>
        <label className="check"><input type="checkbox" checked={candidateAuth} disabled={running||!candidateId||!scanAuth} onChange={e=>setCandidateAuth(e.target.checked)}/> I have explicit permission to run this bounded diagnostic on the selected lab input.</label>
        <Button disabled={!ready||!candidateId||!candidateAuth||!scanAuth||running} onClick={startLab}>Run SQL lab diagnostic</Button>
      </>}
    </>}
    {running&&<Button secondary onClick={()=>{api?.cancel().catch(e=>setError(String(e)));}}>Cancel</Button>}
    </div></Panel>
  <Panel title="Assessment coverage" sub="A completed scan applies only to the selected profile."><div className="info-list">{profile==='surface'?<>
    <div><span className="list-icon">✓</span><div><strong>Transport, TLS &amp; header configuration</strong><p>Inspect observed transport and browser security policies.</p></div></div>
    <div><span className="list-icon">✓</span><div><strong>Application surface &amp; policy</strong><p>Cookie flags, CORS responses, disclosure indicators, form security, resource references and same-origin query inventory.</p></div></div>
    <div><span className="list-icon alert-icon">!</span><div><strong className="red-text">Coverage is not exploit validation</strong><p>One exact URL request. No crawling, form submission, authenticated testing, exploit payloads or CVE claims. Unchecked classes are listed in scan history.</p></div></div>
    </>:profile==='baseline'?<><div><span className="list-icon">✓</span><div><strong>Exact URL scope</strong><p>One GET request. No redirects or crawling.</p></div></div><div><span className="list-icon">✓</span><div><strong>Read-only configuration checks</strong><p>HTTP security headers, transport and certificate expiry.</p></div></div><div><span className="list-icon alert-icon">!</span><div><strong className="red-text">SQL injection is not tested</strong><p>Choose the SQL lab diagnostic separately for supported training environments.</p></div></div></>:<>
    <div><span className="list-icon">✓</span><div><strong>Selected training-lab input only</strong><p>One discovery GET, then up to four diagnostic GET requests after selection.</p></div></div>
    <div><span className="list-icon">✓</span><div><strong>Comparable responses</strong><p>Compare normal and harmless control values with a repeated syntax diagnostic.</p></div></div>
    <div><span className="list-icon alert-icon">!</span><div><strong className="red-text">Potential findings, not confirmed exploits</strong><p>No database data retrieval, exploit chains, authentication or redirects. Use disposable training labs; generic server errors are low-confidence signals.</p></div></div></>}</div>
    {running?<div className="scan-progress"><div className="spinner"/><div><strong>{phase}</strong><p>Waiting for bounded assessment requests to finish.</p></div></div>:<div className="panel-foot">No detected signal is not proof that the target is secure.</div>}</Panel></div>
  {state.scans.length>0&&<Panel title="Last assessment">{scanTable(state.scans.slice(0,1))}</Panel>}
 </>}
 {page==='Findings'&&<>
  <Header title="Vulnerability tracker" sub="Review candidates, document evidence and manage remediation." action={<Button onClick={()=>setShowFinding(!showFinding)}>{showFinding?'Close form':'＋ Add finding'}</Button>}/>
  {showFinding&&<Panel title="Record a manual finding"><form className="form" onSubmit={saveManual}><div className="form-grid"><label>Target<select value={manual.targetId||targetId} onChange={e=>setManual({...manual,targetId:e.target.value})} required><option value="">Select a target</option>{targetOptions}</select></label><label>Estimated severity<select value={manual.severity} onChange={e=>setManual({...manual,severity:e.target.value as Severity})}>{severityList.map(s=><option key={s}>{s}</option>)}</select></label></div><label>Title<input value={manual.title} maxLength={160} required onChange={e=>setManual({...manual,title:e.target.value})} placeholder="Describe the finding"/></label><div className="form-grid"><label>Evidence<textarea maxLength={4000} value={manual.evidence} onChange={e=>setManual({...manual,evidence:e.target.value})} placeholder="Avoid credentials and personal data"/></label><label>Remediation<textarea maxLength={4000} value={manual.remediation} onChange={e=>setManual({...manual,remediation:e.target.value})} placeholder="Recommended next steps"/></label></div><Button type="submit" disabled={!ready||!activeTargets.length}>Save finding</Button></form></Panel>}
  <Panel title="Findings inventory" sub={filtered.length+' of '+state.findings.length+' findings'}><div className="filters"><input aria-label="Search findings" value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search titles, scope or evidence…"/><select aria-label="Filter severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option>All severities</option>{severityList.map(s=><option key={s}>{s}</option>)}</select><select aria-label="Filter status" value={status} onChange={e=>setStatusFilter(e.target.value)}><option>All statuses</option>{statusList.map(s=><option key={s}>{s}</option>)}</select></div>
  {filtered.length?<div className="table-wrap"><table><thead><tr><th>Finding</th><th>Severity</th><th>Status</th><th>Source</th></tr></thead><tbody>{filtered.map(f=><tr key={f.id}><td><button className="text-button table-link" onClick={()=>showFindingDetail(f.id)}>{f.title}<small>{state.targets.find(t=>t.id===f.targetId)?.url}</small></button></td><td><Pill value={f.severity}/></td><td><Pill value={f.status}/></td><td>{f.source}</td></tr>)}</tbody></table></div>:<Empty title="No matching findings" description="Run a baseline or record a manually validated observation."/>}</Panel>
  {finding&&<Panel title={finding.title} sub={state.targets.find(t=>t.id===finding.targetId)?.url} action={<button aria-label="Close finding details" className="text-button" onClick={()=>setSelectedFinding('')}>✕</button>}><div className="detail-meta"><Pill value={finding.severity}/>{finding.confidence&&<Pill value={finding.confidence+' confidence'}/>}<label>Status <select value={finding.status} disabled={!ready} onChange={e=>api&&apply(()=>api.status(finding.id,e.target.value as Status),'Status updated')}>{statusList.map(s=><option key={s}>{s}</option>)}</select></label><small>Seen {finding.occurrences} time(s) · Last: {fmt(finding.lastSeen)}</small></div><div className="detail"><h3>Evidence</h3><p>{finding.evidence||'No evidence recorded.'}</p><h3>Remediation</h3><p>{finding.remediation||'No recommendation recorded.'}</p></div></Panel>}
 </>}
 {page==='Scan history'&&<>
  <Header title="Scan history" sub="Review previous assessments, their coverage and outcomes." action={<Button onClick={()=>navigate('New scan')}>＋ New scan</Button>}/>
  <Panel title="Assessment runs">{scanTable(state.scans)}</Panel>
  {scan&&<Panel title={scan.targetName} sub={scan.url} action={<Pill value={scan.status}/>}><div className="detail"><p>{scan.message}</p><div className="coverage-note"><strong>Coverage: {profileName(scan)}</strong><span>{scan.profile==='surface'?'All implemented observational checks ran on the authorized response. Active and authenticated vulnerability tests remain outside this profile.':scan.profile==='sql-lab'?'Only the selected lab input was evaluated. Other vulnerability categories were not tested.':scan.profile==='legacy-import'||scan.status==='imported'?'Imported observations only; no scan was executed.':'SQL injection, XSS and other active vulnerability classes were not tested.'}</span></div><small>Started {fmt(scan.startedAt)} · Finished {fmt(scan.finishedAt)}</small><h3>Checks performed</h3>{scan.checks.length?<div className="check-results">{scan.checks.map(c=><div key={c.label}>{c.label}<span className={cx((c.outcome==='Review'||c.outcome==='Limited')&&'red-text')}>{c.outcome}</span></div>)}</div>:<p>No assessment checks recorded.</p>}{scan.coverage&&scan.coverage.length>0&&<><h3>Module coverage</h3><div className="check-results coverage-results">{scan.coverage.map((c,i)=><div key={c.category+i}>{c.category}<span className={cx((c.state==='Not tested'||c.state==='Limited')&&'red-text')}>{c.state}</span></div>)}</div></>}<h3>Observations</h3>{scan.observations.length?<ul>{scan.observations.map((o,i)=><li key={i}>{o}</li>)}</ul>:<p>No observations recorded.</p>}<h3>Linked findings</h3>{scan.findingIds.map(id=>{const f=state.findings.find(x=>x.id===id);return f&&<button key={id} className="text-button finding-link" onClick={()=>showFindingDetail(id)}>{f.title} →</button>})}{!scan.findingIds.length&&<p>No linked findings.</p>}</div></Panel>}
 </>}
 {page==='Module catalog'&&<>
  <Header title="Module catalog" sub="Coverage and validation status of the original RASK project."/>
  <div className="overview-strip"><div className="overview-icon">▦</div><div><strong>All-in-one surface audit · SQL lab diagnostic</strong><p>The surface profile combines validated read-only checks. Active legacy modules remain gated until individually tested.</p></div></div>
  <Panel title="Scanner capabilities" action={<select aria-label="Filter modules" value={moduleFilter} onChange={e=>setModuleFilter(e.target.value)}>{['All categories',...new Set(modules.map(m=>m[3]))].map(m=><option key={m}>{m}</option>)}</select>}><div className="module-grid">{modules.filter(m=>moduleFilter==='All categories'||m[3]===moduleFilter).map(([title,desc,status,category])=><div className="module-card" key={title}><div><small>{category}</small><Pill value={status}/></div><h3>{title}</h3><p>{desc}</p></div>)}</div></Panel>
 </>}
 {page==='Reports'&&<>
  <Header title="Reports & data" sub="Export the local vulnerability tracker or review a previous CLI report."/>
  <div className="split"><Panel title="Export workspace" sub="Exports reflect recorded findings and scan outcomes."><div className="report-card"><div><strong>JSON workspace</strong><p>Targets, scan history and full finding records.</p></div><Button secondary disabled={!ready} onClick={()=>exportFile('json')}>Export JSON</Button></div><div className="report-card"><div><strong>CSV findings</strong><p>Spreadsheet-compatible inventory for review.</p></div><Button secondary disabled={!ready} onClick={()=>exportFile('csv')}>Export CSV</Button></div></Panel>
  <Panel title="Import legacy scanner report" sub="Review records produced by your original Python scanner."><div className="form"><label>Authorized matching target<select value={targetId} onChange={e=>setTargetId(e.target.value)}><option value="">Select a target</option>{targetOptions}</select></label><p className="hint">Only legacy JSON record counts will be imported. Raw payloads, sensitive evidence and unverified severity claims are not copied.</p><Button disabled={!ready||!targetId||running} onClick={()=>api&&apply(()=>api.importReport(targetId),'Import operation finished. Check scan history.')}>Choose JSON report</Button></div></Panel></div>
 </>}
 {page==='Settings'&&<>
  <Header title="Settings" sub="Local storage, application information and assessment policy."/>
  <Panel title="Workspace location" sub="RASK stores its workspace locally."><div className="storage"><code>{storage||'Unavailable outside the desktop application'}</code><Button secondary disabled={!ready} onClick={()=>api?.openData().catch(e=>setError(String(e)))}>Open data folder</Button></div><p className="hint">Back up workspace.json before moving the project. Export JSON for a readable copy.</p></Panel>
  <Panel title="About RASK"><div className="about"><Logo/><div><h3>Windows desktop foundation · v0.3.0</h3><p>Rapid Attack Surface Keeper. Find the risk before they do.</p><p>All-in-one observational surface audit, targeted SQL lab diagnostics and vulnerability tracking are available. Legacy Python modules remain gated.</p></div></div></Panel>
 </>}
 </main><footer className="footer"><span>RASK <b>·</b> Local security workspace</span><span>{running?'Assessment running':'Ready'} <i className={running?'busy-dot':'idle-dot'}/></span></footer>
 </div></div>
}
createRoot(document.getElementById('root')!).render(<App/>);
