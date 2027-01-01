const fs = require('node:fs');
const path = require('node:path');
const {randomUUID} = require('node:crypto');
const {normalizeUrl} = require('./audit.cjs');
const SEVERITIES = ['Critical','High','Medium','Low','Info'];
const STATUSES = ['Needs review','Confirmed','Remediated','Dismissed','Accepted'];
const text = (value, max = 160) => typeof value === 'string' ? value.trim().slice(0,max) : '';
const now = () => new Date().toISOString();

class Store {
  constructor(dir) {
    this.dir = dir;
    this.file = path.join(dir,'workspace.json');
    fs.mkdirSync(dir, {recursive:true});
    this.state = {version:1, targets:[], scans:[], findings:[]};
    if (fs.existsSync(this.file)) {
      const value = JSON.parse(fs.readFileSync(this.file,'utf8'));
      if (value.version !== 1 || !Array.isArray(value.targets) || !Array.isArray(value.scans) || !Array.isArray(value.findings)) throw new Error('Invalid workspace. Restore a valid workspace.json backup.');
      this.state = value;
      let changed = false;
      for (const scan of this.state.scans) if (scan.status === 'running') {
        Object.assign(scan,{status:'interrupted', finishedAt:now(), message:'Previous session ended before the scan completed.'});
        changed = true;
      }
      if (changed) this.save();
    }
  }
  save() {
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.state,null,2), {encoding:'utf8', mode:0o600});
    fs.renameSync(tmp,this.file);
  }
  snapshot() { return structuredClone(this.state); }
  addTarget(input) {
    if (input?.authorized !== true) throw new Error('Confirm authorization before saving this target.');
    const url = normalizeUrl(input.url);
    const existing=this.state.targets.find(t=>t.url===url);
    if(existing && !existing.revokedAt) throw new Error('This exact URL is already in your scope.');
    if(existing) {
      Object.assign(existing,{name:text(input.name)||existing.name,authorizedAt:now(),revokedAt:null});
      this.save();return existing;
    }
    const t={id:randomUUID(), name:text(input.name) || new URL(url).hostname, url, authorizedAt:now(), createdAt:now()};
    this.state.targets.unshift(t);this.save();return t;
  }
  target(id) {
    const t = this.state.targets.find(t=>t.id===id);
    if (!t || !t.authorizedAt || t.revokedAt) throw new Error('Select a saved authorized target.');
    return t;
  }
  revokeTarget(id) {
    const t=this.target(id);t.revokedAt=now();this.save();return t;
  }
  startScan(id, profile='baseline') {
    const t=this.target(id);
    const scan={id:randomUUID(), targetId:id, targetName:t.name, url:t.url, startedAt:now(), finishedAt:null, status:'running', profile, checks:[], observations:[], coverage:[], findingIds:[], message:'Read-only baseline'};
    this.state.scans.unshift(scan);this.save();return scan;
  }
  finishScan(scanId, result) {
    const scan=this.state.scans.find(s=>s.id===scanId);
    if (!scan || scan.status!=='running') throw new Error('Scan is not running.');
    const findingIds=[];
    for (const candidate of result.findings || []) {
      const existing=this.state.findings.find(f=>f.targetId===scan.targetId && f.key===candidate.key);
      if(existing) {
        existing.lastSeen=now();existing.occurrences+=1;existing.evidence=candidate.evidence;
        if (existing.status==='Remediated') existing.status='Needs review';
        if(existing.status==='Needs review' && candidate.confidence){existing.title=candidate.title;existing.severity=candidate.severity;existing.confidence=candidate.confidence;existing.remediation=candidate.remediation;}
        findingIds.push(existing.id);
      } else {
        const finding={...candidate, id:randomUUID(), targetId:scan.targetId, source:scan.profile==='sql-lab'?'SQL Lab':scan.profile==='surface'?'Surface audit':'Baseline', status:'Needs review', firstSeen:now(), lastSeen:now(), occurrences:1};
        this.state.findings.unshift(finding);findingIds.push(finding.id);
      }
    }
    Object.assign(scan, {status:result.status, finishedAt:now(), checks:result.checks||[], observations:result.observations||[], coverage:result.coverage||[], findingIds, message:text(result.message,300) || 'Read-only baseline'});
    this.save();return scan;
  }
  addFinding(input) {
    const t=this.target(input?.targetId);
    const title=text(input?.title);
    if (!title || !SEVERITIES.includes(input.severity)) throw new Error('Enter a title and select a severity.');
    const finding={id:randomUUID(), key:randomUUID(), targetId:t.id, title, severity:input.severity,
      evidence:text(input.evidence,4000), remediation:text(input.remediation,4000), source:'Manual',
      status:'Needs review', firstSeen:now(), lastSeen:now(), occurrences:1};
    this.state.findings.unshift(finding);this.save();return finding;
  }
  setStatus(id,status) {
    if (!STATUSES.includes(status)) throw new Error('Invalid status.');
    const f=this.state.findings.find(f=>f.id===id);
    if (!f) throw new Error('Finding no longer exists.');
    f.status=status;this.save();return f;
  }
  importLegacy(id, raw) {
    const t=this.target(id);
    if (!Array.isArray(raw)) throw new Error('Select a legacy scanner JSON report containing an array.');
    const matching=raw.filter(row=>row && typeof row.url==='string' && (()=>{try{return normalizeUrl(row.url)===t.url;}catch{return false;}})());
    if (!matching.length) throw new Error('This report does not contain the exact saved target URL.');
    const keys=['xss','sqli','cmdi','lfi','jwt','exposed','recon','api','cors','ssrf','secrets','graphql','headers','ssti','upload','js','idor'];
    const scan=this.startScan(id, 'legacy-import');
    const observations=['Imported legacy report. Raw evidence and payloads were not copied. Counts are unverified records, not validated vulnerabilities.'];
    for (const key of keys) {
      let count=0;
      for (const entry of matching) {
        const v=entry[key];
        count+=Array.isArray(v)?v.length:(v && typeof v==='object'?Object.values(v).filter(Array.isArray).reduce((a,b)=>a+b.length,0):0);
      }
      if(count) observations.push(key.toUpperCase()+': '+count+' legacy records');
    }
    return this.finishScan(scan.id,{status:'imported',observations,message:'Legacy import — manual review required'});
  }
}
function csv(state) {
  const columns=['Title','Severity','Confidence','Status','Target','Source','First seen','Last seen','Occurrences','Evidence','Remediation'];
  const cell=v=>{
    let s=String(v??'');
    if (/^[\s]*[=+\-@]|^[\t\r\n]/.test(s)) s="'"+s;
    return '"'+s.replace(/"/g,'""')+'"';
  };
  const rows=state.findings.map(f=>[f.title,f.severity,f.confidence||'',f.status,state.targets.find(t=>t.id===f.targetId)?.url||'',f.source,f.firstSeen,f.lastSeen,f.occurrences,f.evidence,f.remediation]);
  return [columns,...rows].map(r=>r.map(cell).join(',')).join('\r\n');
}
module.exports={Store,csv};
