const {contextBridge,ipcRenderer}=require('electron');
const call=(name,...args)=>ipcRenderer.invoke('rask:'+name,...args).then(r=>{if(!r.ok)throw new Error(r.error);return r.value;});
contextBridge.exposeInMainWorld('rask',{
  state:()=>call('state'),target:input=>call('target',input),revoke:id=>call('revoke',id),
  finding:input=>call('finding',input),status:(id,status)=>call('status',id,status),
  scan:(id,profile)=>call('scan',id,profile),labDiscover:(id,authorized)=>call('labDiscover',id,authorized),labScan:(id,candidateId,authorized)=>call('labScan',id,candidateId,authorized),cancel:()=>call('cancel'),importReport:id=>call('import',id),
  export:format=>call('export',format),storage:()=>call('storage'),openData:()=>call('openData'),
  onProgress:cb=>{const handler=(_e,phase)=>cb(phase);ipcRenderer.on('rask:progress',handler);return ()=>ipcRenderer.removeListener('rask:progress',handler);}
});
