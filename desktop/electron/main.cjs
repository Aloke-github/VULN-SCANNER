const {app,BrowserWindow,ipcMain,dialog,shell,session} = require('electron');
const path=require('node:path');
const fs=require('node:fs');
const {pathToFileURL}=require('node:url');
const {Store,csv}=require('./store.cjs');
const {audit}=require('./audit.cjs');
const {surfaceAudit}=require('./surface.cjs');
const sqlLab=require('./sql-lab.cjs');
const labCandidates=new Map();

let win,store,running=null;
const devRoot=path.resolve(__dirname,'../..');
const preferred=process.platform==='win32' ? 'D:\\PROJECTS\\RASK' : '';
const dataDir=process.env.RASK_DATA_DIR ? path.resolve(process.env.RASK_DATA_DIR) :
  !app.isPackaged ? path.join(devRoot,'data') :
  preferred && fs.existsSync(preferred) ? path.join(preferred,'data') :
  path.join(app.getPath('appData'),'RASK','workspace');
fs.mkdirSync(dataDir,{recursive:true});
const userData=path.join(dataDir,'electron');
fs.mkdirSync(userData,{recursive:true});
app.setPath('userData',userData);

const index=path.resolve(__dirname,'../dist/index.html');
const origin=pathToFileURL(index).href;
function handle(channel,fn) {
  ipcMain.handle(channel,async (event,...args)=>{
    try {
      if (!win || event.sender!==win.webContents || event.senderFrame?.url!==origin) throw new Error('Unauthorized renderer.');
      return {ok:true,value:await fn(...args)};
    } catch(e) {return {ok:false,error:String(e?.message||'Operation failed').slice(0,500)};}
  });
}
function broadcast(phase) {
  if(win&&!win.isDestroyed())win.webContents.send('rask:progress',phase);
}
function snapshot(){return store.snapshot();}
function setup() {
  handle('rask:state',snapshot);
  handle('rask:target',input=>{store.addTarget(input);return snapshot();});
  handle('rask:revoke',id=>{if(running)throw new Error('Cancel or finish the running scan before revoking scope.');store.revokeTarget(id);return snapshot();});
  handle('rask:finding',input=>{store.addFinding(input);return snapshot();});
  handle('rask:status',(id,status)=>{store.setStatus(id,status);return snapshot();});
  handle('rask:scan',async (id,profile='baseline')=>{
    if(!['baseline','surface'].includes(profile))throw new Error('Unknown assessment profile.');
    if(running)throw new Error('A scan is already running.');
    const scan=store.startScan(id,profile);
    const controller=new AbortController();running=controller;
    try {
      const result=await (profile==='surface'?surfaceAudit:audit)(scan.url,{signal:controller.signal,progress:broadcast});
      store.finishScan(scan.id,result);
    } catch(e) {
      const cancelled=controller.signal.aborted;
      store.finishScan(scan.id,{status:cancelled?'cancelled':'failed',message:cancelled?'Cancelled by user':String(e.message||'Network request failed')});
    } finally {running=null;}
    return snapshot();
  });
  handle('rask:labDiscover',async (id,authorized)=>{
    if(running)throw new Error('A scan is already running.');
    if(authorized!==true)throw new Error('Reconfirm authorization for the selected training lab.');
    const target=store.target(id);
    const controller=new AbortController();running=controller;
    try {
      labCandidates.clear();
      const result=await sqlLab.discover(target.url,{signal:controller.signal,progress:broadcast});
      const issued=new Map(result.candidates.map(candidate=>[candidate.id,candidate]));
      labCandidates.set(id,{issued,expires:Date.now()+10*60*1000});
      return {message:result.message,candidates:result.candidates.map(({id,endpoint,parameter})=>({id,endpoint,parameter}))};
    } finally{running=null;}
  });
  handle('rask:labScan',async (id,candidateId,authorized)=>{
    if(running)throw new Error('A scan is already running.');
    if(authorized!==true)throw new Error('Reconfirm authorization for the selected endpoint.');
    const target=store.target(id);
    const cache=labCandidates.get(id),candidate=cache?.issued.get(candidateId);
    if(!candidate||cache.expires<Date.now())throw new Error('Discover lab inputs again before testing.');
    const scan=store.startScan(id,'sql-lab');
    const controller=new AbortController();running=controller;
    try {
      const result=await sqlLab.inspect(target.url,candidate,{signal:controller.signal,progress:broadcast});
      store.finishScan(scan.id,result);
    }catch(e){
      const cancelled=controller.signal.aborted;
      store.finishScan(scan.id,{status:cancelled?'cancelled':'failed',message:cancelled?'Cancelled by user':String(e.message||'Diagnostic failed')});
    }finally{running=null;labCandidates.delete(id);}
    return snapshot();
  });
  handle('rask:cancel',()=>{running?.abort(); return true;});
  handle('rask:import',async id=>{
    if(running)throw new Error('Wait until the running scan completes.');
    store.target(id);
    const choice=await dialog.showOpenDialog(win,{title:'Import legacy scanner JSON',properties:['openFile'],filters:[{name:'JSON report',extensions:['json']}]});
    if(choice.canceled)return snapshot();
    const file=choice.filePaths[0];
    if(fs.statSync(file).size>5*1024*1024)throw new Error('Report exceeds the 5 MB import limit.');
    store.importLegacy(id,JSON.parse(fs.readFileSync(file,'utf8')));return snapshot();
  });
  handle('rask:export',async format=>{
    if(!['json','csv'].includes(format))throw new Error('Unsupported export format.');
    const choice=await dialog.showSaveDialog(win,{title:'Export RASK workspace',defaultPath:path.join(dataDir,'rask-report.'+format),filters:[{name:format.toUpperCase(),extensions:[format]}]});
    if(choice.canceled)return false;
    fs.writeFileSync(choice.filePath,format==='json'?JSON.stringify(snapshot(),null,2):'\uFEFF'+csv(snapshot()),'utf8');return true;
  });
  handle('rask:storage',()=>dataDir);
  handle('rask:openData',async()=>{const error=await shell.openPath(dataDir);if(error)throw new Error(error);return true;});
}
function createWindow() {
  win=new BrowserWindow({width:1440,height:920,minWidth:1080,minHeight:680,backgroundColor:'#000000',title:'RASK',icon:path.join(__dirname,'../assets/rask.png'),show:false,
    autoHideMenuBar:true,webPreferences:{preload:path.join(__dirname,'preload.cjs'),contextIsolation:true,sandbox:true,nodeIntegration:false,webSecurity:true,devTools:!app.isPackaged}});
  win.setMenu(null);
  win.webContents.setWindowOpenHandler(()=>({action:'deny'}));
  win.webContents.on('will-navigate',e=>e.preventDefault());
  win.once('ready-to-show',()=>win.show());
  win.loadFile(index);
}
if(!app.requestSingleInstanceLock())app.quit();
else {
  app.on('second-instance',()=>{if(win){if(win.isMinimized())win.restore();win.focus();}});
  app.whenReady().then(()=>{
    session.defaultSession.setPermissionRequestHandler((_w,_p,cb)=>cb(false));
    session.defaultSession.setPermissionCheckHandler(()=>false);
    try {store=new Store(dataDir);setup();createWindow();}catch(e){dialog.showErrorBox('RASK workspace error',String(e.message));app.quit();}
  });
}
app.on('window-all-closed',()=>{running?.abort();app.quit();});
