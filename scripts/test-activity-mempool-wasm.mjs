import fs from 'node:fs';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
globalThis.window=globalThis;globalThis.self=globalThis;
assert(process.argv[2], 'usage: node scripts/test-activity-mempool-wasm.mjs <generated-package>');
const pkg=process.argv[2];
let started=0,aborted=0,displayStarted=0,holdMempool=false;
globalThis.fetch=async request=>{
 const display=new URL(request.url).pathname.endsWith('/txs/mempool');
 if(display&&!holdMempool){
  const r=new Response('[]',{status:200});Object.defineProperty(r,'url',{value:request.url});return r;
 }
 if(display)displayStarted++;else started++;
 return new Promise((_,reject)=>{
  const abort=()=>{aborted++;reject(new DOMException('Test request aborted','AbortError'));};
  if(request.signal.aborted)abort();else request.signal.addEventListener('abort',abort,{once:true});
 });
};
const api=await import(pathToFileURL(pkg+'/zinc_core.js'));api.initSync({module:fs.readFileSync(pkg+'/zinc_core_bg.wasm')});
const w=new api.ZincWasmWallet('regtest','abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about','dual',undefined,0,'account','native');
const wait=async check=>{for(let n=0;n<100&&!check();n++)await new Promise(r=>setTimeout(r,10));assert(check(),'test read must start');};
let error=null;const sync=w.sync('https://example.invalid/esplora',true).catch(e=>{error=String(e);});
await wait(()=>started>0);const result=await w.probeActivityMempool('https://example.invalid/esplora');
await new Promise(r=>setTimeout(r,25));
const beforeCleanup={probeResult:result,fullReadAborted:aborted>0,fullSyncError:error};
if(error!==null){let retryError=null;await w.sync('https://example.invalid/esplora',true).catch(e=>{retryError=String(e);});beforeCleanup.retryError=retryError;}
w.retireSyncGeneration();await sync;w.free();
console.log(JSON.stringify(beforeCleanup));assert.equal(beforeCleanup.fullReadAborted,false,'a display mempool probe must not abort an authoritative full sync');

// Lock/context retirement must cancel both independently owned reads.
holdMempool=true;
const other=new api.ZincWasmWallet('regtest','abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about','dual',undefined,0,'account','native');
const oldStarted=started,oldAborted=aborted;
const otherSync=other.sync('https://example.invalid/esplora',true).catch(()=>null);
await wait(()=>started>oldStarted);
const otherProbe=other.probeActivityMempool('https://example.invalid/esplora');
await wait(()=>displayStarted>0);
other.lockPrivateMaterial();
assert.equal(await otherProbe,null);
await otherSync;
assert(aborted-oldAborted>=2,'lock must cancel full-sync and display HTTP work');
other.free();
console.log('PASS: display hints preserve live syncs; lock retires both read owners.');
