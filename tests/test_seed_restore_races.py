"""Synthetic async UI contracts for the portable human-only restore helper."""
from pathlib import Path
import subprocess


def test_restore_clear_and_new_submission_retire_pending_results():
    helper = Path(__file__).parents[1] / 'secure_env_ingress/static/seed-restore.html'
    script = r"""
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(process.argv[1],'utf8').split('<script>')[1].split('</script>')[0];
function setup(){
 const nodes=Object.fromEntries(['restore','file','password','phrase','account','status','clear'].map(id=>[id,{value:'',textContent:'',focus(){this.focused=true;}}]));
 const meta={account:'synthetic.near',page_url:'https://synthetic.example/seed',word_count:12};
 const envelope={format:'secure-env-seed-backup-v1',iterations:600000,aad:JSON.stringify(meta),salt:Buffer.alloc(16).toString('base64'),iv:Buffer.alloc(12).toString('base64'),ciphertext:'AA=='};
 nodes.file.files=[{size:1000,text:async()=>JSON.stringify(envelope)}];
 const pending=[],events={};
 const crypto={subtle:{importKey:async()=>({}),deriveKey:async()=>({}),decrypt:()=>new Promise((resolve,reject)=>pending.push({resolve,reject}))}};
 const context=vm.createContext({document:{getElementById:id=>nodes[id]},window:{addEventListener:(name,fn)=>events[name]=fn},crypto,TextEncoder,TextDecoder,Uint8Array,atob:s=>Buffer.from(s,'base64').toString('binary')});
 vm.runInContext(source,context);
 const data=label=>new TextEncoder().encode(JSON.stringify({account:meta.account,page_url:meta.page_url,phrase:Array(12).fill(label).join(' ')}));
 async function start(){nodes.password.value='synthetic password';const done=nodes.restore.onsubmit({preventDefault(){}});while(!pending.length)await new Promise(r=>setImmediate(r));return {done,job:pending.shift()};}
 return {nodes,events,start,data};
}
(async()=>{
 for(const reject of [false,true]){
  const x=setup(),a=await x.start();x.nodes.clear.onclick();const status=x.nodes.status.textContent;
  if(reject)a.job.reject(Error('synthetic'));else a.job.resolve(x.data('alpha'));await a.done;
  assert.equal(x.nodes.phrase.value,'');assert.equal(x.nodes.account.textContent,'');assert.equal(x.nodes.status.textContent,status);assert.ok(!x.nodes.status.focused);
 }
 {
  const x=setup(),a=await x.start(),b=await x.start();b.job.resolve(x.data('beta'));await b.done;a.job.resolve(x.data('alpha'));await a.done;
  assert.equal(x.nodes.phrase.value,Array(12).fill('beta').join(' '));
 }
 {
  const x=setup(),a=await x.start();x.events.pagehide();a.job.resolve(x.data('alpha'));await a.done;assert.equal(x.nodes.phrase.value,'');
 }
 {
  const x=setup(),a=await x.start();a.job.resolve(x.data('alpha'));await a.done;assert.equal(x.nodes.phrase.value,Array(12).fill('alpha').join(' '));assert.ok(x.nodes.status.focused);x.nodes.clear.onclick();assert.equal(x.nodes.phrase.value,'');
 }
 console.log('5 synthetic restore race scenarios passed');
})().catch(error=>{console.error(error);process.exit(1)});
"""
    completed = subprocess.run(['node', '-e', script, str(helper)], capture_output=True,
                               text=True, timeout=20, check=True)
    assert '5 synthetic restore race scenarios passed' in completed.stdout
