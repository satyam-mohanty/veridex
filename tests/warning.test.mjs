import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
import {webcrypto} from 'node:crypto';
const config=(await readFile(new URL('../veridex-extension/config.js',import.meta.url),'utf8')).replaceAll('export ','');
const worker=(await readFile(new URL('../veridex-extension/background.js',import.meta.url),'utf8')).replace(/^import .*\n/,'');
function harness(){
 const state={},listeners={},navigations=[];
 const event=name=>({addListener(fn){listeners[name]=fn;}});
 const storage={async get(keys){if(keys===null)return {...state};return Object.fromEntries((Array.isArray(keys)?keys:[keys]).filter(key=>key in state).map(key=>[key,state[key]]));},async set(value){Object.assign(state,value);},async remove(keys){for(const key of Array.isArray(keys)?keys:[keys])delete state[key];}};
 const chrome={storage:{local:storage,session:storage},action:{async setBadgeText(){},async setBadgeBackgroundColor(){}},
 runtime:{id:'test',getURL:path=>'chrome-extension://test/'+path,onMessage:event('message'),onStartup:event('startup'),onInstalled:event('installed')},
 tabs:{async update(id,value){navigations.push({id,...value});},onRemoved:event('removed')},webNavigation:{onBeforeNavigate:event('before'),onCompleted:event('completed')},alarms:{onAlarm:event('alarm')}};
 vm.runInContext(config+'\n'+worker,vm.createContext({chrome,URL,crypto:webcrypto,setTimeout,clearTimeout,AbortController,console}));
 return {state,navigations,send:(message,sender)=>new Promise(resolve=>listeners.message(message,{id:'test',...sender},resolve))};
}
test('warning opens in the originating tab and exposes no URL in the warning query',async()=>{
 const h=harness();
 const response=await h.send({type:'OPEN_LINK_WARNING',url:'https://suspicious.example/path?account=123',result:{reasons:['A password was requested']}},{tab:{id:4}});
 assert.equal(response.success,true);
 assert.equal(h.navigations[0].id,4);
 assert.doesNotMatch(h.navigations[0].url,/account|suspicious/);
 const id=new URL(h.navigations[0].url).searchParams.get('id');
 const sender={url:'chrome-extension://test/warning/warning.html?id='+id,tab:{id:4}};
 assert.equal((await h.send({type:'GET_LINK_WARNING',id},sender)).url,'https://suspicious.example/path?account=123');
 assert.equal((await h.send({type:'GET_LINK_WARNING',id},{...sender,tab:{id:5}})).success,false);
 assert.equal((await h.send({type:'GET_LINK_WARNING',id},{url:'https://attacker.example/',tab:{id:4}})).success,false);
 assert.equal((await h.send({type:'CONTINUE_LINK_WARNING',id},sender)).url,'https://suspicious.example/path?account=123');
 assert.equal((await h.send({type:'CONTINUE_LINK_WARNING',id},sender)).success,false);
});
test('non-web URLs cannot be opened by the warning page',async()=>{
 const h=harness();
 const response=await h.send({type:'OPEN_LINK_WARNING',url:'javascript:alert(1)'},{tab:{id:4}});
 assert.equal(response.success,false);
 assert.equal(h.navigations.length,0);
});
