import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('../veridex-extension/content.js', import.meta.url), 'utf8');
function setup() {
  let created = 0;
  const context = vm.createContext({
    document: { readyState: 'loading', addEventListener() {}, createElement() { created++; throw new Error('Unexpected annotation'); } },
    location: { hostname: 'www.google.com' }, window: {addEventListener() {}}, URL, console,
    setTimeout, clearTimeout
  });
  vm.runInContext(source, context);
  return { context, created: () => created };
}
function link({ control = false, message = false, search = false, heading = false, visible = true, text = 'Website' } = {}) {
  return {
    isConnected: true, href: 'https://example.com/', textContent: text,
    getClientRects: () => visible ? [{}] : [],
    closest(selector) {
      if (selector.startsWith('nav,')) return control ? {} : null;
      if (selector === '#search') return search ? {} : null;
      return message ? {} : null;
    },
    querySelector: () => heading ? {} : null
  };
}
test('page controls, hidden links and ordinary sitelinks are excluded', () => {
  const { context } = setup();
  for (const options of [{control:true,search:true,heading:true}, {visible:false,message:true}, {search:true}, {text:'',message:true}, {}]) {
    context.link = link(options);
    assert.equal(vm.runInContext('isContentLink(link)', context), false);
  }
});
test('visible message links and primary search results remain eligible', () => {
  const { context } = setup();
  for (const options of [{message:true}, {search:true,heading:true}]) {
    context.link = link(options);
    assert.equal(vm.runInContext('isContentLink(link)', context), true);
  }
});
test('ineligible controls never insert link badges', () => {
  const { context, created } = setup();
  context.link = link({control:true,message:true});
  for (const risk of ['LOW','SAFE','UNKNOWN']) {
    context.result = {risk_level:risk};
    vm.runInContext('injectLinkIcon(link, result)', context);
  }
  assert.equal(created(),0);
});
test('legacy technical messages are translated to plain language', () => {
  const { context } = setup();
  assert.doesNotMatch(vm.runInContext('displayReason("Matches model training data")', context), /model|training/i);
  assert.equal(vm.runInContext('riskTitle("MEDIUM")', context), 'Check this message');
});

test('eligible links show stable ticks, counts and clickable redirect chains', () => {
  const context = vm.createContext({
    document: { readyState: 'loading', addEventListener() {},
      createElement() { return {style: {},children: [],listeners: {}, classList: {contains(){return false;}},
        setAttribute(name,value){this[name]=value;}, addEventListener(name,handler){this.listeners[name]=handler;},
        appendChild(child){this.children.push(child);}, append(...children){this.children.push(...children);},
        attachShadow(){this.shadowRoot={appendChild: child=>{this.glyph=child;}};return this.shadowRoot;},
        getBoundingClientRect(){return {bottom:10,left:10};}};},
      createTextNode(text){return {textContent:text};}, body:{appendChild(tip){context.tooltip=tip;}}
    }, location:{hostname:'www.google.com'}, window:{innerWidth:1200,addEventListener(){}}, URL, console,setTimeout,clearTimeout
  });
  vm.runInContext(source,context);
  const a = link({search:true,heading:true});
  a.parentNode={insertBefore(badge){context.badge=badge;},appendChild(badge){context.badge=badge;}};
  a.nextSibling={};
  a.querySelector=()=>({appendChild(badge){context.badge=badge;}});
  context.link=a;
  context.result={risk_level:'LOW',confidence:.95,redirect_count:2,final_url_safe:true,
    redirect_chain:['https://first.example/','https://second.example/','https://last.example/']};
  vm.runInContext('injectLinkIcon(link,result)',context);
  assert.equal(context.badge.glyph.textContent,'✓ 2');
  assert.match(context.badge.style.cssText,/rotate: none !important/);
  assert.equal(context.badge.role,'button');
  context.badge.listeners.click({preventDefault(){},stopPropagation(){}});
  assert.ok(context.tooltip.children.some(child=>child.className==='veridex-link-tooltip-chain' && child.children.length===3));
  context.result={risk_level:'HIGH',confidence:.9,redirect_count:0};
  vm.runInContext('injectLinkIcon(link,result)',context);
  assert.equal(context.badge.glyph.textContent,'!');
});

test('dangerous email links are intercepted before navigation; ordinary links are unchanged', () => {
  const sent=[];
  const container={};
  const anchor={tagName:'A',href:'https://suspicious.example/',closest:()=>container};
  const context=vm.createContext({
    document:{readyState:'loading',addEventListener(){}},window:{addEventListener(){}},
    chrome:{runtime:{id:'test',sendMessage(message,reply){sent.push(message);reply({success:true});}}},
    setTimeout,clearTimeout,URL,console,container,anchor
  });
  vm.runInContext(source,context);
  let stopped=0;
  context.event={type:'click',button:0,composedPath:()=>[anchor],preventDefault(){stopped++;},stopImmediatePropagation(){}};
  vm.runInContext('if (typeof scanningPaused !== "undefined") scanningPaused=false; interceptDangerousLink(event)',context);
  assert.equal(stopped,0);
  vm.runInContext('dangerousEmails.set(container,{risk_level:"HIGH",reasons:["Secret requested"]});interceptDangerousLink(event)',context);
  assert.equal(stopped,1);
  assert.equal(sent[0].type,'OPEN_LINK_WARNING');
  assert.equal(sent[0].url,anchor.href);
});

