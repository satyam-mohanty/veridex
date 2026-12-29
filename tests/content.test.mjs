import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';

const source = await readFile(new URL('../veridex-extension/content.js', import.meta.url), 'utf8');
function setup() {
  let created = 0;
  const context = vm.createContext({
    document: { readyState: 'loading', addEventListener() {}, createElement() { created++; throw new Error('Unexpected annotation'); } },
    location: { hostname: 'www.google.com' }, URL, console,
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
