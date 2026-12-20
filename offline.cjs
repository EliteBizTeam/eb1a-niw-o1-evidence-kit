// Run with Node.js 18+ using "node offline.cjs". No packages, browser or server needed.
// Only the bundled fictional fixtures and synthetic selections are used. Downloads stay in memory.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { createHash } = require('node:crypto');
const { runInNewContext } = require('node:vm');
const { Blob } = require('node:buffer');
const root = __dirname;
const read = file => new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(join(root, file)));
const html = read('index.html').replace(/\r\n?/g, '\n');
const options = JSON.parse(read('options.json'));
const examples = JSON.parse(read('examples.json'));
const template = JSON.parse(read('template.json'));
const categories = ['EB-1A', 'EB-2 NIW', 'O-1'];
const fields = ['role', 'date', 'source', 'confirmation'];
const keys = ['category', ...fields];
const languages = ['ru', 'en', 'uk'];
const optionKeys = fields.filter(key => key !== 'date');
const codes = Object.fromEntries(optionKeys.map(key => [key, options[key].map(item => item.id)]));
const topics = ['award', 'judging', 'press', 'reference'];
const manuals = {
  A: 'https://www.uscis.gov/policy-manual/volume-6-part-f-chapter-2',
  N: 'https://www.uscis.gov/policy-manual/volume-6-part-f-chapter-5',
  O: 'https://www.uscis.gov/policy-manual/volume-2-part-m-chapter-4'
};
// Importing openPage for other local checks should not start a second test run.
const check = require.main === module ? test : () => {};

// The fixed codes and ISO dates in this format have no embedded commas or line breaks.
function parseCSV(data) {
  const [header, ...rows] = data.replace(/\r?\n$/, '').split(/\r?\n/).map(line =>
    line.split(',').map(value => value.replace(/^"([^"]*)"$/, '$1')));
  assert.deepEqual(header, keys);
  return rows.map(values => {
    assert.equal(values.length, keys.length);
    return Object.fromEntries(keys.map((key, index) => [key, values[index]]));
  });
}

function checkRows(rows) {
  for (const row of rows) {
    assert.deepEqual(Object.keys(row), keys);
    assert.ok(categories.includes(row.category));
    for (const key of fields) {
      const value = row[key];
      assert.equal(typeof value, 'string');
      if (value === '') continue;
      if (key !== 'date') assert.ok(codes[key].includes(value), key);
      else {
        assert.match(value, /^(?!0000)\d{4}-\d{2}-\d{2}$/);
        assert.equal(new Date(value).toISOString().slice(0, 10), value);
      }
    }
  }
}

check('CSV and JSON match the three fictional examples and the empty template', () => {
  for (const [file, rows] of [['examples', examples], ['template', template]]) {
    checkRows(rows);
    assert.deepEqual(parseCSV(read(file + '.csv')), rows);
    assert.deepEqual(rows.map(row => row.category), categories);
  }
  assert.deepEqual(examples.map(row => fields.filter(key => !row[key])), [['confirmation'], ['date'], ['role','source']]);
  assert.ok(template.every(row => fields.every(key => row[key] === '')));
});

check('options.json supplies distinct codes, three translations and valid manual references', () => {
  const available = new Set();
  for (const key of optionKeys) {
    assert.equal(new Set(codes[key]).size, options[key].length, key);
    for (const { id, labels, refs } of options[key]) {
      assert.match(id, /^[a-z]+(?:_[a-z]+)*$/);
      assert.equal(labels.length, languages.length);
      assert.ok(labels.every(label => typeof label === 'string' && label.trim()), id);
      assert.equal(new Set(refs).size, refs.length);
      for (const ref of refs) {
        assert.match(ref, /^(?:A(?:[1-9]|10)|N|O)$/);
        available.add(ref);
      }
    }
  }
  assert.equal(available.size, 12);
});

const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
const source = scripts.filter(match => !match[1].includes('application/json')).map(match => match[2]).join('\n');
const css = [...html.matchAll(/<style>([\s\S]*?)<\/style>/gi)].map(match => match[1]).join('\n');

check('CSP pins the local script and CSS, allows only embedded fonts and blocks network access', () => {
  const policy = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i)[1];
  const directives = new Map(policy.split(';').map(rule => rule.trim()).filter(Boolean).map(rule => {
    const [key, ...values] = rule.split(/\s+/);
    return [key, values.join(' ')];
  }));
  for (const rule of ['default-src', 'connect-src', 'form-action', 'base-uri']) {
    assert.equal(directives.get(rule), "'none'", rule);
  }
  assert.equal(directives.get('font-src'), 'data:');
  for (const [key, value] of [['script-src', source], ['style-src', css]]) {
    assert.ok(value.trim());
    const hash = createHash('sha256').update(value, 'utf8').digest('base64');
    assert.equal(directives.get(key), "'sha256-" + hash + "'", key);
  }
  assert.doesNotMatch(policy, /https?:|unsafe-|blob:|\*/i);
  assert.match(html, /name="referrer"\s+content="no-referrer"/i);
  const assets = [...css.matchAll(/\burl\s*\(\s*['"]?([^)'"]+)['"]?\s*\)/gi)];
  for (const [, uri] of assets) {
    assert.match(uri, /^data:font\/woff2;base64,[a-z0-9+/]+=*$/i);
    assert.equal(Buffer.from(uri.split(',')[1], 'base64').toString('ascii', 0, 4), 'wOF2');
  }
  const markup = html.replace(css, '');
  assert.doesNotMatch(markup, /<(?:form|iframe|img|image|link|audio|video|object|embed)\b|<script[^>]+\bsrc\s*=|@import\b|\burl\s*\(/i);
  assert.doesNotMatch(css, /@import\b/i);
  assert.doesNotMatch(source, /\b(?:fetch|XMLHttpRequest|sendBeacon|WebSocket|EventSource|localStorage|sessionStorage|indexedDB|cookie|postMessage|innerHTML)\b/);
});

// Small DOM adapter for the shipped event handlers. Browser layout is checked separately.
function openPage(options={}) {
  const downloads = [], timers = [], blobs = new Map(), dom = Object.create(null);
  const document = { activeElement: null };
  let blobId = 0;
  class Element {
    constructor(tag) {
      this.tag = tag;
      this.children = [];
      this.dataset = {};
      this.attrs = {};
      this.hidden = this.open = false;
      this._text = this.className = this.value = '';
      this.classList = {
        contains: key => this.className.split(/\s+/).includes(key),
        toggle: (key, force) => {
          const values = new Set(this.className.split(/\s+/).filter(Boolean));
          const on = force === undefined ? !values.has(key) : !!force;
          if (on) values.add(key); else values.delete(key);
          this.className = Array.from(values).join(' ');
          return on;
        }
      };
    }
    append(...items) {
      for (const item of items) {
        if (typeof item === 'string') this._text += item;
        else { item.parentElement = this; this.children.push(item); }
      }
    }
    replaceChildren(...items) {
      for (const item of this.children) item.parentElement = null;
      this.children = [];
      this._text = '';
      this.append(...items);
    }
    get textContent() { return this._text + this.children.map(el => el.textContent).join(''); }
    set textContent(value) { this.replaceChildren(String(value ?? '')); }
    get lastElementChild() { return this.children.at(-1); }
    get options() { return this.querySelectorAll('option'); }
    add(item) { this.append(item); }
    setAttribute(key, value) {
      this.attrs[key] = String(value);
      if (key === 'class') this.className = String(value);
      if (key === 'hidden' || key === 'open') this[key] = true;
      if (key.startsWith('data-')) this.dataset[key.slice(5)] = String(value);
      if (['id','href','rel','target','type','lang','value'].includes(key)) this[key] = String(value);
    }
    getAttribute(key) { return this.attrs[key] ?? null; }
    removeAttribute(key) {
      delete this.attrs[key];
      if (key === 'hidden' || key === 'open') this[key] = false;
      if (key.startsWith('data-')) delete this.dataset[key.slice(5)];
    }
    addEventListener(event, fn) { this['on' + event] = fn; }
    focus() { document.activeElement = this; }
    click() {
      if (this.tag === 'a') downloads.push({ name: this.download, blob: blobs.get(this.href) });
      else if (!this.disabled) return this.onclick?.({ target: this, currentTarget: this, preventDefault() {} });
    }
    matches(selector) {
      if (selector.startsWith('.')) return this.classList.contains(selector.slice(1));
      if (selector.startsWith('#')) return this.id === selector.slice(1);
      const data = selector.match(/^\[data-([\w-]+)(?:=["']?([^"'\]]+)["']?)?\]$/);
      if (data) return data[2] ? this.dataset[data[1]] === data[2] : Object.hasOwn(this.dataset, data[1]);
      return selector === this.tag;
    }
    closest(selector) { return this.matches(selector) ? this : this.parentElement?.closest(selector) ?? null; }
    querySelector(selector) {
      for (const child of this.children) {
        if (child.matches(selector)) return child;
        const found = child.querySelector(selector);
        if (found) return found;
      }
      return null;
    }
    querySelectorAll(selector) {
      const result = [];
      for (const child of this.children) {
        if (child.matches(selector)) result.push(child);
        result.push(...child.querySelectorAll(selector));
      }
      return result;
    }
  }
  class Option extends Element {
    constructor(text, value) { super('option'); this.text = this.textContent = text; this.value = value; }
  }

  // Parse only the body structure and attributes needed by this static page.
  const body = new Element('body'), stack = [body];
  const markup = html.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i)[1]
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '').replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, '');
  for (const [, closing, tag, attrs] of markup.matchAll(/<(\/?)([\w-]+)\b([^>]*)>/g)) {
    if (closing) { if (stack.at(-1).tag === tag) stack.pop(); continue; }
    const el = new Element(tag);
    for (const [, key, value] of attrs.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) el.setAttribute(key, value ?? '');
    stack.at(-1).append(el);
    if (el.id) dom[el.id] = el;
    if (!/^(?:input|br|hr|img|wbr|source|area|col|embed|param|track)$/.test(tag) && !attrs.endsWith('/')) stack.push(el);
  }
  for (const [, attrs, data] of scripts) {
    const id = attrs.match(/\bid="([^"]+)"/)?.[1];
    if (id) { dom[id] = new Element('script'); dom[id].textContent = data; }
  }
  const langControl = dom.language || dom.lang;
  if (!langControl.value) langControl.value = 'ru';
  Object.assign(document, {
    documentElement: new Element('html'), body,
    getElementById: id => dom[id] || body.querySelector('#' + id),
    querySelector: selector => body.querySelector(selector),
    querySelectorAll: selector => body.querySelectorAll(selector),
    createElement: tag => new Element(tag)
  });
  const URL = {
    createObjectURL(blob) { const id = 'blob:local-' + (++blobId); blobs.set(id, blob); return id; },
    revokeObjectURL: id => blobs.delete(id)
  };
  const window = new Element('window');
  window.print = () => window.onbeforeprint?.();
  runInNewContext(source, { Translator:options.Translator, location:options.location, document, window, Option, URL, Blob, TextEncoder, TextDecoder, setTimeout: fn => timers.push(fn) },
    { filename: 'index.html', timeout: 5000, contextCodeGeneration: { strings: false, wasm: false } });
  const control = (i, key) => dom.rows.children[i].querySelector('[data-key=' + key + ']');
  function input(i, key, value) {
    const el = control(i, key);
    el.value = value;
    el.oninput({ target: el });
  }
  function language(code) {
    const button = dom['lang-' + code];
    if (button) button.click();
    else { langControl.value = code; langControl.onchange(); }
    assert.equal(document.documentElement.lang, code);
  }
  function download(button) {
    assert.equal(downloads.length, 0);
    button.click();
    assert.equal(downloads.length, 1);
    const file = downloads.pop();
    assert.ok(file.blob instanceof Blob);
    for (const fn of timers.splice(0)) fn();
    assert.equal(blobs.size, 0, 'release temporary download URLs');
    return file;
  }
  async function exported(file, expected) {
    for (const format of ['csv', 'json']) {
      const { name, blob } = download(dom[format]);
      assert.equal(name, file + '.' + format);
      assert.ok(blob.type.startsWith(format === 'csv' ? 'text/csv' : 'application/json'));
      const data = await blob.text();
      const rows = format === 'csv' ? parseCSV(data) : JSON.parse(data);
      checkRows(rows);
      assert.deepEqual(rows, expected);
    }
  }
  return { dom, document, control, input, language, exported, download, downloads };
}

async function checkWord({ name, blob }) {
  assert.match(name, /\.docx$/i);
  assert.equal(blob.type, 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
  const bytes = Buffer.from(await blob.arrayBuffer());
  assert.equal(bytes.subarray(0, 4).toString('hex'), '504b0304');
  assert.ok(bytes.includes(Buffer.from('[Content_Types].xml')));
  assert.ok(bytes.includes(Buffer.from('word/document.xml')));
  assert.notEqual(bytes.lastIndexOf(Buffer.from('504b0506', 'hex')), -1, 'ZIP end of central directory');
}

function checkLink(link, base) {
  const url = new URL(link.href);
  assert.ok(link.href.startsWith(base), link.href);
  assert.equal(url.search + url.hash, '');
  assert.equal(link.target, '_blank');
  assert.match(link.rel, /\bnoopener\b/);
  assert.match(link.rel, /\bnoreferrer\b/);
}

check('contact links stay separate from the records in all three languages', () => {
  const {dom,language} = openPage();
  const targets=['tel:+18057958019','https://wa.me/18057958019','https://t.me/EliteBizTeamUS','mailto:info@elitebiz-team.com'];
  const labels=['Связаться с Elite Biz Team','Contact Elite Biz Team','Зв’язатися з Elite Biz Team'];
  for (const [i,lang] of languages.entries()) {
    language(lang);
    assert.equal(dom.helpHeading.textContent,labels[i]);
    assert.ok(dom.helpNote.textContent.length > 35);
    const buttons=dom.contactMethods.children;
    assert.deepEqual(buttons.map(b=>b.getAttribute('href')),targets);
    for(const a of buttons.slice(1,3)){
      assert.equal(a.getAttribute('target'),'_blank');
      assert.equal(a.getAttribute('rel'),'noopener noreferrer');
    }
  }
  for(const href of targets) assert.ok(read('README.md').includes('('+href+')'));
});

for (const [langIndex, lang] of languages.entries()) {
  check(lang + ' labels, references, missing fields and example edits', async () => {
    const { dom, document, control, input, language, exported } = openPage();
    language(lang);
    dom.tableTab.click();
    assert.equal(dom.ledger.hidden, false);
    assert.equal(document.documentElement.lang, lang);
    assert.match(dom.summary.textContent, /\b4$/);
    for (const [i, key] of fields.entries()) {
      const el = control(0, key);
      const label = dom.eventFields.children[i].querySelector('label').textContent;
      assert.ok(label.trim() && el.closest('label').textContent.startsWith(label), key);
      const hint = el.closest('label').querySelector('small');
      assert.ok(hint.textContent.trim());
      assert.equal(el.getAttribute('aria-describedby'), hint.id);
      assert.equal(el.autocomplete, 'off');
      if (key === 'date') assert.equal(el.type, 'date');
      else {
        assert.deepEqual(el.children.map(option => option.value), ['', ...codes[key]]);
        assert.ok(el.options.every(option => option.text?.trim()));
        assert.deepEqual(el.options.slice(1).map(option => option.text), options[key].map(item => item.labels[langIndex]));
      }
    }
    await exported('examples', examples);
    input(0, 'confirmation', 'letter');
    assert.match(dom.summary.textContent, /\b3$/);
    input(1, 'date', '2024-02-29');
    input(2, 'role', 'speaker');
    input(2, 'source', 'archive');
    assert.match(dom.summary.textContent, /\b0$/);
    await exported('examples', [{ ...examples[0], confirmation:'letter' }, { ...examples[1], date:'2024-02-29' },
      { ...examples[2], role:'speaker', source:'archive' }]);
    for (const list of [dom.services, dom.official]) {
      const links = list.children.filter(el => el.tag === 'a');
      assert.deepEqual(links.map(link => link.textContent), categories);
      for (const link of links) {
        const base = list === dom.official ? 'https://www.uscis.gov/' :
          'https://elitebiz-team.com/' + (lang === 'ru' ? '' : lang + '/') + 'services/';
        checkLink(link, base);
      }
    }
  });
}

check('scenarios, fields and service destinations match the chosen category and language', async () => {
  const cases=JSON.parse(read('cases.json'));
  assert.ok(html.replaceAll('\r\n','\n').includes(read('cases.json').replaceAll('\r\n','\n').trim()));
  assert.deepEqual(cases.map(c=>c.category),categories);
  for(const lang of ['ru','en','uk']) {
    for (const [i,c] of cases.entries()) {
      const {dom,language,input,exported}=openPage();
      language(lang);
      dom.tableTab.click();
      dom.which.children[i].click();
      assert.equal(dom.caseTitle.textContent,c[lang].question);
      assert.equal(dom.manual.href,c.source);
      assert.equal(c.source, Object.values(manuals)[i]);
      dom.make.click();
      assert.ok(!dom.nextStep.hidden && dom.nextStep.textContent.includes(c.category));
      assert.ok(dom.suggested.textContent.includes(c[lang].ask));
      await exported('inventory',[template[i]]);
      const target=dom.service.href;
      assert.equal(target,dom.services.children[i+1].href);
      const url=new URL(target);
      assert.equal(url.search+url.hash,'');
      const tip=dom.nextStep.textContent;
      input(0,'role','author');
      input(0,'date','2025-11-23');
      assert.notEqual(dom.nextStep.textContent,tip);
      assert.equal(dom.service.href,target);
      const other=(i+1)%3;
      dom.follow.value=categories[other];dom.follow.onchange();
      assert.equal(dom.service.href,dom.services.children[other+1].href);
      assert.ok(dom.suggested.textContent.includes(cases[other][lang].ask));
      await exported('inventory',[{...template[i],role:'author',date:'2025-11-23'}]);
    }
  }
});

check('the three worked examples can be recorded with the actual supporting document types', async () => {
  const { dom, input, language, exported } = openPage();
  dom.tableTab.click();
  const expected=[];
  const facts=[
    [0,'author','publisher','catalogue'],
    [0,'award_recipient','organizer','award_list'],
    [1,'engineer','laboratory','report'],
    [1,'engineer','partner','forecast'],
    [2,'technical_director','client','contract'],
    [2,'technical_director','employer','scope_of_work']
  ];
  for(const [i,[k,role,source,confirmation]] of facts.entries()){
    dom.which.children[k].click();dom.make.click();
    const row={category:categories[k],role,date:'2025-03-14',source,confirmation};
    for (const field of fields) input(i,field,row[field]);
    expected.push(row);
  }
  for(const lang of ['ru','uk','en']){
    language(lang);
    await exported('inventory',expected);
    assert.ok(!dom.nextStep.textContent.includes('1 ·'));
    for (const field of ['role','source','confirmation']) {
      for (const option of dom.rows.children[0].querySelector('[data-key='+field+']').children) {
        assert.ok(option.text.trim());
      }
    }
  }
});

check('inventory stays separate across edits, language changes, deletions and reloads', async () => {
  const { dom, input, language, exported } = openPage();
  dom.tableTab.click();
  dom.own.click();
  assert.ok(dom.download.hidden);
  for (const category of categories) dom.add.children.find(el => el.textContent === category).click();
  await exported('inventory', template);
  input(0, 'date', '2000-02-29');
  input(2, 'role', 'author');
  const expected = [{ ...template[0], date: '2000-02-29' }, { ...template[2], role:'author' }];
  dom.rows.children[1].querySelector('.remove').click();
  language('uk');
  await exported('inventory', expected);
  dom.examples.click();
  await exported('examples', examples);
  dom.own.click();
  await exported('inventory', expected);
  dom.rows.children[0].querySelector('.remove').click();
  dom.rows.children[0].querySelector('.remove').click();
  assert.ok(dom.download.hidden);
  const fresh = openPage();
  fresh.dom.tableTab.click();
  fresh.dom.own.click();
  assert.equal(fresh.dom.rows.children.length, 0);
});

check('unsupported date input and unknown codes cannot introduce free text or CSV formulas', async () => {
  const { dom, input, exported } = openPage();
  dom.tableTab.click();
  dom.own.click();
  dom.add.children.find(el => el.textContent === categories[0]).click();
  for (const value of ['=1+1', '12345-01-01', '2025-02-29', '2025-01-01\nextra']) {
    input(0, 'date', value);
    await exported('inventory', [template[0]]);
  }
  for (const key of optionKeys) {
    for (const value of ['unlisted', '=2+2', '+1', '@test', '-22', 'one,two']) {
      input(0, key, value);
      await exported('inventory', [template[0]]);
    }
  }
});


function answer(dom, index, value) {
  const select = dom.questionlist.children[index].querySelector('select');
  select.value = String(value);
  select.onchange({ target: select });
}

for (const [langIndex, lang] of languages.entries()) {
  for (const [index, topic] of topics.entries()) {
    check(lang + ' / ' + topic + ' questions, plan, English request and Word download', async () => {
      const { dom, document, language, download } = openPage();
      language(lang);
      assert.equal(dom.desk.hidden, false);
      assert.equal(dom.ledger.hidden, true);
      assert.equal(dom.topics.children.length, topics.length);
      dom.topics.children[index].click();
      assert.equal(dom.topics.children[index].getAttribute('aria-pressed'), 'true');
      const heading = dom.qtitle.textContent;
      assert.ok(heading.trim() && dom.story.textContent.trim());
      assert.equal(dom.uscisHelp.href, manuals.A);
      checkLink(dom.uscisHelp, manuals.A);
      assert.equal(dom.teamLink.href, dom.services.querySelector('a').href);
      const questions = () => dom.questionlist.querySelectorAll('select');
      assert.deepEqual(questions().map(el => el.value), ['1','1','1']);
      dom.personal.click();
      assert.deepEqual(questions().map(el => el.value), ['0','0','0']);
      for (const [i, select] of questions().entries()) {
        const label = select.parentElement.querySelector('label');
        assert.equal(label.htmlFor, select.id);
        assert.ok(label.textContent.trim());
        assert.equal(select.options.length, i === 0 ? 4 : 3);
        assert.ok(select.options.every(option => option.text?.trim()));
      }
      for (const key of optionKeys) {
        const select = document.getElementById('record-' + key);
        const labels = new Map(select.options.filter(o => o.value).map(o => [o.value, o.text]));
        assert.equal(labels.size, codes[key].length);
        for (const row of options[key]) assert.equal(labels.get(row.id), row.labels[langIndex], row.id);
      }
      const headings = new Set([dom.outcome.textContent]);
      for (const first of [1,3,2]) {
        answer(dom, 0, first);
        headings.add(dom.outcome.textContent);
        assert.ok(dom.why.textContent.trim());
        if (topic === 'judging' && first === 3) {
          assert.ok(dom.letterBtn.hidden && dom.mail.hidden);
          assert.equal(dom.letter.textContent, '');
          assert.equal(dom.todo.children.length, 1);
        }
      }
      assert.equal(headings.size, 4);
      for (const i of [1,2]) {
        const before = dom.todo.textContent;
        answer(dom, i, 2);
        assert.notEqual(dom.todo.textContent, before);
      }
      dom.seeReport.click();
      assert.equal(document.activeElement, dom.outcome);
      assert.ok(dom.todo.children.every(el => el.textContent.trim()));
      assert.equal(dom.letterBtn.hidden, false);
      dom.letterBtn.click();
      assert.ok(dom.mail.open && !dom.mail.hidden);
      assert.match(dom.letter.textContent, /\[[^\]]+\]/);
      assert.equal(dom.model.hidden, topic !== 'reference');
      if (topic === 'reference') assert.ok(dom.modelBody.textContent.trim());
      const json = download(dom.jsonOut);
      assert.match(json.name, /\.json$/);
      const plan = JSON.parse(await json.blob.text());
      assert.equal(plan.topic, topic);
      assert.equal(plan.language, lang);
      assert.equal(plan.sample, false);
      assert.equal(plan.answers.length, 3);
      assert.ok(plan.plan.some(block => block.text === heading));
      assert.ok(plan.plan.some(block => block.text === dom.outcome.textContent));
      assert.ok(plan.plan.some(block => block.text.includes(manuals.A)));
      assert.ok(plan.plan.every(block => typeof block.text === 'string' && !block.text.includes('undefined')));
      await checkWord(download(dom.savePlan));
      dom.demo.click();
      assert.deepEqual(questions().map(el => el.value), ['1','1','1']);
      dom.personal.click();
      assert.deepEqual(questions().map(el => el.value), ['2','2','2']);
    });
  }
}

check('a personal row opens the matching review and keeps edits across languages and exports', async () => {
  const { dom, input, language, download, document, exported } = openPage();
  dom.tableTab.click();
  dom.own.click();
  dom.add.querySelector('button').click();
  input(0, 'role', 'reviewer');
  input(0, 'confirmation', 'review_completion_log');
  const links = dom.rows.children[0].querySelector('[data-key=citations]').querySelectorAll('a');
  assert.deepEqual(links.map(a => a.href), [manuals.A]);
  dom.rows.children[0].querySelector('.analyse').click();
  assert.ok(!dom.desk.hidden && dom.event.open);
  assert.equal(dom.topics.children[topics.indexOf('judging')].getAttribute('aria-pressed'), 'true');
  const date = document.getElementById('record-date');
  date.value = '2024-02-29';
  date.oninput({ target: date });
  answer(dom,0,2);
  language('uk');
  assert.equal(dom.questionlist.querySelector('select').value, '2');
  dom.tableTab.click();
  await exported('inventory', [{ ...template[0], role: 'reviewer', date: date.value, confirmation: 'review_completion_log' }]);
  await checkWord(download(dom.listSave));
});

check('optional personal fields stay local, separate from the demo and other topics', async () => {
  const { dom, document, language, download } = openPage();
  dom.personal.click();
  function set(key,value) {
    const el=document.getElementById('custom-'+key);
    el.value=value;el.oninput();
  }
  const outbound=dom.teamLink.href;
  for (const [k,v] of Object.entries({given:'Alex',family:"O'Neil",organization:'Example & Team',project:'Library $& <Beta>',year:'2025'}))set(k,v);
  assert.equal(dom.letter.textContent.split('Library $& <Beta>').length,3);
  assert.match(dom.letter.textContent,/Example & Team/);
  assert.equal(dom.teamLink.href,outbound);
  const data = await download(dom.savePlan).blob.text();
  assert.ok(data.includes('Library $&amp; &lt;Beta&gt;'));
  assert.ok(data.includes('A12128') && !data.includes('word/header'));
  assert.match(dom.letter.textContent,/\[enter the award category\]/);
  dom['output-ru'].click();
  assert.match(dom.letter.textContent,/\[впишите номинацию\]/);
  language('uk');
  assert.match(dom.letter.textContent,/\[впишите номинацию\]/);
  dom['output-uk'].click();
  assert.match(dom.letter.textContent,/\[впишіть номінацію\]/);
  dom['output-en'].click();
  language('en');
  assert.match(dom.letter.textContent,/\[enter the award category\]/);
  assert.ok(dom.letter.textContent.includes("Alex O'Neil"));
  dom.topics.children[1].click();assert.ok(!dom.letter.textContent.includes("O'Neil"));
  dom.topics.children[0].click();assert.ok(dom.letter.textContent.includes("O'Neil"));
  dom.demo.click();assert.ok(!dom.letter.textContent.includes("O'Neil"));
  dom.personal.click();set('year','9999');
  assert.ok(!dom.letter.textContent.includes('9999') && dom.profileNote.textContent);
  dom.clearFields.click();assert.ok(!dom.letter.textContent.includes("O'Neil"));
  assert.deepEqual(JSON.parse(await download(dom.jsonOut).blob.text()).details,{});
});

check('each topic has a coherent result for every combination in three languages', () => {
  for(const lang of languages){
    const {dom,language}=openPage();language(lang);dom.personal.click();
    for (const [index,topic] of topics.entries()){
      dom.topics.children[index].click();
      for (let i=0;i<4;i++) for(let j=0;j<3;j++) for(let k=0;k<3;k++){
        answer(dom,0,i);answer(dom,1,j);answer(dom,2,k);
        const stop=i===3&&(topic==='judging'||topic==='reference');
        assert.equal(dom.mail.hidden,stop);
        assert.equal(dom.todo.children.length,stop?1:3);
        assert.equal(dom.letter.textContent.length===0,stop);
        assert.equal(dom.model.hidden,stop||topic!=='reference');
        for(const node of [dom.letter,dom.modelBody,dom.why,dom.outcome,...dom.todo.children]){
          assert.ok(!/undefined|null|\[object Object\]/.test(String(node.textContent)));
        }
      }
    }
  }
});

check('local search fills the selected item and does not change the remaining fields', () => {
 const {dom,document}=openPage();dom.personal.click();
 dom.keySearch.value='жюри';dom.keySearch.oninput();assert.ok(dom.keyResults.children.length);
 dom.keyResults.children[0].click();
 assert.ok(document.getElementById('record-role').value);
 assert.equal(document.getElementById('record-source').value,'');
 assert.equal(dom.keyResults.children.length,0);
});
check('all 11 additional tasks personalize in three languages with independent drafts', async () => {
 const {dom,language,document,download}=openPage();dom.libraryTab.click();
 for(const lang of languages){
   language(lang);
   let count=0;
   for(const [id,n] of [['cat-eb',7],['cat-niw',2],['cat-o',2]]){
     dom[id].click();
     const keys=dom.taskChoice.children.slice(0,n).map(o=>o.value);
     for(const key of keys){
       count++;
       dom.taskChoice.value=key;dom.taskChoice.onchange();
       dom.templateSample.click();
       assert.equal(dom.libChecks.children.length,3);
       assert.ok(!/\[|undefined|null/.test(dom.libLetter.textContent));
       const example=dom.libLetter.textContent;
       dom.openOwn.click();
       assert.ok(dom.libLetter.textContent.includes('['));
       const name=document.getElementById('request-name');name.value="Fictional & Test";name.oninput();
       assert.ok(dom.libLetter.textContent.includes(name.value));
       assert.ok(!dom.libLink.href.includes("Fictional"));
       const checkbox=dom.libChecks.querySelector('input');checkbox.checked=true;checkbox.onchange();
       assert.match(dom.libProgress.textContent,/1 \/ 3/);
       const plan=JSON.parse(await download(dom.libJson).blob.text());
       assert.equal(plan.task,key);assert.equal(plan.sample,false);
       assert.equal(plan.plan.filter(v=>v.type==='item').length,3);
       assert.ok(plan.plan.every(v=>!v.text.includes('undefined')));
       await checkWord(download(dom.libDocx));
       dom.templateSample.click();assert.equal(dom.libLetter.textContent,example);
       dom.templateOwn.click();assert.match(dom.libLetter.textContent,/Fictional & Test/);
       dom.miniReset.click();assert.ok(!dom.libLetter.textContent.includes("Fictional"));
     }
   }
   assert.equal(count,11);
 }
 dom['cat-eb'].click();dom.taskChoice.value='reference';dom.taskChoice.onchange();
 assert.ok(dom.libBody.hidden&&!dom.shortPath.hidden);dom.openSpecific.click();
 assert.ok(dom.library.hidden&&!dom.desk.hidden);
});
check('offline search matches everyday descriptions across categories without looking through personal entries', () => {
 const {dom,language}=openPage();dom.libraryTab.click();
 const query=q=>{dom.findQuery.value=q;dom.findQuery.oninput();return dom.findMatches.children};
 for(const [lang,q,code,task] of [['ru','зарплата','EB-1A','eb1a-pay'],['en','pilot results','EB-2 NIW','niw-pilot'],['uk','гастролі','O-1','o1-events'],['uk','deal memo','O-1','o1-terms'],['ru','письмо о намерениях','EB-2 NIW','niw-project']]){
    language(lang);const found=query(q);assert.ok(found.length);assert.equal(found[0].children[0].textContent,code);
    found[0].click();assert.equal(dom.taskChoice.value,task);assert.equal(dom.findOutput.hidden,true);
 }
 assert.equal(query('EB‑1A').length,11);assert.equal(query('eb2 niw').length,2);assert.equal(query('O-1').length,2);
 assert.equal(query('xxyzz').length,0);assert.ok(dom.findCount.textContent);
 dom.findQuery.onkeydown({key:'Escape'});assert.equal(dom.findOutput.hidden,true);
 language('ru');query('диплом на фирму')[0].click();assert.equal(dom.taskChoice.value,'award');
 assert.equal(dom.desk.hidden,false);assert.equal(dom.library.hidden,true);
});
function editLab(e,id,value){
 const f=e.document.getElementById("lab-"+id);
 assert.ok(f,"Missing field "+id);
 f.value=value;
 (f.oninput||f.onchange)();
}
async function reopenDraft(e,raw){
 const input=e.dom.labFile;
 input.files=[{text:async()=>raw,size:Buffer.byteLength(raw),name:'my-draft.json'}];
 await input.onchange();
}
for(const lang of languages){
 check(lang+' new worksheets export editable plans in the active language and keep modes separate',async()=>{
  const e=openPage(),d=e.dom;e.language(lang);
  for(const key of ['compare','recommend','rfe']){
    d[key+'Tab'].click();
    assert.ok(!d.lab.hidden&&d.desk.hidden&&d.ledger.hidden&&d.library.hidden);
    assert.equal(d[key+'Tab'].getAttribute('aria-pressed'),'true');
    assert.equal(d.labStore.hidden,true);
    const example=d.labSummary.textContent;
    assert.ok(example.length>20);
    assert.ok(d.labActions.children.length);
    await checkWord(e.download(d.labWord));
    d.labPersonal.click();
    assert.notEqual(d.labSummary.textContent,example);
    assert.equal(d.labStore.hidden,false);
    d.labPlan.open=true;d.labPlan.ontoggle();
    assert.ok(d.labPages.children.length>=3);
    assert.ok(!/undefined|null|\[object Object\]/.test(d.labPages.textContent));
    const data=JSON.parse(await e.download(d.labStore).blob.text());
    assert.equal(data.section,key);assert.equal(data.rows.length,1);
    d.labExample.click();assert.equal(d.labSummary.textContent,example);
    d.tableTab.click();assert.ok(d.lab.hidden&&!d.ledger.hidden);
  }
 });
 check(lang+' RFE retains multiple issues, shared deadline and method, separate NOID handling, reversible file import',async()=>{
  const e=openPage(),d=e.dom;e.language(lang);
  d.rfeTab.click();d.labPersonal.click();
  assert.ok(d.pointBar.hidden);
  editLab(e,'notice','rfe');editLab(e,'deadline','Exact deadline from fictional RFE');
  editLab(e,'method','Follow the notice');editLab(e,'category','niw');editLab(e,'question','First item');
  d.addPoint.click();assert.equal(d.pointSelect.children.length,2);
  assert.equal(e.document.getElementById('lab-question').value,'');
  editLab(e,'question','Second item');editLab(e,'deadline','Updated date wording');
  const raw=await e.download(d.labStore).blob.text(),rows=JSON.parse(raw).rows;
  assert.equal(rows[1].category,'niw');assert.equal(rows[0].deadline,rows[1].deadline);
  assert.equal(rows[0].method,rows[1].method);
  const doc=await e.download(d.labWord).blob.text();
  assert.ok(doc.indexOf('First item')>0&&doc.indexOf('Second item')>doc.indexOf('First item'));
  assert.equal(doc.split('Updated date wording').length,3);
  assert.equal(doc.split('<w:pageBreakBefore/>').length,2);
  assert.ok(!doc.includes('March 15, 2027'));
  d.dropPoint.click();d.labCancel.click();assert.equal(d.pointSelect.children.length,2);
  d.dropPoint.click();d.labAccept.click();assert.equal(d.pointSelect.children.length,1);
  await reopenDraft(e,raw);assert.equal(d.labConfirm.hidden,false);d.labAccept.click();
  assert.equal(d.pointSelect.children.length,2);assert.equal(e.document.getElementById('lab-question').value,'Second item');
  editLab(e,'notice','noid');assert.ok(d.pointBar.hidden);assert.match(d.labHeading.textContent,/NOID/);
  assert.ok(!(await e.download(d.labWord).blob.text()).includes('First item'));
  editLab(e,'notice','rfe');assert.equal(d.pointSelect.children.length,2);
  d.labExample.click();assert.ok(!d.labSummary.textContent.includes('Updated date wording'));
 });
}
check('compare dates by meaning, preserve local records, reject unknown files without replacing work',async()=>{
 const e=openPage(),d=e.dom;d.compareTab.click();
 assert.match(d.labText.textContent,/2023-02-13/);
 editLab(e,'scopeA','employment');
 assert.doesNotMatch(d.labText.textContent,/2023-02-13/);
 d.labPersonal.click();editLab(e,'orgA','Example & Co.');editLab(e,'orgB','Example Inc.');
 const raw=await e.download(d.labStore).blob.text();
 for(const bad of ['{}','{',raw.replace('compare','rfe'),raw.replace('Example Inc.','A'.repeat(1000)),raw.replace('unknown','wrong')]){
   await reopenDraft(e,bad);assert.ok(d.labConfirm.hidden&&d.labMsg.textContent);
   assert.equal(e.document.getElementById('lab-orgA').value,'Example & Co.');
 }
 const next=openPage();next.dom.compareTab.click();await reopenDraft(next,raw);
 assert.equal(next.document.getElementById('lab-orgB').value,'Example Inc.');
 assert.ok(next.dom.labService.href.startsWith('https://elitebiz-team.com/'));
 assert.ok(!next.dom.labService.href.includes('Example'));
});
check('a personal recommendation request remains separate from the sample and witness statements',async()=>{
 const e=openPage(),d=e.dom;d.recommendTab.click();d.labPersonal.click();
 editLab(e,'applicant','Jordan Example');editLab(e,'expert','Dr. Q.');
 assert.ok(!e.document.getElementById('lab-opinion'));
 assert.ok(!d.labText.textContent.includes('firsthand'));
 editLab(e,'basis','direct');editLab(e,'relation','I supervised this pilot');
 assert.match(d.labText.textContent,/I supervised this pilot/);
 editLab(e,'basis','review');assert.doesNotMatch(d.labText.textContent,/I supervised this pilot/);
 editLab(e,'basis','direct');assert.match(d.labText.textContent,/I supervised this pilot/);
 e.language('uk');assert.match(d.labText.textContent,/Jordan Example/);
 editLab(e,'basis','unknown');assert.doesNotMatch(d.labText.textContent,/I supervised this pilot/);
 d.labExample.click();assert.doesNotMatch(d.labText.textContent,/Jordan Example/);
});
check('search reaches each new worksheet for a practical query',()=>{
 const e=openPage(),d=e.dom;
 for(const [q,section] of [['RFE','rfe'],['сверка документов','compare'],['рекомендаційний лист','recommend']]){
   d.libraryTab.click();d.findQuery.value=q;d.findQuery.oninput();d.findMatches.children[0].click();
   assert.equal(d.lab.dataset.lab,section);assert.ok(!d.lab.hidden&&d.library.hidden);
 }
});
for(const lang of ['ru','en','uk']){
 check(lang+' casebook can open all chapters, switch language and generate complete Word files',async()=>{
   const e=openPage(),d=e.dom;e.language(lang);d.bookTab.click();
   for(const id of ['eb1a','niw','o1']){
     d['book-'+id].click();
     assert.ok(!d.casebook.hidden&&d.desk.hidden&&d.ledger.hidden&&d.lab.hidden&&d.library.hidden);
     assert.equal(d.bookSteps.children.length,7);
     assert.equal(d.bookEnglish.hidden,lang==='en');
     let n=0;
     for(let i=0;i<7;i++){
       assert.equal(d.bookIndex.value,String(i));
       assert.equal(d.bookSteps.children[i].getAttribute('aria-pressed'),'true');
       const txt=d.chapterText.textContent;
       assert.ok(txt.length>475);
       n+=txt.split(/\s+/).length;
       if(lang!=='en'){
         d.bookEnglish.click();assert.notEqual(txt,d.chapterText.textContent);
         assert.equal(d.bookCopy.lang,'en');d.bookEnglish.click();assert.equal(txt,d.chapterText.textContent);
       }
       for(const a of d.bookLinks.children)assert.match(a.href,/^https:\/\/www\.(?:uscis|ecfr|justice)\.gov\//);
       d.bookNext.click();
     }
     assert.ok(n>875);assert.equal(d.bookIndex.value,'0');
     const file=e.download(d.bookWord);await checkWord(file);
     const xml=await file.blob.text();assert.match(xml,/Times New Roman/);assert.match(xml,/A12128/);
     assert.ok((xml.match(/<w:pageBreakBefore\/>/g)||[]).length>=(lang==='en'?7:10));
     d.bookSteps.children[3].click();d.bookPrev.click();
     assert.equal(d.bookIndex.value,'2');d.bookWrite.click();assert.ok(d.casebook.hidden);
     assert.equal((id==='eb1a'?d.personal:d.templateOwn).getAttribute('aria-pressed'),'true');
     if(id!=='eb1a')assert.equal(d.taskChoice.value,id==='o1'?'o1-events':'niw-pilot');
     d.bookTab.click();assert.equal(d.bookIndex.value,'2');
     d.bookCompare.click();assert.equal(d.labPersonal.getAttribute('aria-pressed'),'true');
     d.bookTab.click();d.bookIndex.value="4";d.bookIndex.onchange();assert.equal(d.bookIndex.value,"4");
   }
   for(const k of ['library','review','compare','recommend','rfe','table']){
     d[k+'Tab'].click();assert.ok(d.casebook.hidden);
     assert.equal(d.bookTab.getAttribute('aria-pressed'),'false');d.bookTab.click();
   }
 });
 check(lang+' private variants survive switches without stale data leaking into downloads',async()=>{
   const e=openPage(),d=e.dom;e.language(lang);
   d.recommendTab.click();d.labPersonal.click();editLab(e,'basis','direct');editLab(e,'route','eb1a');
   editLab(e,'context','Test private EB-1A');editLab(e,'reader','Private reader');editLab(e,'route','niw');
   assert.equal(e.document.getElementById('lab-context').value,'');
   editLab(e,'context','NIW variant');editLab(e,'route','eb1a');
   assert.equal(e.document.getElementById('lab-context').value,'Test private EB-1A');
   editLab(e,'basis','unknown');
   for(const b of [d.labStore,d.labWord])assert.doesNotMatch(await e.download(b).blob.text(),/Private reader|NIW variant|Test private/);
   editLab(e,'basis','direct');assert.equal(e.document.getElementById('lab-context').value,'Test private EB-1A');
   d.rfeTab.click();d.labPersonal.click();editLab(e,'notice','rfe');editLab(e,'question','First private item');
   d.addPoint.click();editLab(e,'question','Next private item');editLab(e,'stage','asked');
   assert.equal(d.pointList.children.length,2);
   editLab(e,'notice','noid');editLab(e,'method','Sample delivery');
   for(const b of [d.labStore,d.labWord]){
     const file=await e.download(b).blob.text();assert.doesNotMatch(file,/private item/);assert.match(file,/Sample delivery/);
   }
   editLab(e,'notice','rfe');assert.equal(d.pointSelect.children.length,2);
   assert.match(await e.download(d.labStore).blob.text(),/First private item/);
 });
}
// UI-level contract tests, using a local stand-in for the optional browser language pack.
for (const code of ['ru','uk','en']) {
 check('Signing prompts use the document language and the right author / '+code,async()=>{
  const e=openPage(),d=e.dom;e.language(code==='en'?'uk':'en');
  d['output-'+code].click();
  const [signature,date,paper,name,author]={en:['Signature','Date','paper copy only','expert','author'],ru:['Подпись','Дата','бумажн','эксперт','автор'],uk:['Підпис','Дата','паперов','експерт','автор']}[code];
  const includesAll=(text,...tokens)=>tokens.forEach(token=>assert.ok(text.includes(token),token));
  d.recommendTab.click();d.sampleRecords.click();
  includesAll(d.labText.textContent,signature,name);
  assert.ok(!d.labText.textContent.includes(paper));
  const doc=await e.download(d.labLetterFile).blob.text();
  includesAll(doc,signature,name,'<w:keepLines/>');
  d.reviewTab.click();d.topics.children[3].click();d.demo.click();
  includesAll(d.modelBody.textContent,signature,date,author);
  includesAll(d.letter.textContent,signature,date,paper);
  d.libraryTab.click();includesAll(d.libLetter.textContent,signature,date,paper);
  d.compareTab.click();includesAll(d.labText.textContent,signature,date,paper);
  d.rfeTab.click();assert.equal(d.labText.textContent.trim(),'');
 });
 check('Output language is independent and survives editing / '+code,async()=>{
  const e=openPage(),d=e.dom;e.language(code==='uk'?'ru':'uk');
  d['output-'+code].click();
  d.recommendTab.click();d.sampleRecords.click();
  const txt=d.labText.textContent;
  assert.ok(txt.includes('Pineglass')&&txt.includes('520'));
  assert.match(txt,{ru:/оцифровк/,uk:/оцифруван/,en:/digitization/}[code]);
  assert.equal(d.labText.lang,code);
  e.language('en');assert.equal(d.labText.textContent,txt);
  const a=await e.download(d.labLetterFile).blob.text();
  assert.ok(a.includes('Pineglass')&&a.includes('A12128')&&!a.includes('w:pageBreakBefore'));
  if(code==='en')assert.doesNotMatch(a,/\p{Script=Cyrillic}/u);
  const b=await e.download(d.labWord).blob.text();
  assert.ok(b.includes('w:pageBreakBefore')&&b.includes('Pineglass'));
  assert.ok(b.includes(({ru:'ru-RU',uk:'uk-UA',en:'en-US'})[code]));
  d.reviewTab.click();d.topics.children[1].click();d.demo.click();
  assert.equal(d.letter.lang,code);const own=await e.download(d.savePlan).blob.text();
  assert.equal(own.split('w:pageBreakBefore').length,4);
  if(code==='en')assert.doesNotMatch(own,/\p{Script=Cyrillic}/u);
  d.libraryTab.click();assert.equal(d.libLetter.lang,code);
  assert.match(d.libLetter.textContent,{ru:/Здравствуйте|Добрый день/,uk:/Добрий день|Вітаю/,en:/Dear|Hello/}[code]);
  d.compareTab.click();assert.equal(d.labText.lang,code);
  assert.match(d.labText.textContent,{ru:/Здравствуйте/,uk:/Добрий день/,en:/Hello/}[code]);
 });
}
check('UA → UA works offline and UA → EN needs review, supports editing and restoration',async()=>{
 const calls=[],sample='Я не брала участі в розробці. Перевірила 80 пар.';
 const e=openPage({Translator:{create:async opts=>({translate:async input=>{calls.push([opts.sourceLanguage,opts.targetLanguage,input]);return 'I took part in the project and examined 8 pairs.'}})}});
 const d=e.dom,el=k=>e.document.getElementById(k);
 e.language('ru');d['output-uk'].click();d.recommendTab.click();d.labPersonal.click();
 editLab(e,'basis','review');editLab(e,'applicant','Ada Velt');editLab(e,'relation',sample);
 assert.equal(d.labWord.disabled,false);assert.equal(calls.length,0);
 assert.ok(d.labText.textContent.includes(sample));
 d['output-en'].click();assert.ok(d.labWord.disabled);
 assert.ok(!d.labText.textContent.includes(sample));assert.equal(calls.length,0);
 d.labPrint.click();assert.equal(e.downloads.length,0);
 await el('txLab-txTranslate').click();
 assert.deepEqual(calls,[['uk','en',sample]]);
 assert.ok(el('txLab-txConfirm').disabled);
 const input=el('txLab-en-relation');input.value='I did not participate in development. I checked 80 pairs.';input.oninput();
 assert.equal(el('txLab-txConfirm').disabled,false);
 el('txLab-txConfirm').click();assert.ok(!d.labWord.disabled);
 assert.match(d.labText.textContent,/checked 80/);assert.doesNotMatch(d.labText.textContent,/\p{Script=Cyrillic}/u);
 d['output-uk'].click();assert.ok(d.labText.textContent.includes(sample));d['output-en'].click();
 assert.match(d.labText.textContent,/checked 80/);
 const file=await e.download(d.labStore).blob.text();assert.ok(file.includes('checked 80'));
 const e2=openPage();e2.dom.recommendTab.click();await reopenDraft(e2,file);
 assert.ok(e2.dom.labWord.disabled);
 assert.match(e2.document.getElementById('txLab-en-relation').value,/checked 80/);
 editLab(e,'relation','Нове твердження');assert.ok(d.labWord.disabled);assert.doesNotMatch(d.labText.textContent,/checked 80/);
});
check('Manual translation remains usable without the browser API, manual spelling persists',async()=>{
 const e=openPage(),d=e.dom,el=k=>e.document.getElementById(k);
 d.recommendTab.click();d.labPersonal.click();editLab(e,'basis','direct');
 editLab(e,'applicant','Ада Вельт');editLab(e,'action','Ада Вельт проверила отчёт.');
 await el('txLab-txTranslate').click();
 assert.match(el('txLab-status').textContent,/недоступен/);
 assert.equal(el('txLab-en-applicant').value,'Ada Velt');
 const field=el('txLab-en-action');field.value='Ada Welt reviewed the report.';field.oninput();
 assert.ok(el('txLab-txConfirm').disabled);
 field.value='Ada Velt reviewed the report.';field.oninput();el('txLab-txConfirm').click();
 assert.ok(!d.labCopy.disabled);assert.match(d.labText.textContent,/Ada Velt reviewed/);
 assert.doesNotMatch(await e.download(d.labLetterFile).blob.text(),/Вельт|Welt/);
});
check('Late translation cannot replace a newer entry, including on a different worksheet',async()=>{
 let deliver;const job=new Promise(ok=>{deliver=ok});
 const e=openPage({Translator:{create:async()=>({translate:async()=>job})}}),d=e.dom,el=k=>e.document.getElementById(k);
 d.recommendTab.click();d.labPersonal.click();editLab(e,'basis','direct');editLab(e,'action','Проверка');
 const done=el('txLab-txTranslate').click();editLab(e,'action','Новая работа');deliver("Old draft");await done;
 assert.ok(d.labWord.disabled);assert.doesNotMatch(d.labText.textContent,/Old draft/);
 d.labExample.click();assert.ok(!d.labWord.disabled);assert.doesNotMatch(d.labText.textContent,/Old draft/);
});
check('An actual source entry stays separate from a translated request',async()=>{
 const e=openPage({Translator:{create:async()=>({translate:async()=> 'Central Library'})}}),d=e.dom,el=k=>e.document.getElementById(k);
 d.personal.click();const a=el('custom-project');a.value='Центральная библиотека';a.oninput();
 assert.ok(d.savePlan.disabled&&d.pdf.disabled&&d.copyLetter.disabled);await el('txDesk-txTranslate').click();el('txDesk-txConfirm').click();
 assert.match(d.letter.textContent,/Central Library/);assert.equal(a.value,'Центральная библиотека');
 d.libraryTab.click();d.templateOwn.click();const n=el('request-name');n.value='Ада Вельт';n.oninput();
 await el('txLib-txTranslate').click();el('txLib-txConfirm').click();
 assert.match(d.libLetter.textContent,/Ada Velt/);assert.equal(n.value,'Ада Вельт');
});
check('A prior worksheet with the original 16 keys still opens',async()=>{
 const e=openPage(),d=e.dom;d.recommendTab.click();d.labPersonal.click();editLab(e,'applicant','Old Worksheet');
 const file=JSON.parse(await e.download(d.labStore).blob.text());
 for(const key of ['contact','workAddress','baseline','secondAction','secondSource'])delete file.rows[0][key];
 const b=openPage();b.dom.recommendTab.click();await reopenDraft(b,JSON.stringify(file));
 assert.equal(b.document.getElementById('lab-applicant').value,'Old Worksheet');
});
check('A numeric match cannot conceal a lost or inverted comparison',async()=>{
 for(const bad of ['This is 36 extra checks.', 'This is less than 36 extra checks.', 'This is 36 more unnecessary checks.']){
   const e=openPage({Translator:{create:async()=>({translate:async t=>t.includes('USCIS')?'USCIS employee':bad})}});
   const d=e.dom,el=k=>e.document.getElementById(k);
   d['output-en'].click();d.recommendTab.click();d.labPersonal.click();editLab(e,'basis','direct');
   editLab(e,'result','Це на 36 зайвих перевірок менше.');editLab(e,'reader','Працівникові USCIS');
   await el('txLab-txTranslate').click();
   assert.ok(el('txLab-txConfirm').disabled);
   const v=el('txLab-en-result');v.value='This meant 36 fewer unnecessary checks.';v.oninput();
   assert.ok(!el('txLab-txConfirm').disabled);
   assert.equal(el('txLab-en-reader').value,'USCIS Officer');
 }
});
check('Fixed local demo links load only the fictional example in the requested language',()=>{
 for(const lang of ['ru','uk','en']){
  const e=openPage({location:{hash:'#expert-example-'+lang}});
  assert.equal(e.dom.labText.lang,lang);assert.match(e.dom.labText.textContent,/Ada Velt/);
  assert.equal(e.dom.labStore.hidden,true);
 }
 const e=openPage({location:{hash:'#expert-example-ru?input=forbidden'}});
 assert.ok(e.dom.lab.hidden);
});
module.exports = { openPage };
// Test data are fictitious. Run with node offline.cjs.
