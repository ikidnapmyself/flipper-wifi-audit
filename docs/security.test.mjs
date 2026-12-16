import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync, readFileSync, readdirSync, statSync} from 'node:fs';
import {dirname, relative, resolve} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import vm from 'node:vm';

const pages = ['index.html', 'setup.html', 'checkup.html', 'heatmap.html'];
const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const docsDir = dirname(fileURLToPath(import.meta.url));

test('docs CSP hashes authorize only the page inline scripts', () => {
  for (const page of pages) {
    const html = read(page);
    const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/)?.[1];
    assert.ok(csp, `${page} has a CSP`);
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /object-src 'none'/);
    const scriptPolicy = csp.match(/script-src ([^;]+)/)?.[1] || '';
    assert.ok(scriptPolicy.includes("'self'"), `${page} allows same-origin scripts`);
    assert.ok(!scriptPolicy.includes("'unsafe-inline'"), `${page} does not allow arbitrary inline scripts`);
    const hashes = [...scriptPolicy.matchAll(/'sha256-([^']+)'/g)].map(([, hash]) => hash);
    const inlineScripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
      .filter(([, attributes]) => !/\bsrc\s*=/.test(attributes));
    for (const [, , source] of inlineScripts) {
      const digest = createHash('sha256').update(source).digest('base64');
      assert.ok(hashes.includes(digest), `${page} has a matching hash for every inline script`);
      new vm.Script(source, {filename:page});
    }
    assert.ok(!html.includes('fonts.googleapis.com'), `${page} does not fetch third-party fonts`);
  }
});

test('setup flasher is locally vendored and its entry module has valid SRI', () => {
  for (const page of pages) {
    const html = read(page);
    if (page === 'setup.html') {
      assert.match(html, /locally hosted esp-web-tools 10\.5\.2 bundle/i);
      assert.doesNotMatch(html, /unpkg\.com/);
      assert.match(html, /esp-web-tools 10\.5\.2 from https:\/\/registry\.npmjs\.org/i);
    } else {
      assert.ok(!html.includes('esp-web-tools'), `${page} does not load the flasher`);
    }
  }
  assert.ok(read('vendor/esp-web-tools-10.5.2/LICENSE').includes('Apache License'));
  for (const license of [
    'improv-wifi-serial-sdk-3.0.0-LICENSE', 'material-web-2.5.0-LICENSE',
    'esptool-js-0.7.0-LICENSE', 'lit-3.2.1-LICENSE', 'tslib-2.8.1-LICENSE.txt',
  ]) assert.ok(read(`vendor/esp-web-tools-10.5.2/licenses/${license}`).length > 100);
  assert.ok(!readdirSync(new URL('vendor/', import.meta.url)).some(name => name.endsWith('.tgz')));
  const entry = read('vendor/esp-web-tools-10.5.2/dist/web/install-button.js');
  const integrity = `sha384-${createHash('sha384').update(entry).digest('base64')}`;
  assert.ok(read('setup.html').includes(`integrity="${integrity}"`));
  const graph = new Set();
  const visitModule = path => {
    const absolute = resolve(docsDir, path);
    if (graph.has(absolute)) return;
    assert.ok(existsSync(absolute), `module exists: ${path}`);
    graph.add(absolute);
    const source = readFileSync(absolute, 'utf8');
    for (const [, specifier] of source.matchAll(/(?:\bfrom\s*|\bimport\s*\()\s*["']([^"']+)["']/g)) {
      assert.ok(specifier.startsWith('.'), `${specifier} is a local module import`);
      const target = fileURLToPath(new URL(specifier, `file://${absolute}`));
      visitModule(relative(docsDir, target));
    }
  };
  const entryPath = 'vendor/esp-web-tools-10.5.2/dist/web/install-button.js';
  visitModule(entryPath);
  const sourceFiles = [];
  const collect = dir => {
    for (const name of readdirSync(new URL(dir, import.meta.url))) {
      const path = `${dir}/${name}`;
      if (statSync(new URL(path, import.meta.url)).isDirectory()) collect(path);
      else if (path.endsWith('.js')) sourceFiles.push(path);
    }
  };
  collect('vendor/esp-web-tools-10.5.2/dist/web');
  assert.deepEqual([...graph].sort(), sourceFiles.map(path => resolve(docsDir, path)).sort());
});

test('CSV markers preserve legacy percent text and decode versioned text cells', () => {
  const window = {};
  vm.runInNewContext(read('data-utils.js'), {window});
  const data = window.FwaData;
  assert.equal(data.decodeCell('%20', false), '%20');
  assert.equal(data.decodeCell('Home%2C%E2%98%95', true), 'Home,☕');
  assert.equal(data.decodeCell('%E0%A4%A', true), '%E0%A4%A');
  assert.deepEqual(
    JSON.parse(JSON.stringify(data.csvRows('#wifi-survey-csv=percent-v1\nssid,ch\nHome%2CNet,6\n'))),
    {encoded:true, header:'ssid,ch', rows:['Home%2CNet,6']},
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(data.csvRows('ssid,ch\nHome%20Net,6\n'))),
    {encoded:false, header:'ssid,ch', rows:['Home%20Net,6']},
  );
});

test('numeric CSV cells and invalid calendar dates cannot reach markup as numbers', () => {
  const window = {};
  vm.runInNewContext(read('data-utils.js'), {window});
  const {integer, signal, isoDay} = window.FwaData;
  assert.equal(integer('6" onload="alert(1)'), null);
  assert.equal(integer(''), null);
  assert.equal(integer('9007199254740992'), null);
  assert.equal(signal('1e309'), null);
  assert.equal(signal(''), null);
  assert.equal(signal('-1000'), null);
  assert.equal(isoDay('not-a-date'), null);
  assert.equal(isoDay('2026-02-31'), null);
  assert.equal(isoDay('2026-12-16 12:00:00'), '2026-12-16');
  assert.match(read('checkup.html'), /filter\(r => r\.day\)/);
  assert.match(read('checkup.html'), /\[r\.ch, r\.fps, r\.unprot, r\.rssi, r\.reason\]\.every\(Number\.isSafeInteger\)/);
  assert.match(read('checkup.html'), /\[r\.ch, r\.rssi\]\.every\(Number\.isSafeInteger\)/);
  assert.match(read('checkup.html'), /r\.reason <= 65535/);
  assert.match(read('checkup.html'), /deauthFiles\.flatMap\(parseDeauth\)/);
});

test('serial reader rejects unknown filenames before requesting a port', async () => {
  let requests = 0;
  const window = {};
  const navigator = {serial: {requestPort: async () => { requests++; }}};
  vm.runInNewContext(read('flipper-serial.js'), {window, navigator});
  await assert.rejects(window.FlipperSerial.readFiles(['report.txt\r\nreboot']), /known report files/);
  assert.equal(requests, 0);
});

test('serial reader requires a secure context before requesting a port', async () => {
  let requests = 0;
  const window = {isSecureContext: false};
  const navigator = {serial: {requestPort: async () => { requests++; }}};
  vm.runInNewContext(read('flipper-serial.js'), {window, navigator});
  await assert.rejects(window.FlipperSerial.readFiles(['report.txt']), /HTTPS or localhost/);
  assert.equal(requests, 0);
});

test('serial port is closed if reader acquisition fails', async () => {
  let closed = 0;
  const port = {
    open: async () => {},
    setSignals: async () => {},
    readable: {getReader: () => { throw new Error('reader unavailable'); }},
    close: async () => { closed++; },
  };
  const window = {isSecureContext: true};
  const navigator = {serial: {requestPort: async () => port}};
  vm.runInNewContext(read('flipper-serial.js'), {window, navigator});
  await assert.rejects(window.FlipperSerial.readFiles(['report.txt']), /reader unavailable/);
  assert.equal(closed, 1);
});

test('serial port and reader are cleaned up if writer acquisition fails', async () => {
  let closed = 0, cancelled = 0, released = 0;
  const port = {
    open: async () => {},
    setSignals: async () => {},
    readable: {getReader: () => ({
      cancel: async () => { cancelled++; },
      releaseLock: () => { released++; },
    })},
    writable: {getWriter: () => { throw new Error('writer unavailable'); }},
    close: async () => { closed++; },
  };
  const window = {isSecureContext: true};
  const navigator = {serial: {requestPort: async () => port}};
  vm.runInNewContext(read('flipper-serial.js'), {window, navigator});
  await assert.rejects(window.FlipperSerial.readFiles(['report.txt']), /writer unavailable/);
  assert.equal(cancelled, 1);
  assert.equal(released, 1);
  assert.equal(closed, 1);
});

test('serial port is closed when opening it fails', async () => {
  let closed = 0;
  const port = {open: async () => { throw new Error('busy'); }, close: async () => { closed++; }};
  const window = {isSecureContext: true};
  const navigator = {serial: {requestPort: async () => port}};
  vm.runInNewContext(read('flipper-serial.js'), {window, navigator});
  await assert.rejects(window.FlipperSerial.readFiles(['report.txt']), /Close qFlipper/);
  assert.equal(closed, 1);
});
