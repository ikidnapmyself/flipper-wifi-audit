/*
 * Reads the app's files straight off a Flipper Zero over USB with Web Serial
 * (Chrome or Edge on a computer). Uses the Flipper's command line:
 * "storage read <path>" prints "Size: N", the file, then the ">: " prompt.
 * qFlipper must be closed, because it holds the same serial port.
 */
window.FlipperSerial = (() => {
  const DIR = '/ext/apps_data/wifi_survey/';
  const ALLOWED_FILES = new Set([
    'report.txt', 'scan.csv', 'spots.csv', 'spots_before.csv', 'deauth_log.csv', 'deauth_log_v2.csv',
    'twin_log.csv', 'twin_log_v2.csv',
  ]);
  const PROMPT = />: ?$/;
  const supported = () => window.isSecureContext && 'serial' in navigator;
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  async function readFiles(names, onStatus = () => {}) {
    if (!Array.isArray(names) || names.some(name => !ALLOWED_FILES.has(name))) {
      throw new Error('Only the app’s known report files can be read.');
    }
    if (!supported()) throw new Error('Reading from the Flipper needs Chrome or Edge on a computer over HTTPS or localhost.');
    const port = await navigator.serial.requestPort({filters: [{usbVendorId: 0x0483, usbProductId: 0x5740}]});
    let reader, writer, pump, closed = false, buf = '';
    try {
      try {
        await port.open({baudRate: 230400});
      } catch {
        throw new Error("Couldn't open the Flipper's port. Close qFlipper and any terminal using it, then try again.");
      }
      try { await port.setSignals({dataTerminalReady: true}); } catch {}
      reader = port.readable.getReader();
      writer = port.writable.getWriter();
      const enc = new TextEncoder(), dec = new TextDecoder();
      pump = (async () => {
        try {
          for (;;) {
            const {value, done} = await reader.read();
            if (done) break;
            buf += dec.decode(value, {stream: true});
          }
        } catch {} finally { closed = true; }
      })();

      const waitPrompt = async ms => {
        const end = Date.now() + ms;
        while (!PROMPT.test(buf)) {
          if (closed) throw new Error('The Flipper disconnected.');
          if (Date.now() > end) throw new Error("The Flipper didn't answer. Unplug it, plug it back in and try again.");
          await sleep(25);
        }
      };
      const send = async text => { await writer.write(enc.encode(text + '\r')); };
      const out = {};
      onStatus('Connecting...');
      // A blank carriage return wakes the CLI prompt; it is not a storage command.
      await send('');
      await waitPrompt(6000);
      for (const name of names) {
        onStatus(`Reading ${name}...`);
        buf = '';
        await send(`storage read ${DIR}${name}`);
        await waitPrompt(15000);
        const text = buf.replace(/\r\n/g, '\n').replace(PROMPT, '');
        const m = text.match(/^Size: (\d+)\n/m);
        if (!m) continue;
        let body = text.slice(m.index + m[0].length);
        if (body.endsWith('\n')) body = body.slice(0, -1);
        out[name] = body;
      }
      return out;
    } finally {
      if (reader) {
        try { await reader.cancel(); } catch {}
        try { reader.releaseLock(); } catch {}
      }
      if (writer) try { writer.releaseLock(); } catch {}
      if (pump) await pump;
      try { await port.close(); } catch {}
    }
  }

  return {supported, readFiles};
})();
