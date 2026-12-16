window.FwaData = (() => {
  const MARKER = '#wifi-survey-csv=percent-v1';
  const decodeCell = (value, encoded) => {
    const text = String(value ?? '');
    if (!encoded) return text;
    try { return decodeURIComponent(text); } catch { return text; }
  };
  const csvRows = value => {
    const raw = String(value ?? '').split(/\r?\n/).map(line => line.trimEnd()).filter(Boolean);
    const encoded = raw[0] === MARKER;
    const records = raw.slice(encoded ? 1 : 0);
    return {encoded, header:records[0] || '', rows:records.slice(1)};
  };
  const integer = value => {
    const text = String(value ?? '');
    if (!/^-?\d+$/.test(text)) return null;
    const number = Number(text);
    return Number.isSafeInteger(number) ? number : null;
  };
  const signal = value => {
    const text = String(value ?? '');
    if (!/^-?(?:\d+(?:\.\d*)?|\.\d+)$/.test(text)) return null;
    const number = Number(text);
    return Number.isFinite(number) && number >= -127 && number <= 0 ? number : null;
  };
  const isoDay = value => {
    const day = String(value ?? '').slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return null;
    const timestamp = Date.parse(`${day}T00:00:00Z`);
    return Number.isFinite(timestamp) && new Date(timestamp).toISOString().slice(0, 10) === day ? day : null;
  };
  return Object.freeze({decodeCell, csvRows, integer, signal, isoDay});
})();
