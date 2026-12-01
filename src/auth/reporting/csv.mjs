export function csvCell(value) {
 const raw = typeof value === 'object' ? JSON.stringify(value) : String(value ?? '');
 const signedNumber = /^[+-]\d+(?:\.\d+)?$/.test(raw);
 const safe = !signedNumber && /^(?:\s*[=+\-@＝＋－＠]|[\t\r\n])/.test(raw) ? "'" + raw : raw;
 return '"' + safe.replaceAll('"', '""') + '"';
}
