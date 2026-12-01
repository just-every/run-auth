export function csvCell(value) {
 const raw = typeof value === 'object' ? JSON.stringify(value) : String(value ?? '');
 const safe = /^(?:\s*[=+\-@]|[\t\r\n])/.test(raw) ? "'" + raw : raw;
 return '"' + safe.replaceAll('"', '""') + '"';
}
