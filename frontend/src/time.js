// The backend stores times in UTC as "YYYY-MM-DD HH:MM:SS" with no zone marker
// (SQLite CURRENT_TIMESTAMP and the audit chain both use this form). Browsers read
// such a string as local time, which shifts every time by the viewer's UTC offset.
// Parse it explicitly as UTC so toLocale*() shows the viewer's correct local time.
export function parseServerDate(value) {
  if (!value) return null
  if (value instanceof Date) return value
  const s = String(value).trim()
  const hasZone = /([zZ]|[+-]\d{2}:?\d{2})$/.test(s)
  return new Date(hasZone ? s : s.replace(' ', 'T') + 'Z')
}
