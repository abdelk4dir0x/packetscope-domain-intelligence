const numberFormatter = new Intl.NumberFormat('en-US');

export function formatNumber(value) {
  if (value == null || !Number.isFinite(Number(value))) return '—';
  return numberFormatter.format(Number(value));
}

export function formatBytes(value) {
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${formatNumber(bytes)} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let amount = bytes / 1024;
  let unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit++;
  }
  return `${amount.toFixed(amount >= 10 ? 1 : 2)} ${units[unit]}`;
}

export function formatTime(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return '—';
  if (number >= 1_000_000_000_000 && number <= 4_102_444_800_000_000) {
    try {
      return `${new Date(number / 1000).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/u, ' UTC')}`;
    } catch { /* fall through */ }
  }
  return `${formatNumber(number)} µs`;
}

export function formatIsoTime(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return null;
  if (number >= 1_000_000_000_000 && number <= 4_102_444_800_000_000) {
    try { return new Date(number / 1000).toISOString(); } catch { return null; }
  }
  return null;
}

export function formatDuration(microseconds) {
  const value = Number(microseconds);
  if (!Number.isFinite(value)) return '—';
  if (value < 1000) return `${formatNumber(value)} µs`;
  if (value < 1_000_000) return `${(value / 1000).toFixed(2)} ms`;
  if (value < 60_000_000) return `${(value / 1_000_000).toFixed(2)} s`;
  return `${(value / 60_000_000).toFixed(2)} min`;
}

export function formatPercent(value, digits = 0) {
  const number = Number(value);
  if (!Number.isFinite(number)) return '—';
  return `${(number * 100).toFixed(digits)}%`;
}

export function formatCount(value, singular, plural = `${singular}s`) {
  const number = Number(value);
  if (!Number.isFinite(number)) return '—';
  return `${formatNumber(number)} ${number === 1 ? singular : plural}`;
}

export function shortTime(value) {
  const iso = formatIsoTime(value);
  if (!iso) return formatTime(value);
  return iso.slice(11, 19);
}

export function truncate(value, length = 64) {
  const text = String(value ?? '');
  return text.length > length ? `${text.slice(0, Math.max(0, length - 1))}…` : text;
}

export function compareText(a, b) {
  return String(a ?? '').localeCompare(String(b ?? ''));
}

export function toNumber(value) {
  if (value == null || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

export function queryString(params) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value == null || value === '' || value === false) continue;
    if (Array.isArray(value)) {
      if (!value.length) continue;
      search.set(key, value.join(','));
    } else {
      search.set(key, String(value));
    }
  }
  const text = search.toString();
  return text ? `?${text}` : '';
}

export function basename(path) {
  return String(path ?? '').split(/[\\/]/u).pop() ?? '';
}
