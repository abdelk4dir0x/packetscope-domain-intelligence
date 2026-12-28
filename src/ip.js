/** IPv4/IPv6 parsing, canonical formatting, and CIDR containment. */
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function parseIPv4(text) {
  const m = V4.exec(String(text ?? '').trim());
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some(x => x < 0 || x > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export function formatIPv4(value) {
  const n = Number(value) >>> 0;
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function isIPv4(text) { return parseIPv4(text) !== null; }
export function isIPv6(text) { return !String(text ?? '').includes('.') && parseIPv6(text) !== null; }

/** Returns eight 16-bit groups, or null. Supports '::' and an embedded IPv4 tail. */
export function parseIPv6(text) {
  let s = String(text ?? '').trim().toLowerCase();
  if (!s || s.includes('%')) return null;
  if (s.includes('.')) {
    const colon = s.lastIndexOf(':');
    if (colon < 0) return null;
    const v4 = parseIPv4(s.slice(colon + 1));
    if (v4 === null) return null;
    s = `${s.slice(0, colon)}:${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  if (left.length + right.length > 8) return null;
  const fill = Array(8 - left.length - right.length).fill('0');
  const groups = [...left, ...fill, ...right];
  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out;
}

export function formatIPv6(groups) {
  const g = Array.from(groups, x => Number(x) || 0);
  let bestStart = -1, bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map(x => x.toString(16));
  if (bestStart < 0) return hex.join(':');
  return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestLen).join(':')}`;
}

/** Canonical text form; returns the input unchanged when it is not an IP literal. */
export function normalizeIp(text) {
  const v4 = parseIPv4(text);
  if (v4 !== null) return formatIPv4(v4);
  const v6 = parseIPv6(text);
  if (v6) return formatIPv6(v6);
  return String(text ?? '');
}

export function isIpLiteral(text) { return isIPv4(text) || parseIPv6(text) !== null; }

function maskFor(bits) { return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0; }

/** cidrContains('10.1.2.3', '10.0.0.0/8'); invalid CIDRs never match. */
export function cidrContains(ip, cidr) {
  const [netText, bitsText] = String(cidr ?? '').split('/');
  const v4 = parseIPv4(ip);
  if (v4 !== null) {
    const net = parseIPv4(netText);
    const bits = Number(bitsText);
    if (net === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    return (v4 & maskFor(bits)) === (net & maskFor(bits));
  }
  const v6 = parseIPv6(ip);
  const net6 = parseIPv6(netText);
  const bits = Number(bitsText);
  if (!v6 || !net6 || !Number.isInteger(bits) || bits < 0 || bits > 128) return false;
  for (let i = 0; i < 8; i++) {
    const remaining = Math.max(0, Math.min(16, bits - i * 16));
    const mask = remaining === 0 ? 0 : (0xffff << (16 - remaining)) & 0xffff;
    if ((v6[i] & mask) !== (net6[i] & mask)) return false;
  }
  return true;
}

/** Compress an IPv4-mapped IPv6 address when possible; otherwise canonical form. */
export function sortableIp(ip) {
  const v4 = parseIPv4(ip);
  if (v4 !== null) return `4:${v4.toString().padStart(10, '0')}`;
  const v6 = parseIPv6(ip);
  if (v6) return `6:${v6.map(x => x.toString(16).padStart(4, '0')).join('')}`;
  return `9:${ip}`;
}
