const ANALYSIS_ID = /^[A-Za-z0-9_-]{1,64}$/u;
const SCREENS = new Set([
  'dashboard', 'packets', 'domains', 'hosts', 'activity', 'graph', 'findings', 'export', 'settings'
]);

const screenAliases = Object.freeze({
  dashboard: 'dashboard',
  packets: 'packets',
  domains: 'domains',
  hosts: 'hosts',
  activity: 'activity',
  graph: 'graph',
  findings: 'findings',
  export: 'export',
  settings: 'settings'
});

export function parseRoute(hash = '') {
  const raw = String(hash).startsWith('#') ? String(hash).slice(1) : String(hash);
  const question = raw.indexOf('?');
  const pathPart = question >= 0 ? raw.slice(0, question) : raw;
  const queryText = question >= 0 ? raw.slice(question + 1) : '';
  const query = new URLSearchParams(queryText);
  const parts = pathPart.split('/').filter(Boolean);

  if (!parts.length) return { name: 'import', screen: null, analysisId: null, query };
  if (parts[0] === 'import') return { name: 'import', screen: null, analysisId: null, query };
  if (parts[0] === 'settings') return { name: 'settings', screen: 'settings', analysisId: null, query };
  if (parts[0] === 'help') return { name: 'help', screen: null, analysisId: null, query };
  if (parts[0] !== 'analysis') return { name: 'not-found', screen: null, analysisId: null, query };

  const analysisId = parts[1] ?? '';
  if (!ANALYSIS_ID.test(analysisId)) return { name: 'not-found', screen: null, analysisId: null, query };
  const screenPart = parts[2] ?? 'dashboard';
  const screen = screenAliases[screenPart];
  if (!screen) return { name: 'not-found', screen: null, analysisId, query };

  if (screen === 'domains') {
    if (!parts[3]) return { name: 'domains-index', screen: 'domains', analysisId, query };
    let domain;
    try { domain = decodeURIComponent(parts[3]); } catch { return { name: 'not-found', screen, analysisId, query }; }
    if (!domain || domain.includes('/') || domain.includes('\\') || /[\u0000-\u001f\u007f]/u.test(domain)) {
      return { name: 'not-found', screen, analysisId, query };
    }
    return { name: 'investigation', screen: 'domains', analysisId, domain, query };
  }

  if (screen === 'packets' && parts[3]) {
    if (!/^\d{1,12}$/u.test(parts[3])) return { name: 'not-found', screen, analysisId, query };
    return { name: 'packets', screen: 'packets', analysisId, packetNumber: Number(parts[3]), query };
  }

  return { name: screen, screen, analysisId, query };
}

export function analysisHash(analysisId, screen = 'dashboard', { domain = null, packetNumber = null, query = {} } = {}) {
  if (!ANALYSIS_ID.test(String(analysisId ?? ''))) throw new Error('analysis id is invalid');
  const normalizedScreen = SCREENS.has(screen) ? screen : 'dashboard';
  const base = `#/analysis/${encodeURIComponent(analysisId)}/${normalizedScreen}`;
  const suffix = normalizedScreen === 'domains' && domain
    ? `/${encodeURIComponent(domain)}`
    : normalizedScreen === 'packets' && packetNumber != null
      ? `/${Math.max(0, Math.floor(packetNumber))}`
      : '';
  const search = queryStringFromObject(query);
  return `${base}${suffix}${search}`;
}

function queryStringFromObject(query) {
  if (!query) return '';
  const params = query instanceof URLSearchParams ? query : new URLSearchParams();
  if (!(query instanceof URLSearchParams)) {
    for (const [key, value] of Object.entries(query)) {
      if (value == null || value === '' || value === false) continue;
      if (Array.isArray(value)) {
        if (!value.length) continue;
        params.set(key, value.join(','));
      } else {
        params.set(key, String(value));
      }
    }
  }
  const text = params.toString();
  return text ? `?${text}` : '';
}

/** Stable, order-independent key for a route's query parameters. */
export function queryKey(query = '') {
  const params = query instanceof URLSearchParams ? query : new URLSearchParams(query ?? '');
  return [...params.entries()]
    .sort(([leftKey, leftValue], [rightKey, rightValue]) =>
      leftKey === rightKey ? leftValue.localeCompare(rightValue) : leftKey.localeCompare(rightKey))
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
    .join('&');
}

export function hashWithQuery(baseHash, updates = {}) {
  const raw = String(baseHash ?? '').replace(/^#/u, '');
  const question = raw.indexOf('?');
  const path = question >= 0 ? raw.slice(0, question) : raw;
  const params = new URLSearchParams(question >= 0 ? raw.slice(question + 1) : '');
  for (const [key, value] of Object.entries(updates)) {
    if (value == null || value === '' || value === false) params.delete(key);
    else if (Array.isArray(value)) {
      if (value.length) params.set(key, value.join(','));
      else params.delete(key);
    } else params.set(key, String(value));
  }
  const text = params.toString();
  return `#/${path.replace(/^\/+/, '')}${text ? `?${text}` : ''}`;
}

export function routeTitle(route) {
  switch (route?.name) {
    case 'import': return 'Import';
    case 'dashboard': return 'Dashboard';
    case 'packets': return route.packetNumber != null ? `Packet ${route.packetNumber}` : 'Packet Explorer';
    case 'domains-index': return 'Domains';
    case 'investigation': return `Domain ${route.domain ?? ''}`.trim();
    case 'hosts': return 'Communication Intelligence';
    case 'activity': return 'Activity Storyline';
    case 'graph': return 'Network Graph';
    case 'findings': return 'Findings';
    case 'export': return 'Export';
    case 'settings': return 'Settings';
    case 'help': return 'Glossary and help';
    default: return 'Not found';
  }
}

export { SCREENS };
