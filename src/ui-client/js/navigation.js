import { analysisHash } from './router.js';

const FILTER_ALIASES = Object.freeze({
  viewMode: 'view',
  timeStart: 'timeStart',
  timeEnd: 'timeEnd'
});

function filterParams(filters = {}) {
  const params = {};
  for (const [key, value] of Object.entries(filters ?? {})) {
    if (value == null || value === '') continue;
    const target = FILTER_ALIASES[key] ?? key;
    if (key === 'packetNumber') continue;
    if (key === 'viewMode') {
      params.view = value;
      continue;
    }
    if (Array.isArray(value)) {
      if (value.length) params[target] = value.join(',');
      continue;
    }
    params[target] = value;
  }
  return params;
}

/**
 * Translate an engine navigation object into an application hash. This is the
 * only place where engine view vocabulary meets URL vocabulary.
 */
export function navigationHash(navigation, analysisId) {
  if (!navigation || !analysisId) return null;
  const filters = navigation.filters ?? {};
  switch (navigation.view) {
    case 'dashboard':
      return analysisHash(analysisId, 'dashboard');
    case 'packets': {
      if (filters.packetNumber != null) {
        const params = filterParams({ ...filters, packetNumber: undefined });
        return analysisHash(analysisId, 'packets', { packetNumber: filters.packetNumber, query: params });
      }
      return analysisHash(analysisId, 'packets', { query: filterParams(filters) });
    }
    case 'packetExplorer':
      return analysisHash(analysisId, 'packets', { query: filterParams(filters) });
    case 'investigation':
      if (!navigation.domain) return analysisHash(analysisId, 'domains');
      return analysisHash(analysisId, 'domains', { domain: navigation.domain, query: filterParams(filters) });
    case 'findings':
      return analysisHash(analysisId, 'findings', { query: filterParams(filters) });
    case 'finding':
      return analysisHash(analysisId, 'findings', {
        query: { ...filterParams(filters), ...(navigation.findingId ? { finding: navigation.findingId } : {}) }
      });
    case 'hosts':
      return analysisHash(analysisId, 'hosts');
    case 'graph':
      return analysisHash(analysisId, 'graph', { query: filterParams(filters) });
    case 'export':
      return analysisHash(analysisId, 'export');
    case 'settings':
      return analysisHash(analysisId, 'settings');
    default:
      return null;
  }
}

export function evidenceHash(analysisId, packetNumber) {
  if (packetNumber == null) return null;
  return analysisHash(analysisId, 'packets', { packetNumber });
}

export function domainHash(analysisId, domain) {
  if (!domain) return null;
  return analysisHash(analysisId, 'domains', { domain });
}

export { filterParams };
