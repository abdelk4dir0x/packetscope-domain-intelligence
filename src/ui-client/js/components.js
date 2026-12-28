import { badge, definitionList, el, empty, link, notice, term } from './dom.js';
import { analysisHash } from './router.js';
import { navigationHash } from './navigation.js';
import { formatBytes, formatCount, formatTime } from './format.js';

export const CONFIDENCE_KINDS = Object.freeze({
  Direct_Observation: 'direct',
  Strong_Correlation: 'strong',
  Weak_Correlation: 'weak',
  Unverified: 'unverified'
});

export const CONFIDENCE_LABELS = Object.freeze({
  Direct_Observation: 'Direct observation',
  Strong_Correlation: 'Strong correlation',
  Weak_Correlation: 'Weak correlation',
  Unverified: 'Unverified'
});

export const SEVERITY_KINDS = Object.freeze({
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Info: 'info'
});

export function confidenceBadge(value) {
  if (!value) return badge('No confidence class', 'unverified');
  const kind = CONFIDENCE_KINDS[value] ?? 'unverified';
  return badge(CONFIDENCE_LABELS[value] ?? value, kind);
}

export function severityBadge(value) {
  return badge(value ?? 'Info', SEVERITY_KINDS[value] ?? 'info');
}

export function statusBadge(value) {
  const kind = value === 'complete' ? 'success' : value === 'failed' ? 'failed' : value === 'cancelled' ? 'medium' : 'info';
  return badge(String(value ?? 'unknown'), kind);
}

export function glossaryTerm(label, glossary, key = label) {
  return term(label, glossary, key);
}

export function analysisHeader({ analysis, meta, title, subtitle, glossary, extra = null }) {
  const facts = [];
  if (analysis) {
    facts.push(['Capture', analysis.filename]);
    if (analysis.summary) {
      facts.push(['Packets', formatCount(analysis.summary.packetCount, 'packet')]);
      facts.push(['DNS observations', formatCount(analysis.summary.dnsObservations, 'observation')]);
      facts.push(['Domain records', formatCount(analysis.summary.domainRecords, 'record')]);
      facts.push(['Findings', formatCount(analysis.summary.findings, 'finding')]);
    }
    if (analysis.status) facts.push(['Status', statusBadge(analysis.status)]);
  }
  return el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, title),
        subtitle ? el('p', { class: 'muted' }, subtitle) : null
      ),
      extra
    ),
    facts.length ? definitionList(facts) : null,
    meta?.settings?.internalCIDR?.length
      ? null
      : notice('Internal host classification is unknown: no Internal_Host CIDR is configured. Configure it in Settings for future imports.', 'warning')
  );
}

export function breadcrumb(analysisId, current, { screen = 'dashboard', domain = null } = {}) {
  const items = [
    link(analysisHash(analysisId, 'dashboard'), 'Dashboard'),
    el('span', { class: 'muted' }, '›'),
    el('span', { 'aria-current': 'page' }, current)
  ];
  return el('nav', { class: 'breadcrumb small', 'aria-label': 'Breadcrumb' }, items);
}

export function navigationLink(navigation, analysisId, label, attributes = {}) {
  const href = navigationHash(navigation, analysisId);
  if (!href) return el('span', { class: 'muted' }, label);
  return link(href, label, attributes);
}

export function metric(label, value, href, { hint = null } = {}) {
  const valueNode = el('span', { class: 'value' }, value);
  const body = [valueNode, el('span', { class: 'label' }, label)];
  if (hint) body.push(el('span', { class: 'tiny muted' }, hint));
  return href
    ? link(href, body, { class: 'metric metric-link' })
    : el('div', { class: 'metric' }, body);
}

export function section(title, ...children) {
  return el('section', { class: 'panel' }, el('h2', {}, title), ...children);
}

export function loadingPanel(message = 'Loading…') {
  return el('section', { class: 'panel', 'aria-busy': 'true' },
    el('p', { class: 'muted' }, message)
  );
}

export function errorPanel(error, { retry = null } = {}) {
  const code = error?.code ? ` (${error.code})` : '';
  return el('section', { class: 'panel', role: 'alert' },
    el('h2', {}, 'This view could not be loaded'),
    notice(`${error?.message ?? String(error)}${code}`, 'danger'),
    error?.status === 404
      ? el('p', {}, 'The analysis session may have expired. Packet Dossier keeps analyses in memory only; re-import the capture to continue.')
      : null,
    retry ? el('button', { class: 'button secondary', type: 'button', onclick: retry }, 'Try again') : null,
    el('p', {}, link('#/import', 'Return to Import'))
  );
}

export function emptyBy(filterHref = null, message = 'No data matches this view.', linkLabel = 'Clear filters') {
  return el('div', { class: 'empty' },
    message,
    filterHref ? [' ', link(filterHref, linkLabel)] : null
  );
}

export function searchForm(action, fields, { submitLabel = 'Apply', extra = null, hidden = {} } = {}) {
  const base = String(action ?? '').replace(/^#/u, '');
  return el('form', {
    class: 'filter-form',
    method: 'get',
    action: `#${base}`,
    onsubmit: event => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      const params = new URLSearchParams();
      for (const [key, value] of data.entries()) {
        if (typeof value === 'string' && value.trim() !== '') params.set(key, value.trim());
      }
      const text = params.toString();
      window.location.hash = `#${base}${text ? `?${text}` : ''}`;
    }
  },
  Object.entries(hidden).map(([name, value]) =>
    value == null || value === '' ? null : el('input', { type: 'hidden', name, value })
  ),
  ...fields.map(field => field ?? null),
  el('div', { class: 'form-actions' },
    el('button', { class: 'button', type: 'submit' }, submitLabel),
    extra
  ));
}

export function refLink(analysisId, ref, label = null) {
  if (!ref || ref.packetNumber == null) return el('span', { class: 'muted' }, 'No packet reference');
  return link(
    analysisHash(analysisId, 'packets', { packetNumber: ref.packetNumber }),
    label ?? `Packet ${ref.packetNumber}`
  );
}

export function dedupePacketRefs(refs = []) {
  const seen = new Set();
  const out = [];
  for (const ref of refs ?? []) {
    if (ref?.packetNumber == null || seen.has(ref.packetNumber)) continue;
    seen.add(ref.packetNumber);
    out.push(ref);
  }
  return out;
}

export const EVIDENCE_PREVIEW_LIMIT = 10;

export function collapseEvidenceRefs(refs = [], limit = EVIDENCE_PREVIEW_LIMIT) {
  const unique = dedupePacketRefs(refs);
  return { visible: unique.slice(0, limit), hidden: unique.slice(limit) };
}

export function evidenceList(analysisId, refs = [], { limit = EVIDENCE_PREVIEW_LIMIT } = {}) {
  const { visible, hidden } = collapseEvidenceRefs(refs, limit);
  if (!visible.length) return empty('No packet-level evidence references were recorded.');
  const list = items => el('ul', { class: 'evidence-list' },
    items.map(ref => el('li', {}, refLink(analysisId, ref)))
  );
  if (!hidden.length) return list(visible);
  return el('div', { class: 'evidence-collapse' },
    list(visible),
    el('details', { class: 'evidence-collapse-more' },
      el('summary', {}, `show all ${visible.length + hidden.length}`),
      list([...visible, ...hidden])
    )
  );
}

export function totalsRow(analysisId, dbTotals, glossary) {
  return el('div', { class: 'stats-inline' },
    el('span', {}, `${formatCount(dbTotals.totalPacketCount ?? 0, 'packet')} referenced`),
    el('span', {}, `${formatBytes(dbTotals.totalByteCount ?? 0)} captured`),
    glossary ? el('span', {}, glossaryTerm('TTL', glossary)) : null
  );
}

export function timeRangeFields(start, end) {
  return [
    el('div', { class: 'field' },
      el('label', { for: 'time-start' }, 'From capture time (µs)'),
      el('input', {
        id: 'time-start', name: 'start', type: 'number', step: '1',
        value: start ?? '', placeholder: 'earliest timestamp'
      })
    ),
    el('div', { class: 'field' },
      el('label', { for: 'time-end' }, 'To capture time (µs)'),
      el('input', {
        id: 'time-end', name: 'end', type: 'number', step: '1',
        value: end ?? '', placeholder: 'latest timestamp'
      })
    )
  ];
}

export function timeRangeSummary(timeRange) {
  if (!timeRange) return '—';
  return `${formatTime(timeRange.start)} → ${formatTime(timeRange.end)}`;
}

export function detailRow(termText, value, glossary = null, key = termText) {
  return [glossary ? glossaryTerm(termText, glossary, key) : termText, value];
}
