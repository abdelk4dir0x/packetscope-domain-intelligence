import { confidenceBadge, emptyBy, loadingPanel, searchForm } from '../components.js';
import { el, empty, link, table } from '../dom.js';
import { analysisHash } from '../router.js';
import { formatCount, formatTime } from '../format.js';

export async function renderDomainsIndex(ctx) {
  const { main, api, route, announce } = ctx;
  const analysisId = route.analysisId;
  main.appendChild(loadingPanel('Loading domain inventory…'));
  const search = route.query.toString() ? `?${route.query}` : '';
  const data = await api.domains(analysisId, search);
  main.replaceChildren();
  const glossary = data.glossary ?? {};

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Domains'),
        el('p', { class: 'muted' }, `${formatCount(data.total ?? 0, 'domain')} in this analysis. Open a domain for its evidence, per-flow confidence, notes, tags and manual mappings.`)
      ),
      link(analysisHash(analysisId, 'dashboard'), 'Back to dashboard', { class: 'button secondary' })
    )
  ));

  main.appendChild(el('section', { class: 'panel' },
    searchForm(analysisHash(analysisId, 'domains'), [
      el('div', { class: 'field' },
        el('label', { for: 'domain-search' }, 'Search domains'),
        el('input', { id: 'domain-search', name: 'text', type: 'search', value: route.query.get('text') ?? '', placeholder: 'example.com' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'domain-confidence' }, 'Confidence class'),
        el('select', { id: 'domain-confidence', name: 'confidenceClass' },
          el('option', { value: '' }, 'Any confidence'),
          ['Direct_Observation', 'Strong_Correlation', 'Weak_Correlation', 'Unverified'].map(value =>
            el('option', { value, selected: route.query.get('confidenceClass') === value }, value.replaceAll('_', ' ')))
        )
      )
    ], { submitLabel: 'Search', extra: data.total ? link(analysisHash(analysisId, 'domains'), 'Clear', { class: 'button secondary small' }) : null })
  ));

  if (!data.domains?.length) {
    main.appendChild(el('section', { class: 'panel' }, emptyBy(analysisHash(analysisId, 'domains'), 'No domain matches this search.')));
    announce('No domains found.');
    return () => {};
  }

  const rows = data.domains.map(item => [
    el('div', {},
      link(analysisHash(analysisId, 'domains', { domain: item.domain.canonical }), item.domain.canonical, { class: 'break' }),
      item.isUserCreated ? el('div', { class: 'small muted' }, 'Includes a User-created mapping') : null
    ),
    el('div', { class: 'row' }, (item.confidenceClasses ?? []).length
      ? item.confidenceClasses.map(value => confidenceBadge(value))
      : el('span', { class: 'muted small' }, 'No attribution')),
    el('div', { class: 'small break' }, (item.ips ?? []).join(', ') || '—'),
    el('div', { class: 'small break' }, (item.internalHosts ?? []).join(', ') || '—'),
    el('div', { class: 'small' }, formatCount(item.mappingCount ?? 0, 'mapping')),
    el('div', { class: 'small' }, `${formatTime(item.firstSeen)} → ${formatTime(item.lastSeen)}`)
  ]);
  main.appendChild(el('section', { class: 'panel' },
    el('div', { class: 'table-wrap' },
      table(['Domain', 'Confidence', 'IP addresses', 'Internal hosts', 'Mappings', 'Observed'], rows))
  ));
  announce(`${data.total} domains loaded.`);

  return () => {};
}
