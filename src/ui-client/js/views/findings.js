import { evidenceList, loadingPanel, severityBadge } from '../components.js';
import { badge, button, el, empty, link, notice, table } from '../dom.js';
import { analysisHash, queryKey } from '../router.js';
import { formatCount, formatNumber, formatTime } from '../format.js';

function domainLinks(domains, analysisId) {
  return el('span', {}, domains.map((domain, index) => el('span', {},
    index ? ', ' : '',
    link(analysisHash(analysisId, 'domains', { domain: domain.canonical }), domain.canonical)
  )));
}

function domainSection(finding, analysisId) {
  const domains = finding.affectedDomains ?? [];
  if (!domains.length) return null;
  const count = finding.domainCount ?? domains.length;
  return el('div', { class: 'small' },
    el('strong', {}, `Domains (${count}): `),
    domains.length <= 10
      ? domainLinks(domains, analysisId)
      : el('details', { class: 'findings-domain-list' },
        el('summary', {}, `show all ${domains.length}`),
        domainLinks(domains, analysisId)
      )
  );
}

function relatedLinks(items, analysisId) {
  return items.map((item, index) => el('span', {},
    index ? ', ' : '',
    link(analysisHash(analysisId, 'findings', { query: { finding: item.id } }),
      `${item.label} (${item.ruleId})`)
  ));
}

function relatedSection(finding, analysisId) {
  const related = finding.relatedFindings ?? [];
  const sameHost = finding.sameHostFindings ?? [];
  if (!related.length && !sameHost.length) return null;
  return el('div', { class: 'small mt' },
    related.length ? el('div', {},
      el('strong', {}, 'Related findings: '),
      relatedLinks(related, analysisId)
    ) : null,
    sameHost.length ? el('details', { class: 'findings-domain-list' },
      el('summary', {}, `Same host only (${sameHost.length})`),
      el('div', {}, relatedLinks(sameHost, analysisId))
    ) : null
  );
}

function ruleEvaluationPanel(data) {
  const evaluation = data.ruleEvaluation;
  if (!evaluation) return null;
  const settings = evaluation.settings;
  return el('section', { class: 'panel' },
    el('h2', {}, 'Rule evaluation'),
    el('p', { class: 'small muted' }, evaluation.scoring),
    el('ul', { class: 'mono-list' },
      el('li', {}, `Beacon minimum observations: ${formatNumber(settings.beaconMinimum)}`),
      el('li', {}, `Beacon CV ceiling: ${settings.beaconCv}`),
      el('li', {}, `Beacon regularity: ${settings.beaconRegularity} (±${settings.beaconTolerance})`),
      el('li', {}, `Beacon minimum span: ${(settings.beaconSpanUs / 1e6).toFixed(0)} s`)
    ),
    evaluation.beaconExamples?.length
      ? el('div', { class: 'table-wrap' },
        table(['Host', 'Destination', 'Connections', 'Median', 'Span', 'Result'],
          evaluation.beaconExamples.map(example => [
            example.host,
            `${example.ip}:${example.port}${example.name ? ` (${example.name})` : ''}`,
            String(example.count),
            `${(example.medianIntervalUs / 1e6).toFixed(1)} s`,
            `${(example.spanUs / 1e6).toFixed(1)} s`,
            example.fired ? badge('fired', 'direct') : badge(`not fired: ${example.reason}`, 'warning')
          ])))
      : null
  );
}

function findingCard(finding, analysisId, glossary) {
  const ips = finding.affectedIps ?? [];
  const hosts = finding.affectedHosts ?? [];
  return el('article', {
    class: `card finding-card ${String(finding.severity ?? 'Info').toLowerCase()}`,
    id: `finding-${finding.id}`,
    'aria-labelledby': `finding-title-${finding.id}`
  },
  el('div', { class: 'row' },
    severityBadge(finding.severity),
    el('h2', { id: `finding-title-${finding.id}`, class: 'break' }, finding.label ?? finding.ruleId ?? 'Finding'),
    el('span', { class: 'small muted' }, finding.ruleId ?? '')
  ),
  el('p', {}, finding.description),
  el('p', { class: 'small' }, el('strong', {}, 'Why it matters: '), finding.significance),
  el('p', { class: 'small' }, el('strong', {}, 'What to check next: '), finding.nextSteps),
  finding.plainEnglish ? el('p', { class: 'small muted' }, finding.plainEnglish) : null,
  el('p', { class: 'small' }, badge('Indicator, not a verdict', 'warning')),
  domainSection(finding, analysisId),
  ips.length ? el('div', { class: 'small' },
    el('strong', {}, 'IP addresses: '),
    ips.map((ip, index) => el('span', {},
      index ? ', ' : '',
      link(analysisHash(analysisId, 'packets', { query: { ip } }), ip)
    ))
  ) : null,
  hosts.length ? el('div', { class: 'small' },
    el('strong', {}, 'Internal hosts: '),
    hosts.map((host, index) => el('span', {},
      index ? ', ' : '',
      link(analysisHash(analysisId, 'packets', { query: { internalHost: host } }), host)
    ))
  ) : null,
  el('div', { class: 'mt' },
    el('strong', { class: 'small' }, 'Evidence: '),
    evidenceList(analysisId, finding.evidenceRefs ?? [])
  ),
  relatedSection(finding, analysisId),
  finding.timestamp != null ? el('p', { class: 'small muted' }, `First observed ${formatTime(finding.timestamp)}`) : null
  );
}

export async function renderFindings(ctx) {
  const { main, api, route, announce } = ctx;
  const analysisId = route.analysisId;
  main.appendChild(loadingPanel('Loading findings…'));
  const data = await api.findings(analysisId, route.query.toString() ? `?${route.query}` : '');
  main.replaceChildren();
  const severity = data.severity ?? '';
  const selectedId = route.query.get('finding');

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Findings'),
        el('p', { class: 'muted' }, `${formatCount(data.total ?? 0, 'finding')} matching the current severity filter. Each finding explains what was observed, why it matters, and what to investigate next.`)
      ),
      link(analysisHash(analysisId, 'dashboard'), 'Back to dashboard', { class: 'button secondary' })
    ),
    notice('Findings are indicators for analyst review, not verdicts. Confidence and evidence are shown with every association; absence of a finding is not proof of safety.', 'warning')
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'By severity'),
    el('div', { class: 'chips' },
      link(analysisHash(analysisId, 'findings'), `All (${formatCount(data.total ?? 0, 'finding')})`, { class: `button small ${severity ? 'secondary' : ''}` }),
      ...['Critical', 'High', 'Medium', 'Low', 'Info'].map(value => link(
        analysisHash(analysisId, 'findings', { query: { severity: value } }),
        `${value} (${data.summary?.[value] ?? 0})`,
        { class: `button small ${severity === value ? '' : 'secondary'}` }
      ))
    )
  ));

  main.appendChild(ruleEvaluationPanel(data));

  if (!data.findings?.length) {
    main.appendChild(el('section', { class: 'panel' }, empty('No findings match this severity filter.')));
    announce('No findings match.');
    return () => {};
  }

  const selected = selectedId ? data.findings.find(item => item.id === selectedId) : null;
  const selectedHost = el('div', { class: 'selected-finding-host' });
  if (selected) {
    selectedHost.appendChild(el('section', { class: 'panel' },
      el('h2', {}, 'Selected finding'),
      findingCard(selected, analysisId, data.glossary)
    ));
  }
  main.appendChild(selectedHost);

  const containerTitle = el('h2', {}, selected ? 'All findings' : 'Findings');
  const container = el('section', { class: 'panel' },
    containerTitle,
    el('div', { class: 'stack' }, data.findings.map(finding => findingCard(finding, analysisId, data.glossary)))
  );
  main.appendChild(container);
  announce(`${data.findings.length} findings loaded.`);
  return {
    contentKey: current => {
      const params = new URLSearchParams(current.query);
      params.delete('finding');
      return `${current.analysisId}|findings|${queryKey(params)}`;
    },
    async update(nextRoute) {
      const nextId = nextRoute.query.get('finding');
      if (!nextId) {
        selectedHost.replaceChildren();
        containerTitle.textContent = 'Findings';
        announce('Finding selection closed.');
        return;
      }
      const fresh = await api.findings(analysisId,
        nextRoute.query.toString() ? `?${nextRoute.query}` : '');
      const nextSelected = fresh.findings?.find(item => item.id === nextId);
      selectedHost.replaceChildren(nextSelected
        ? el('section', { class: 'panel' },
          el('h2', {}, 'Selected finding'),
          findingCard(nextSelected, analysisId, fresh.glossary))
        : notice(`Finding ${nextId} is not in the current severity filter.`, 'warning'));
      containerTitle.textContent = 'All findings';
      announce(`Selected ${nextSelected?.label ?? nextId}.`);
    },
    cleanup: () => {}
  };
}
