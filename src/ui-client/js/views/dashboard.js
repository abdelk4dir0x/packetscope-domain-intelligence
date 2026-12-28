import {
  confidenceBadge, emptyBy, glossaryTerm, loadingPanel, metric, navigationLink, section,
  severityBadge, timeRangeSummary
} from '../components.js';
import { badge, el, empty, link, notice } from '../dom.js';
import { analysisHash } from '../router.js';
import { formatBytes, formatCount, formatDuration, formatNumber, formatTime } from '../format.js';

function queryFor(range, extra = {}) {
  return {
    ...(range.start != null ? { timeStart: range.start } : {}),
    ...(range.end != null ? { timeEnd: range.end } : {}),
    ...extra
  };
}

function widgetList(items, renderItem, emptyText) {
  if (!items.length) return empty(emptyText);
  return el('ul', { class: 'widget-list' }, items.map(renderItem));
}

function timeControls(data, route, analysisId) {
  const summary = data.summary ?? {};
  const first = summary.firstTimestamp;
  const last = summary.lastTimestamp;
  const selected = data.timeRange?.selector ?? {};
  const base = analysisHash(analysisId, 'dashboard');
  const rangeLink = (start, end) => `${base}?${new URLSearchParams({
    ...(start != null ? { start: String(start) } : {}),
    ...(end != null ? { end: String(end) } : {})
  })}`;
  const midpoint = first != null && last != null ? Math.floor((first + last) / 2) : null;
  return el('section', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h2', {}, 'Time range'),
        el('p', { class: 'small muted' }, `Every dashboard widget is calculated inside the selected range. Capture range: ${formatTime(first)} → ${formatTime(last)} (${formatDuration(summary.captureDuration ?? 0)}).`)
      ),
      badge(selected.start == null && selected.end == null ? 'All time' : 'Filtered', selected.start == null && selected.end == null ? 'success' : 'info')
    ),
    el('form', {
      class: 'filter-form',
      onsubmit: event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const start = form.get('start');
        const end = form.get('end');
        const params = new URLSearchParams();
        if (String(start ?? '').trim()) params.set('start', String(start).trim());
        if (String(end ?? '').trim()) params.set('end', String(end).trim());
        window.location.hash = `${base}${params.toString() ? `?${params}` : ''}`;
      }
    },
    el('div', { class: 'field' },
      el('label', { for: 'dashboard-start' }, 'From (capture microseconds)'),
      el('input', { id: 'dashboard-start', name: 'start', type: 'number', step: '1', value: selected.start ?? '', placeholder: first ?? 'earliest' })
    ),
    el('div', { class: 'field' },
      el('label', { for: 'dashboard-end' }, 'To (capture microseconds)'),
      el('input', { id: 'dashboard-end', name: 'end', type: 'number', step: '1', value: selected.end ?? '', placeholder: last ?? 'latest' })
    ),
    el('div', { class: 'form-actions' },
      el('button', { class: 'button', type: 'submit' }, 'Apply range'),
      link(base, 'All time', { class: 'button secondary small' }),
      first != null && midpoint != null ? link(rangeLink(first, midpoint), 'First half', { class: 'button secondary small' }) : null,
      midpoint != null && last != null ? link(rangeLink(midpoint, last), 'Second half', { class: 'button secondary small' }) : null
    )
    )
  );
}

function summaryWidget(data, range, analysisId, glossary) {
  const summary = data.summary ?? {};
  const timeQuery = queryFor(range);
  return el('section', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('h2', {}, 'Capture summary'),
      el('span', { class: 'small muted' }, timeRangeSummary({ start: summary.firstTimestamp, end: summary.lastTimestamp }))
    ),
    el('div', { class: 'grid summary' },
      metric('Captured packets', formatNumber(summary.totalPacketCount), analysisHash(analysisId, 'packets', { query: timeQuery })),
      metric('Internal hosts', formatNumber(summary.totalUniqueInternalHosts), analysisHash(analysisId, 'hosts')),
      metric('Domains', formatNumber(summary.totalUniqueDomains), analysisHash(analysisId, 'domains')),
      metric('Domain mappings', formatNumber(summary.totalMappings), analysisHash(analysisId, 'domains')),
      metric('Flow attributions', formatNumber(summary.totalFlowAttributions), analysisHash(analysisId, 'packets', { query: timeQuery })),
      metric('Capture duration', formatDuration(summary.captureDuration), analysisHash(analysisId, 'packets', { query: timeQuery }))
    ),
    el('p', { class: 'small muted mt' },
      `First packet ${formatTime(summary.firstTimestamp)}; last packet ${formatTime(summary.lastTimestamp)}. `,
      glossaryTerm('TTL', glossary),
      ' is respected by DNS-derived confidence.')
  );
}

export async function renderDashboard(ctx) {
  const { main, api, route, state, announce } = ctx;
  const analysisId = route.analysisId;
  main.appendChild(loadingPanel('Calculating dashboard widgets…'));
  const search = route.query.toString() ? `?${route.query}` : '';
  const data = await api.dashboard(analysisId, search);
  const { meta, glossary } = data;
  state.analysisMeta = meta;
  const range = data.timeRange?.selector ?? { start: null, end: null };
  const analysis = meta;
  main.replaceChildren();

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, `Dashboard · ${analysis.filename}`),
        el('p', { class: 'muted' }, `Analysis of ${formatCount(analysis.summary?.packetCount ?? 0, 'packet')} completed ${formatTime(analysis.completedAt * 1000)}.`)
      ),
      el('div', { class: 'row' },
        link(analysisHash(analysisId, 'packets'), 'Packet explorer', { class: 'button secondary' }),
        link(analysisHash(analysisId, 'export'), 'Export', { class: 'button secondary' })
      )
    ),
    data.notices?.length ? el('div', { class: 'stack' }, data.notices.map(item => notice(item, 'warning'))) : null
  ));

  main.appendChild(timeControls(data, route, analysisId));
  main.appendChild(summaryWidget(data, range, analysisId, glossary));

  const grid = el('div', { class: 'grid two' });
  main.appendChild(grid);

  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'Top domains'),
    widgetList(data.topDomains ?? [], item => el('li', {},
      navigationLink(item.navigation, analysisId, item.domain?.canonical ?? 'unknown domain'),
      el('span', { class: 'row small' },
        confidenceBadge(item.confidenceClasses?.[0]),
        ` ${formatCount(item.connectionCount, 'connection')}`
      )
    ), 'No domain associations were established in this range.')
  ));

  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'Top talkers (internal hosts)'),
    widgetList(data.topInternalHosts ?? [], item => el('li', {},
      navigationLink(item.navigation, analysisId, item.internalHost),
      el('span', { class: 'small muted' }, `${formatBytes(item.bytesTransmitted)} out · ${formatBytes(item.bytesReceived)} in · ${formatCount(item.packetCount, 'packet')}`)
    ), 'No internal hosts were identified. Configure Internal_Host CIDRs for future analyses to classify hosts.')
  ));

  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'Top destination IPs'),
    widgetList(data.topDestinationIps ?? [], item => el('li', {},
      navigationLink(item.navigation, analysisId, item.ipAddress),
      el('span', { class: 'small muted' }, `${formatCount(item.packetCount, 'packet')} · ${formatBytes(item.byteCount)}`)
    ), 'No destination addresses in this range.')
  ));

  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'New and rare domains'),
    data.newlySeenDomains?.length
      ? el('div', {},
        el('h3', {}, 'First seen in this capture'),
        widgetList(data.newlySeenDomains.slice(0, 10), item => el('li', {},
          navigationLink(item.navigation, analysisId, item.domain?.canonical ?? 'unknown'),
          el('span', { class: 'small muted' }, item.ipAddress ? `first seen with ${item.ipAddress}` : 'first seen')
        ), 'No newly seen domains.')
      )
      : empty('No newly seen domains.'),
    data.rareDomains?.length
      ? el('div', {},
        el('h3', {}, 'Rare in this capture'),
        widgetList(data.rareDomains.slice(0, 10), item => el('li', {},
          navigationLink(item.navigation, analysisId, item.domain?.canonical ?? 'unknown'),
          el('span', { class: 'small muted' }, formatCount(item.connectionCount, 'connection'))
        ), 'No rare domains.')
      )
      : null
  ));

  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'DNS health'),
    el('ul', { class: 'widget-list' },
      [
        ['Queries', data.dnsHealth?.totalQueries, 'query'],
        ['Responses', data.dnsHealth?.totalResponses, 'response'],
        ['NXDOMAIN', data.dnsHealth?.nxdomain, 'nxdomain'],
        ['SERVFAIL', data.dnsHealth?.servfail, 'servfail'],
        ['Unanswered', data.dnsHealth?.unanswered, 'unanswered'],
        ['Unsolicited responses', data.dnsHealth?.unsolicited, 'unsolicited']
      ].map(([label, value, status]) => el('li', {},
        link(analysisHash(analysisId, 'packets', { query: queryFor(range, { dnsStatus: status }) }), label),
        el('span', { class: 'small' }, formatNumber(value ?? 0))
      ))
    ),
    el('p', { class: 'small muted' },
      glossaryTerm('CNAME', glossary),
      ' chains are followed for mapping; ',
      glossaryTerm('PTR', glossary),
      ' is enrichment only.')
  ));

  const unknown = data.unknownConnections ?? { total: 0, byReason: {} };
  const reasonEntries = Object.entries(unknown.byReason ?? {}).sort(([a], [b]) => a.localeCompare(b));
  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'Unknown domains'),
    el('p', {},
      link(analysisHash(analysisId, 'packets', { query: queryFor(range, { confidenceClass: 'Unverified' }) }),
        `${formatCount(unknown.total ?? 0, 'unresolved connection')}`),
      ' have no domain evidence. Unknown always carries a reason; Packet Dossier never guesses a name.'
    ),
    reasonEntries.length
      ? el('ul', { class: 'widget-list' }, reasonEntries.map(([reason, count]) => el('li', {},
        link(analysisHash(analysisId, 'packets', { query: queryFor(range, { unknownReason: reason }) }), reason),
        el('span', { class: 'small' }, formatNumber(count))
      )))
      : empty('No unresolved connections in this range.')
  ));

  const encrypted = data.encryptedDns;
  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'Encrypted DNS'),
    encrypted
      ? notice(encrypted.message, 'warning',)
      : el('p', { class: 'muted' }, 'No DoH or DoT indicator was found in this range.'),
    encrypted
      ? link(analysisHash(analysisId, 'packets', { query: queryFor(range, { findingIds: encrypted.findingIds }) }), 'Open the packets behind this indicator', { class: 'button secondary small' })
      : null,
    el('p', { class: 'small muted' },
      glossaryTerm('DoH', glossary),
      ' and ',
      glossaryTerm('ECH', glossary),
      ' can hide names; encrypted DNS indicators mean domain mapping may be incomplete.')
  ));

  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'Findings by severity'),
    data.findingsSummary?.allIndicatorOnly
      ? el('p', { class: 'small muted' }, 'Every finding is labelled as an indicator, not a verdict.')
      : null,
    el('ul', { class: 'widget-list' },
      (data.findingsSummary?.bySeverity ?? []).map(item => el('li', {},
        link(analysisHash(analysisId, 'findings', { query: { severity: item.severity } }),
          el('span', { class: 'row' }, severityBadge(item.severity), el('span', {}, item.severity))),
        el('span', { class: 'small' }, formatNumber(item.count))
      ))
    ),
    el('div', { class: 'form-actions mt' },
      link(analysisHash(analysisId, 'findings'), 'Review all findings', { class: 'button secondary' })
    )
  ));

  grid.appendChild(el('section', { class: 'panel widget' },
    el('h2', {}, 'Protocols'),
    data.perProtocolStats?.length
      ? el('ul', { class: 'widget-list' }, data.perProtocolStats.map(item => el('li', {},
        link(analysisHash(analysisId, 'packets', { query: queryFor(range, { protocol: item.protocol }) }), item.protocol),
        el('span', { class: 'small muted' }, `${formatCount(item.packetCount, 'packet')} · ${formatBytes(item.byteCount)}${item.parseErrors ? ` · ${formatCount(item.parseErrors, 'error')}` : ''}`)
      )))
      : empty('No protocol statistics in this range.')
  ));

  const nav = el('section', { class: 'panel' },
    el('h2', {}, 'Investigate further'),
    el('div', { class: 'row' },
      link(analysisHash(analysisId, 'domains'), 'Domains', { class: 'button secondary' }),
      link(analysisHash(analysisId, 'hosts'), 'Communication intelligence', { class: 'button secondary' }),
      link(analysisHash(analysisId, 'graph'), 'Network graph', { class: 'button secondary' }),
      link(analysisHash(analysisId, 'findings'), 'Findings', { class: 'button secondary' }),
      link(analysisHash(analysisId, 'packets'), 'Raw packets', { class: 'button secondary' })
    ),
    el('p', { class: 'small muted mt' }, 'From this dashboard, any top domain reaches its investigation page in one click and raw packets in two. A packet detail is one more click away.')
  );
  main.appendChild(nav);
  announce('Dashboard loaded.');
  return () => {};
}
