import { loadingPanel } from '../components.js';
import { badge, el, empty, link, table } from '../dom.js';
import { analysisHash } from '../router.js';
import { formatBytes, formatCount, formatNumber, formatTime } from '../format.js';

export async function renderHosts(ctx) {
  const { main, api, route, announce } = ctx;
  const analysisId = route.analysisId;
  main.appendChild(loadingPanel('Building communication intelligence…'));
  const data = await api.hosts(analysisId);
  main.replaceChildren();

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Communication Intelligence'),
        el('p', { class: 'muted' }, 'Per internal host: observed domains, evidence direction, protocols, ports, traffic and first/last seen. Domain names open the investigation page.')
      ),
      link(analysisHash(analysisId, 'dashboard'), 'Back to dashboard', { class: 'button secondary' })
    )
  ));

  if (!data.hosts?.length) {
    main.appendChild(el('section', { class: 'panel' }, empty('No internal hosts were identified. Configure Internal_Host CIDRs for future analyses or inspect the packet explorer.')));
    announce('No internal hosts found.');
    return () => {};
  }

  const totals = data.hosts.reduce((acc, host) => {
    acc.packets += host.packetCount ?? 0;
    acc.sent += host.bytesSent ?? 0;
    acc.received += host.bytesReceived ?? 0;
    acc.domains += host.domains?.length ?? 0;
    return acc;
  }, { packets: 0, sent: 0, received: 0, domains: 0 });

  main.appendChild(el('section', { class: 'panel' },
    el('div', { class: 'grid summary' },
      el('div', { class: 'metric' },
        el('span', { class: 'value' }, formatNumber(data.hosts.length)),
        el('span', { class: 'label' }, 'internal hosts')),
      el('div', { class: 'metric' },
        el('span', { class: 'value' }, formatNumber(totals.packets)),
        el('span', { class: 'label' }, 'packets')),
      el('div', { class: 'metric' },
        el('span', { class: 'value' }, formatCount(totals.domains, 'domain association')),
        el('span', { class: 'label' }, 'observed')),
      el('div', { class: 'metric' },
        el('span', { class: 'value' }, formatBytes(totals.sent + totals.received)),
        el('span', { class: 'label' }, 'total traffic'))
    )
  ));

  const tableHost = el('div', { class: 'table-wrap' });
  const renderRows = (filter = '') => {
    const needle = filter.trim().toLowerCase();
    const hosts = data.hosts.filter(host => !needle || [
      host.ipAddress,
      ...(host.domains ?? []).map(domain => domain.domain?.canonical ?? ''),
      ...(host.protocols ?? []),
      ...(host.ports ?? []).map(String)
    ].join(' ').toLowerCase().includes(needle));
    if (!hosts.length) {
      tableHost.replaceChildren(empty('No hosts match this filter.'));
      return;
    }
    const rows = hosts.map(host => {
      const sent = host.bytesSent ?? 0;
      const received = host.bytesReceived ?? 0;
      const ratio = sent + received ? sent / (sent + received) : 0;
      const level = Math.max(1, Math.min(5, Math.round(ratio * 5) || 1));
      return [
        el('div', {},
          link(analysisHash(analysisId, 'packets', { query: { internalHost: host.ipAddress } }), host.ipAddress, { class: 'mono' }),
          el('div', { class: 'small muted' }, `${formatCount(host.packetCount, 'packet')}`)
        ),
        el('div', { class: 'stack small' },
          host.domains.length
            ? host.domains.slice(0, 6).map(domain => el('div', {},
              link(analysisHash(analysisId, 'domains', { domain: domain.domain.canonical }), domain.domain.canonical),
              el('span', { class: 'muted' }, ` · ${domain.confidenceClass ?? 'unclassified'}${domain.evidenceSourceType ? ` · ${domain.evidenceSourceType}` : ''}`)
            ))
            : el('span', { class: 'muted' }, 'No domain evidence'),
          host.domains.length > 6
            ? el('span', { class: 'muted' }, `+${host.domains.length - 6} more`)
            : null
        ),
        el('div', { class: 'chip-row' },
          (host.directions ?? []).length
            ? host.directions.map(direction => badge(direction, 'info'))
            : el('span', { class: 'muted' }, '—')
        ),
        el('div', { class: 'chip-row' },
          (host.protocols ?? []).length
            ? host.protocols.map(protocol => badge(protocol, protocol === 'TLS' || protocol === 'QUIC' ? 'direct' : 'info'))
            : el('span', { class: 'muted' }, '—')
        ),
        el('div', { class: 'small break' }, host.ports.join(', ') || '—'),
        el('div', { class: 'traffic-cell' },
          el('div', { class: 'small' }, `${formatBytes(sent)} out · ${formatBytes(received)} in`),
          el('div', { class: `traffic-bar level-${level}` , title: `Outbound share ${Math.round(ratio * 100)}%` },
            el('span', {}))
        ),
        el('div', { class: 'small' }, `${formatTime(host.firstSeen)} → ${formatTime(host.lastSeen)}`)
      ];
    });
    tableHost.replaceChildren(table(
      ['Host', 'Domains / evidence', 'Direction', 'Protocols', 'Ports', 'Traffic', 'First / last seen'],
      rows));
  };

  const filterInput = el('input', {
    id: 'host-filter', type: 'search',
    placeholder: 'Filter by host, domain, protocol or port',
    'aria-label': 'Filter internal hosts',
    oninput: event => renderRows(event.target.value)
  });
  main.appendChild(el('section', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('h2', {}, 'Internal hosts'),
      filterInput
    ),
    tableHost
  ));
  renderRows();
  announce(`${data.hosts.length} internal hosts loaded.`);
  return () => {};
}
