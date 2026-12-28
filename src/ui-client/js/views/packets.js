import {
  confidenceBadge, emptyBy, loadingPanel, searchForm, detailRow, evidenceList
} from '../components.js';
import { badge, definitionList, el, empty, link, notice, table } from '../dom.js';
import { analysisHash, hashWithQuery, queryKey } from '../router.js';
import { formatBytes, formatCount, formatNumber, formatTime, shortTime } from '../format.js';

const VIEW_LABELS = Object.freeze({ ip: 'IP only', domain: 'Domain enriched', combined: 'Combined' });

function rowStatus(row) {
  if (row.domain?.canonical) return confidenceBadge(row.domainConfidence);
  return el('div', {},
    badge('Domain unknown', 'unverified'),
    el('div', { class: 'small muted' }, row.domainUnknownReason ?? 'insufficient evidence')
  );
}

function observationDetails(detail) {
  const nodes = [];
  if (detail.observations?.dns?.length) {
    nodes.push(el('h3', {}, 'DNS evidence'));
    for (const observation of detail.observations.dns) {
      nodes.push(el('div', { class: 'stack small' },
        definitionList([
          ['Plain-English explanation', observation.plainEnglish ?? '—'],
          ['Packet role', observation.packetRole ?? '—'],
          ['Query', observation.queryName?.canonical ?? '—'],
          ['Type', observation.queryTypeName ?? observation.queryType ?? '—'],
          ['Response', observation.responseCode ?? '—'],
          ['Server', observation.serverIp ?? '—'],
          ['Answers', (observation.answerRecords ?? []).map(record => `${record.name?.canonical ?? '?'} ${record.rrType ?? ''} ${record.rdata ?? ''} TTL ${record.ttl ?? '—'}`).join('; ') || 'none'],
          ['CNAME chain', (observation.cnameChain ?? []).map(record => record.rdata).join(' → ') || 'none'],
          ['Resolution chain', observation.chainDisplay ?? '—'],
          ['Effective TTL', observation.effectiveTtl == null ? '—' : `${formatNumber(observation.effectiveTtl)} s`]
        ])
      ));
    }
  }
  if (detail.observations?.tls?.length) {
    nodes.push(el('h3', {}, 'TLS / QUIC evidence'));
    for (const observation of detail.observations.tls) {
      nodes.push(definitionList([
        ['SNI', observation.sni?.name ?? `unavailable (${observation.sni?.reason ?? observation.sni?.kind ?? 'unknown'})`],
        ['Version', observation.tlsVersionLabel ?? observation.tlsVersion ?? '—'],
        ['ALPN', (observation.alpnValues ?? []).join(', ') || '—'],
        ['JA3', observation.ja3Hash ?? '—'],
        ['JA4', observation.ja4Hash ?? '—'],
        ['Destination', `${observation.dstIp ?? '—'}:${observation.dstPort ?? '—'}`]
      ]));
    }
  }
  if (detail.observations?.http?.length) {
    nodes.push(el('h3', {}, 'HTTP evidence'));
    for (const observation of detail.observations.http) {
      nodes.push(definitionList([
        ['Host', observation.hostValue ?? '—'],
        ['Request', `${observation.method ?? ''} ${observation.path ?? ''}`.trim() || '—'],
        ['Version', observation.version ?? '—'],
        ['Destination', `${observation.dstIp ?? '—'}:${observation.dstPort ?? '—'}`]
      ]));
    }
  }
  if (!nodes.length) nodes.push(empty('No DNS, TLS, QUIC or HTTP observation references this packet.'));
  return nodes;
}

function unknownDomainNotice(detail) {
  const reason = detail.domainUnknownReason ?? 'insufficient evidence';
  if (reason === 'resolver traffic') {
    const role = detail.observations?.dns?.[0]?.packetRole;
    const direction = role === 'response'
      ? 'This packet is a DNS response from a resolver to the host.'
      : role === 'query'
        ? 'This packet is DNS traffic from the host to a resolver.'
        : 'This packet is DNS traffic between the host and a resolver.';
    return notice(`${direction} The queried name and response are shown below as evidence, but the resolver flow itself has no destination-domain attribution.`, 'warning');
  }
  return notice(`Domain unknown — reason: ${reason}. No name is inferred without DNS, TLS SNI, QUIC SNI or HTTP Host evidence on this flow.`, 'warning');
}

function detailPanel(detail, analysisId, listHash) {
  const packet = detail.packet;
  const closeHash = listHash;
  return el('aside', { class: 'panel detail-panel', id: 'packet-detail', 'aria-labelledby': 'packet-detail-title' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h2', { id: 'packet-detail-title' }, `Packet ${packet.packetNumber}`),
        el('p', { class: 'small muted' }, formatTime(packet.timestamp))
      ),
      link(closeHash, 'Close', { class: 'button secondary small' })
    ),
    detail.domain
      ? el('div', { class: 'row' },
        link(analysisHash(analysisId, 'domains', { domain: detail.domain.canonical }), detail.domain.canonical, { class: 'button secondary small' }),
        confidenceBadge(detail.domainConfidence)
      )
      : unknownDomainNotice(detail),
    detail.evidenceSourceType ? el('p', { class: 'small' }, `Evidence type: ${detail.evidenceSourceType}`) : null,
    definitionList([
      detailRow('Source', `${packet.srcIp ?? '—'}:${packet.srcPort ?? '—'}`),
      detailRow('Destination', `${packet.dstIp ?? '—'}:${packet.dstPort ?? '—'}`),
      detailRow('Protocol', `${packet.protocol ?? '—'}${packet.transport ? ` (${packet.transport})` : ''}`),
      detailRow('Length', `${formatNumber(packet.length)} bytes (captured ${formatNumber(packet.capturedLength ?? packet.length)})`),
      detailRow('Packet reference', `packet ${packet.packetNumber}, byte offset ${formatNumber(packet.byteOffset)}, timestamp ${formatTime(packet.captureTimestamp ?? packet.timestamp)}`),
      detailRow('Internal host', packet.internalHost
        ? link(analysisHash(analysisId, 'packets', { query: { internalHost: packet.internalHost } }), packet.internalHost)
        : '—'),
      detailRow('Flow', packet.flowId
        ? link(analysisHash(analysisId, 'packets', { query: { flowId: packet.flowId } }), packet.flowId)
        : '—'),
      detailRow('Fragment', packet.fragment ? 'yes' : 'no'),
      detailRow('Truncated', packet.truncated ? 'yes' : 'no'),
      detailRow('Parse error', packet.parseError ? String(packet.parseError) : 'none')
    ]),
    el('h3', {}, 'Plain-English explanation'),
    el('p', {}, detail.explanation),
    el('h3', {}, 'Packet-level evidence references'),
    evidenceList(analysisId, detail.evidenceRefs ?? []),
    el('div', { class: 'section' }, observationDetails(detail))
  );
}

export async function renderPackets(ctx) {
  const { main, api, route, announce } = ctx;
  const analysisId = route.analysisId;
  const query = new URLSearchParams(route.query);
  const search = query.toString() ? `?${query}` : '';
  main.appendChild(loadingPanel('Loading packets…'));
  const [data, detail] = await Promise.all([
    api.packets(analysisId, search),
    route.packetNumber != null ? api.packet(analysisId, route.packetNumber) : Promise.resolve(null)
  ]);
  main.replaceChildren();
  const base = analysisHash(analysisId, 'packets');
  const listHash = analysisHash(analysisId, 'packets', { query: Object.fromEntries(query) });
  const view = data.viewMode ?? 'combined';

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Packet Explorer'),
        el('p', { class: 'muted' }, `${formatCount(data.total ?? 0, 'packet')} match the current filters. Click a row for packet-level evidence and the plain-English explanation.`)
      ),
      el('div', { class: 'row' },
        link(analysisHash(analysisId, 'dashboard'), 'Dashboard', { class: 'button secondary' }),
        link(analysisHash(analysisId, 'domains'), 'Domains', { class: 'button secondary' })
      )
    ),
    el('div', { class: 'row' },
      el('span', { class: 'small muted' }, 'View:'),
      ...Object.entries(VIEW_LABELS).map(([value, label]) => link(
        hashWithQuery(base, { ...Object.fromEntries(query), view: value, page: null }),
        label,
        { class: `button small ${view === value ? '' : 'secondary'}`, 'aria-pressed': view === value ? 'true' : 'false' }
      ))
    )
  ));

  main.appendChild(el('section', { class: 'panel' },
    searchForm(base, [
      el('div', { class: 'field' },
        el('label', { for: 'packet-text' }, 'Search'),
        el('input', { id: 'packet-text', name: 'text', type: 'search', value: query.get('text') ?? '', placeholder: 'IP, domain, hostname, port' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-ip' }, 'IP address'),
        el('input', { id: 'packet-ip', name: 'ip', value: query.get('ip') ?? '', placeholder: 'source or destination' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-domain' }, 'Domain contains'),
        el('input', { id: 'packet-domain', name: 'domain', value: query.get('domain') ?? '', placeholder: 'example.com' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-port' }, 'Port'),
        el('input', { id: 'packet-port', name: 'port', type: 'number', min: '0', max: '65535', value: query.get('port') ?? '' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-protocol' }, 'Protocol'),
        el('input', { id: 'packet-protocol', name: 'protocol', value: query.get('protocol') ?? '', placeholder: 'DNS, TLS, HTTP…' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-evidence' }, 'Evidence type'),
        el('input', { id: 'packet-evidence', name: 'evidenceType', value: query.get('evidenceType') ?? '', placeholder: 'DNS_A, TLS_SNI…' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-confidence' }, 'Confidence'),
        el('select', { id: 'packet-confidence', name: 'confidenceClass' },
          el('option', { value: '' }, 'Any confidence'),
          ['Direct_Observation', 'Strong_Correlation', 'Weak_Correlation', 'Unverified'].map(value =>
            el('option', { value, selected: query.get('confidenceClass') === value }, value.replaceAll('_', ' ')))
        )
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-host' }, 'Internal host'),
        el('input', { id: 'packet-host', name: 'internalHost', value: query.get('internalHost') ?? '', placeholder: '10.0.0.5' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-start' }, 'From (µs)'),
        el('input', { id: 'packet-start', name: 'timeStart', type: 'number', step: '1', value: query.get('timeStart') ?? '' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-end' }, 'To (µs)'),
        el('input', { id: 'packet-end', name: 'timeEnd', type: 'number', step: '1', value: query.get('timeEnd') ?? '' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-unknown' }, 'Unknown-domain reason'),
        el('select', { id: 'packet-unknown', name: 'unknownReason' },
          el('option', { value: '' }, 'Any reason'),
          (data.unknownReasons ?? []).map(value => el('option', { value, selected: query.get('unknownReason') === value }, value))
        )
      ),
      el('div', { class: 'field' },
        el('label', { for: 'packet-dns-status' }, 'DNS status'),
        el('select', { id: 'packet-dns-status', name: 'dnsStatus' },
          el('option', { value: '' }, 'Any DNS status'),
          ['query', 'response', 'nxdomain', 'servfail', 'unanswered', 'unsolicited'].map(value =>
            el('option', { value, selected: query.get('dnsStatus') === value }, value))
        )
      )
    ], {
      submitLabel: 'Apply filters',
      hidden: {
        view: query.get('view'),
        sort: query.get('sort'),
        dir: query.get('dir'),
        size: query.get('size'),
        dnsObservationId: query.get('dnsObservationId'),
        tlsObservationId: query.get('tlsObservationId'),
        httpObservationId: query.get('httpObservationId'),
        findingId: query.get('findingId'),
        findingIds: query.get('findingIds'),
        flowId: query.get('flowId')
      },
      extra: link(base, 'Clear filters', { class: 'button secondary small' })
    })
  ));

  const layout = el('div', { class: `packet-layout${detail ? ' has-detail' : ''}` });
  const listPanel = el('section', { class: 'panel' });
  const detailHost = el('div', { class: 'packet-detail-host' });
  layout.appendChild(listPanel);
  layout.appendChild(detailHost);
  if (detail) detailHost.appendChild(detailPanel(detail, analysisId, listHash));
  main.appendChild(layout);

  const sortLink = key => {
    const currentSort = data.sortBy ?? 'packetNumber';
    const currentDir = data.sortDir ?? 'asc';
    const dir = currentSort === key && currentDir === 'asc' ? 'desc' : 'asc';
    return hashWithQuery(base, { ...Object.fromEntries(query), sort: key, dir, page: null });
  };
  const headerCell = (label, key, className = '') => el('th', { scope: 'col', class: className },
    key ? el('a', { href: sortLink(key), 'aria-label': `Sort by ${label}` },
      `${label}${data.sortBy === key ? (data.sortDir === 'desc' ? ' ↓' : ' ↑') : ''}`)
      : label
  );

  if (!data.rows?.length) {
    listPanel.appendChild(el('h2', {}, 'Packets'));
    listPanel.appendChild(emptyBy(base, 'No packets match these filters.'));
  } else {
    const headers = [
      headerCell('Packet', 'packetNumber'),
      headerCell('Time', 'timestamp'),
      headerCell('Source', view === 'domain' ? 'sourceHostname' : 'sourceIp'),
      headerCell('Destination', view === 'domain' ? 'destinationHostname' : 'destinationIp'),
      el('th', { scope: 'col' }, 'Ports'),
      headerCell('Protocol', 'protocol'),
      headerCell('Length', 'length', 'num'),
      el('th', { scope: 'col' }, 'Domain / confidence')
    ];
    const tbody = el('tbody');
    for (const row of data.rows) {
      const href = analysisHash(analysisId, 'packets', {
        packetNumber: row.packetNumber,
        query: Object.fromEntries(query)
      });
      const source = row.display?.source ?? row.srcIp ?? '—';
      const destination = row.display?.destination ?? row.dstIp ?? '—';
      const tr = el('tr', {
        class: `clickable${route.packetNumber === row.packetNumber ? ' selected' : ''}`,
        'data-packet': String(row.packetNumber),
        tabindex: '0',
        role: 'link',
        'aria-label': `Open packet ${row.packetNumber} details`,
        onclick: event => {
          if (event.target.closest('a,button')) return;
          ctx.navigate(href);
        },
        onkeydown: event => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            ctx.navigate(href);
          }
        }
      },
      el('td', {}, link(href, String(row.packetNumber))),
      el('td', { class: 'nowrap', title: formatTime(row.timestamp) }, shortTime(row.timestamp)),
      el('td', { class: 'break' }, source),
      el('td', { class: 'break' }, destination),
      el('td', { class: 'nowrap' }, `${row.srcPort ?? '—'} → ${row.dstPort ?? '—'}`),
      el('td', {}, row.protocol ?? '—'),
      el('td', { class: 'num' }, formatNumber(row.length)),
      el('td', {}, rowStatus(row))
      );
      tbody.appendChild(tr);
    }
    listPanel.appendChild(el('div', { class: 'table-wrap' },
      el('table', {}, el('thead', {}, el('tr', {}, headers)), tbody)
    ));
  }

  const page = data.page ?? 1;
  const pageCount = data.pageCount ?? 1;
  const pageLink = target => hashWithQuery(base, { ...Object.fromEntries(query), page: target });
  listPanel.appendChild(el('div', { class: 'pagination' },
    page > 1 ? link(pageLink(page - 1), '← Previous', { class: 'button secondary small' }) : el('span', { class: 'button secondary small', 'aria-disabled': 'true' }, '← Previous'),
    el('span', { class: 'small' }, `Page ${page} of ${pageCount} · ${formatCount(data.total ?? 0, 'packet')}`),
    page < pageCount ? link(pageLink(page + 1), 'Next →', { class: 'button secondary small' }) : el('span', { class: 'button secondary small', 'aria-disabled': 'true' }, 'Next →'),
    el('span', { class: 'small muted' }, 'Page size:'),
    ...[50, 100, 250].map(size => link(
      hashWithQuery(base, { ...Object.fromEntries(query), size, page: null }),
      String(size),
      { class: `button small ${data.size === size ? '' : 'secondary'}`, 'aria-pressed': data.size === size ? 'true' : 'false' }
    ))
  ));

  announce(`${data.total} packets match the filters.`);
  return {
    contentKey: current => `${current.analysisId}|packets|${queryKey(current.query)}`,
    async update(nextRoute) {
      const packetNumber = nextRoute.packetNumber ?? null;
      for (const row of layout.querySelectorAll('tr[data-packet]')) {
        row.classList.toggle('selected', packetNumber != null && row.dataset.packet === String(packetNumber));
      }
      layout.classList.toggle('has-detail', packetNumber != null);
      if (packetNumber == null) {
        detailHost.replaceChildren();
        announce('Packet details closed.');
        return;
      }
      const nextDetail = await api.packet(analysisId, packetNumber);
      detailHost.replaceChildren(detailPanel(nextDetail, analysisId, listHash));
      announce(`Packet ${packetNumber} details opened.`);
    },
    cleanup: () => {}
  };
}
