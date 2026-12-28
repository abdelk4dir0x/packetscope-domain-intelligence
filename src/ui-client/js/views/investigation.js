import {
  confidenceBadge, emptyBy, evidenceList, loadingPanel, severityBadge
} from '../components.js';
import { badge, button, definitionList, el, empty, link, notice, table } from '../dom.js';
import { analysisHash, hashWithQuery } from '../router.js';
import { formatBytes, formatCount, formatNumber, formatTime } from '../format.js';

function targetFor(domain) {
  return `domain:${domain.canonical}`;
}

function notesPanel(page, analysisId, api, ctx) {
  const target = targetFor(page.domain);
  const noteText = el('textarea', { id: 'new-note', name: 'text', required: true, maxlength: '20000', placeholder: 'Analyst note…' });
  const noteForm = el('form', {
    onsubmit: async event => {
      event.preventDefault();
      const value = noteText.value.trim();
      if (!value) return;
      try {
        await api.createNote(analysisId, target, value);
        noteText.value = '';
        ctx.announce('Note added.');
        await ctx.reload();
      } catch (error) { ctx.setError(error); }
    }
  }, el('div', { class: 'field' }, el('label', { for: 'new-note' }, 'Add a note'), noteText),
  el('div', { class: 'form-actions' }, button('Add note', { type: 'submit' })));
  const notes = (page.notes ?? []).map(note => {
    const textarea = el('textarea', { 'aria-label': `Edit note ${note.id}`, value: note.text, maxlength: '20000' });
    return el('li', {},
      textarea,
      el('div', { class: 'row small' },
        el('span', { class: 'muted' }, `Updated ${formatTime(note.updatedAt)}`),
        button('Save', {
          class: 'button small',
          onclick: async () => {
            try {
              await api.updateNote(analysisId, note.id, textarea.value.trim());
              ctx.announce('Note saved.');
              await ctx.reload();
            } catch (error) { ctx.setError(error); }
          }
        }),
        button('Delete', {
          class: 'button small secondary danger',
          onclick: async () => {
            try {
              await api.deleteNote(analysisId, note.id);
              ctx.announce('Note deleted.');
              await ctx.reload();
            } catch (error) { ctx.setError(error); }
          }
        })
      )
    );
  });

  const tagInput = el('input', { id: 'new-tag', name: 'value', required: true, maxlength: '120', placeholder: 'tag' });
  const tagForm = el('form', {
    onsubmit: async event => {
      event.preventDefault();
      const value = tagInput.value.trim();
      if (!value) return;
      try {
        await api.createTag(analysisId, target, value);
        tagInput.value = '';
        ctx.announce('Tag added.');
        await ctx.reload();
      } catch (error) { ctx.setError(error); }
    }
  }, el('div', { class: 'field' }, el('label', { for: 'new-tag' }, 'Add a tag'), tagInput),
  el('div', { class: 'form-actions' }, button('Add tag', { type: 'submit' })));
  const tags = (page.tags ?? []).map(tag => el('span', { class: 'chip' },
    tag.value,
    button('×', {
      class: 'link-button',
      'aria-label': `Remove tag ${tag.value}`,
      onclick: async () => {
        try {
          await api.deleteTag(analysisId, tag.id);
          ctx.announce('Tag removed.');
          await ctx.reload();
        } catch (error) { ctx.setError(error); }
      }
    })
  ));

  return el('section', { class: 'panel' },
    el('h2', {}, 'Analyst notes and tags'),
    el('p', { class: 'small muted' }, 'Notes and tags are saved to this in-memory analysis session. They never alter evidence or confidence.'),
    notes.length ? el('ul', { class: 'timeline' }, notes) : empty('No notes for this domain.'),
    noteForm,
    el('h3', { class: 'mt' }, 'Tags'),
    tags.length ? el('div', { class: 'chips' }, tags) : empty('No tags for this domain.'),
    tagForm
  );
}

function mappingTable(page, analysisId, mappings, title) {
  if (!mappings.length) return empty(`No ${title.toLowerCase()} mappings.`);
  const rows = mappings.map(mapping => [
    link(analysisHash(analysisId, 'domains', { domain: mapping.domain.canonical }), mapping.domain.canonical, { class: 'break' }),
    link(analysisHash(analysisId, 'packets', { query: { ip: mapping.ipAddress, domain: mapping.domain.canonical } }), mapping.ipAddress),
    el('div', { class: 'row' },
      badge(mapping.userCreatedLabel, mapping.isUserCreated ? 'user-created' : 'info'),
      ...(mapping.confidenceClasses ?? []).map(value => confidenceBadge(value))
    ),
    mapping.evidenceSourceType ?? '—',
    mapping.ttl == null ? '—' : `${formatNumber(mapping.ttl)} s`,
    `${formatTime(mapping.firstSeen)} → ${formatTime(mapping.lastSeen)}`,
    el('div', {}, evidenceList(analysisId, (mapping.evidenceRefs ?? []).slice(0, 3))),
    el('div', { class: 'small' }, (mapping.internalHosts ?? []).join(', ') || '—')
  ]);
  return el('div', { class: 'table-wrap' },
    table(['Domain', 'IP address', 'Origin / confidence', 'Evidence', 'TTL', 'Observed', 'Packet evidence', 'Internal hosts'], rows)
  );
}

function dnsEvidence(page, analysisId, glossary) {
  if (!page.dns?.length) return empty('No DNS observations matched this domain.');
  return el('div', { class: 'stack' }, page.dns.map(observation => el('details', { class: 'panel' },
    el('summary', {},
      `${observation.sourceType ?? 'DNS'} ${observation.queryName?.canonical ?? '—'} ${observation.queryTypeName ?? observation.queryType ?? ''} ${observation.responseCode ?? ''}`.trim()
    ),
    definitionList([
      ['Query name', observation.queryName?.canonical ?? '—'],
      ['Type', observation.queryTypeName ?? observation.queryType ?? '—'],
      ['Response code', observation.responseCode ?? '—'],
      ['Client', observation.clientIp ?? '—'],
      ['Server', observation.serverIp ?? '—'],
      ['Query time', formatTime(observation.queryTimestamp)],
      ['Response time', formatTime(observation.responseTimestamp)],
      ['Answers', (observation.answerRecords ?? []).map(record => `${record.name?.canonical ?? '?'} ${record.rrType ?? ''} ${record.rdata ?? ''} TTL ${record.ttl ?? '—'}`).join('; ') || 'none'],
      ['CNAME chain', (observation.cnameChain ?? []).map(record => `${record.name?.canonical ?? '?'} → ${record.rdata ?? '?'}`).join('; ') || 'none'],
      ['Packet references', [observation.queryEvidence, observation.responseEvidence].filter(Boolean).map(ref => `packet ${ref.packetNumber}`).join(', ') || 'none']
    ]),
    el('div', { class: 'form-actions' },
      link(analysisHash(analysisId, 'packets', { query: { dnsObservationId: observation.id } }), 'Open packets for this DNS observation', { class: 'button secondary small' }),
      ...([observation.queryEvidence, observation.responseEvidence].filter(Boolean).map(ref =>
        link(analysisHash(analysisId, 'packets', { packetNumber: ref.packetNumber }), `Packet ${ref.packetNumber}`, { class: 'button secondary small' })))
    )
  )));
}

function tlsEvidence(page, analysisId) {
  if (!page.tls?.length) return empty('No TLS or QUIC SNI observation matched this domain.');
  return el('div', { class: 'stack' }, page.tls.map(observation => el('details', { class: 'panel' },
    el('summary', {}, `${observation.quicVersion != null ? 'QUIC' : 'TLS'} SNI ${observation.sni?.name ?? '—'} to ${observation.dstIp ?? '—'}`),
    definitionList([
      ['SNI', observation.sni?.name ?? `unavailable (${observation.sni?.kind ?? 'unknown'}${observation.sni?.reason ? `: ${observation.sni.reason}` : ''})`],
      ['TLS version', observation.tlsVersionLabel ?? observation.tlsVersion ?? '—'],
      ['ALPN', (observation.alpnValues ?? []).join(', ') || '—'],
      ['Cipher suites', (observation.cipherSuites ?? []).join(', ') || '—'],
      ['JA3', observation.ja3Hash ?? '—'],
      ['JA4', observation.ja4Hash ?? '—'],
      ['Destination', `${observation.dstIp ?? '—'}:${observation.dstPort ?? '—'}`],
      ['Capture time', formatTime(observation.captureTimestamp)]
    ]),
    el('div', { class: 'form-actions' },
      link(analysisHash(analysisId, 'packets', { query: { tlsObservationId: observation.id } }), 'Open packets for this TLS observation', { class: 'button secondary small' }),
      ...(observation.evidence ?? []).slice(0, 4).map(ref =>
        link(analysisHash(analysisId, 'packets', { packetNumber: ref.packetNumber }), `Packet ${ref.packetNumber}`, { class: 'button secondary small' }))
    )
  )));
}

function httpEvidence(page, analysisId) {
  if (!page.http?.length) return empty('No HTTP Host observation matched this domain.');
  return el('div', { class: 'stack' }, page.http.map(observation => el('details', { class: 'panel' },
    el('summary', {}, `${observation.version ?? 'HTTP'} ${observation.method ?? ''} ${observation.hostValue ?? '—'}`),
    definitionList([
      ['Host', observation.hostValue ?? '—'],
      ['Request', `${observation.method ?? ''} ${observation.path ?? ''}`.trim() || '—'],
      ['Version', observation.version ?? '—'],
      ['Destination', `${observation.dstIp ?? '—'}:${observation.dstPort ?? '—'}`],
      ['Capture time', formatTime(observation.captureTimestamp)]
    ]),
    el('div', { class: 'form-actions' },
      link(analysisHash(analysisId, 'packets', { query: { httpObservationId: observation.id } }), 'Open packets for this HTTP observation', { class: 'button secondary small' })
    )
  )));
}

export async function renderInvestigation(ctx) {
  const { main, api, route, announce } = ctx;
  const analysisId = route.analysisId;
  const domain = route.domain;
  main.appendChild(loadingPanel(`Loading investigation for ${domain}…`));
  const page = await api.domain(analysisId, domain);
  main.replaceChildren();
  const analysisIdSafe = analysisId;
  const domainName = page.domain?.canonical ?? domain;
  const target = `domain:${domainName}`;

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', { class: 'break' }, `Domain: ${domainName}`),
        el('p', { class: 'muted' }, `${formatCount(page.totalPacketCount ?? 0, 'referenced packet')} · ${formatBytes(page.totalByteCount ?? 0)} captured. ${page.userCreatedMappings?.length ? `${formatCount(page.userCreatedMappings.length, 'User-created mapping')}. ` : ''}Every association below carries its evidence and confidence class.`)
      ),
      el('div', { class: 'row' },
        link(analysisHash(analysisIdSafe, 'packets', { query: { domain: domainName } }), 'View raw packets', { class: 'button' }),
        link(analysisHash(analysisIdSafe, 'domains'), 'All domains', { class: 'button secondary' })
      )
    ),
    page.domain?.unicodeForm && page.domain.unicodeForm !== domainName
      ? notice(`Display name: ${page.domain.unicodeForm}. Canonical form ${domainName} is used for all matching.`, 'warning')
      : null
  ));

  const quick = el('section', { class: 'panel' },
    el('h2', {}, 'At a glance'),
    el('div', { class: 'grid summary' },
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(page.totalPacketCount ?? 0)), el('span', { class: 'label' }, 'referenced packets')),
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(page.mappings?.length ?? 0)), el('span', { class: 'label' }, 'IP mappings')),
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(page.flowAttributions?.length ?? 0)), el('span', { class: 'label' }, 'flow attributions')),
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(page.findings?.length ?? 0)), el('span', { class: 'label' }, 'findings'))
    ),
    el('h3', { class: 'mt' }, 'Associated IP addresses'),
    page.ips?.length
      ? el('ul', { class: 'widget-list' }, page.ips.map(item => el('li', {},
        link(analysisHash(analysisIdSafe, 'packets', { query: { ip: item.ipAddress, domain: domainName } }), item.ipAddress),
        el('span', { class: 'row small' },
          ...item.confidenceClasses.map(value => confidenceBadge(value)),
          el('span', { class: 'muted' }, (item.evidenceSourceTypes ?? []).join(', ') || 'no evidence type')
        )
      )))
      : empty('No IP address is associated with this domain.'),
    el('h3', {}, 'Associated internal hosts'),
    page.internalHosts?.length
      ? el('ul', { class: 'widget-list' }, page.internalHosts.map(item => el('li', {},
        link(analysisHash(analysisIdSafe, 'packets', { query: { internalHost: item.ipAddress, domain: domainName } }), item.ipAddress),
        el('span', { class: 'small muted' }, 'has DNS or direct evidence')
      )))
      : empty('No internal host is associated with this domain.'),
    el('h3', {}, 'Same IP only'),
    page.sameIpOnlyHosts?.length
      ? el('ul', { class: 'widget-list' }, page.sameIpOnlyHosts.map(item => el('li', {},
        link(analysisHash(analysisIdSafe, 'packets', { query: { internalHost: item.ipAddress, domain: domainName } }), item.ipAddress),
        el('span', { class: 'small muted' }, 'reached the shared IP without its own DNS or direct evidence')
      )))
      : empty('No host is linked only by a shared IP address.')
  );
  main.appendChild(quick);

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Per-flow confidence'),
    el('p', { class: 'small muted' }, 'A domain is only tied to a flow by the evidence listed here. Weak or Unverified associations are never promoted to direct observation.'),
    page.perFlowConfidence?.length
      ? el('div', { class: 'table-wrap' },
        table(['IP address', 'Internal host', 'Evidence source', 'Confidence', 'Explanation', 'Packets'], page.perFlowConfidence.map(item => [
          link(analysisHash(analysisIdSafe, 'packets', { query: { ip: item.ipAddress, domain: domainName } }), item.ipAddress),
          item.internalHost ?? '—',
          item.evidenceSourceType ?? '—',
          confidenceBadge(item.confidenceClass),
          item.sameIpOnly ? badge('Same IP only', 'warning') : null,
          el('span', { class: 'small' }, item.explanation),
          link(analysisHash(analysisIdSafe, 'packets', { query: { flowId: item.flowId, domain: domainName } }), 'Open packets')
        ]))
      )
      : empty('No per-flow attribution was recorded for this domain.'),
    el('h3', { class: 'mt' }, 'Flow attributions'),
    page.flowAttributions?.length
      ? el('div', { class: 'stack' }, page.flowAttributions.map(attribution => el('div', { class: 'panel' },
        el('div', { class: 'row' },
          confidenceBadge(attribution.confidenceClass),
          badge(attribution.evidenceSourceType ?? 'association', 'info'),
          attribution.ttlWindowValid ? badge('TTL window valid', 'success') : badge('TTL window not proven', 'warning'),
          attribution.directHostEvidence ? badge('Direct host evidence', 'direct') : null,
          attribution.sameIpOnly ? badge('Same IP only', 'warning') : null
        ),
        el('p', {}, attribution.plainEnglish ?? attribution.confidenceExplanation ?? ''),
        el('div', { class: 'row small' },
          analysisHash && attribution.flowId ? link(analysisHash(analysisIdSafe, 'packets', { query: { flowId: attribution.flowId, domain: domainName } }), `Flow ${attribution.flowId}`) : null,
          attribution.ipAddress ? link(analysisHash(analysisIdSafe, 'packets', { query: { ip: attribution.ipAddress, domain: domainName } }), attribution.ipAddress) : null
        )
      )))
      : empty('No flow attribution records.')
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Evidence-derived mappings'),
    mappingTable(page, analysisIdSafe, page.evidenceMappings ?? [], 'Evidence-derived')
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'User-created mappings'),
    el('p', { class: 'small muted' }, 'User-created mappings are analyst assertions, not capture evidence. They are labelled everywhere, including exports.'),
    mappingTable(page, analysisIdSafe, page.userCreatedMappings ?? [], 'User-created'),
    el('h3', { class: 'mt' }, 'Add a User-created mapping'),
    (() => {
      const ip = el('input', { id: 'mapping-ip', name: 'ipAddress', required: true, placeholder: '192.0.2.10 or 2001:db8::10' });
      return el('form', {
        class: 'filter-form',
        onsubmit: async event => {
          event.preventDefault();
          try {
            await api.createMapping(analysisIdSafe, domainName, ip.value.trim());
            ip.value = '';
            ctx.announce('User-created mapping added.');
            await ctx.reload();
          } catch (error) { ctx.setError(error); }
        }
      },
      el('div', { class: 'field' }, el('label', { for: 'mapping-domain' }, 'Domain'), el('input', { id: 'mapping-domain', value: domainName, readonly: true })),
      el('div', { class: 'field' }, el('label', { for: 'mapping-ip' }, 'IP address'), ip),
      el('div', { class: 'form-actions' }, button('Add User-created mapping', { type: 'submit' }))
      );
    })()
  ));

  main.appendChild(notesPanel(page, analysisIdSafe, api, ctx));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Timeline'),
    page.timeline?.length
      ? el('ul', { class: 'timeline' }, page.timeline.map(entry => el('li', {},
        el('div', { class: 'row small' },
          badge(entry.type ?? 'event', 'info'),
          el('span', { class: 'muted' }, formatTime(entry.timestamp))
        ),
        el('p', {}, entry.summary ?? ''),
        entry.navigation
          ? link(hashWithQuery(analysisHash(analysisIdSafe, 'packets'), entry.navigation.filters ?? {}), 'Open packets', { class: 'small' })
          : null,
        entry.evidenceRefs?.length
          ? el('div', { class: 'small muted' }, entry.evidenceRefs.map(ref => `packet ${ref.packetNumber}`).join(', '))
          : null
      )))
      : empty('No timeline events.')
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'DNS evidence'),
    dnsEvidence(page, analysisIdSafe)
  ));
  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'TLS / QUIC evidence'),
    tlsEvidence(page, analysisIdSafe)
  ));
  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'HTTP evidence'),
    httpEvidence(page, analysisIdSafe)
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Findings for this domain'),
    page.findings?.length
      ? el('div', { class: 'stack' }, page.findings.map(finding => el('article', { class: `card finding-card ${finding.severity?.toLowerCase()}` },
        el('div', { class: 'row' },
          severityBadge(finding.severity),
          el('h3', {}, finding.label ?? finding.ruleId ?? 'Finding')
        ),
        el('p', {}, finding.description),
        el('p', { class: 'small' }, el('strong', {}, 'Why it matters: '), finding.significance),
        el('p', { class: 'small' }, el('strong', {}, 'What to check next: '), finding.nextSteps),
        el('p', { class: 'small muted' }, 'Indicator, not a verdict.'),
        el('div', { class: 'row' },
          link(analysisHash(analysisIdSafe, 'findings', { query: { finding: finding.id } }), 'Open finding', { class: 'button secondary small' }),
          evidenceList(analysisIdSafe, finding.evidenceRefs ?? [])
        )
      )))
      : empty('No finding references this domain.')
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Pivot quickly'),
    el('div', { class: 'row' },
      link(analysisHash(analysisIdSafe, 'packets', { query: { domain: domainName } }), `Packets for ${domainName}`, { class: 'button' }),
      link(analysisHash(analysisIdSafe, 'hosts'), 'Communication intelligence', { class: 'button secondary' }),
      link(analysisHash(analysisIdSafe, 'graph'), 'Network graph', { class: 'button secondary' }),
      link(analysisHash(analysisIdSafe, 'findings'), 'Findings', { class: 'button secondary' })
    ),
    el('p', { class: 'small muted mt' }, `Add note target: ${target}`)
  ));

  announce(`Investigation for ${domainName} loaded.`);
  return () => {};
}
