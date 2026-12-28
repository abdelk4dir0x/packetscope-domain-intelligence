import { loadingPanel } from '../components.js';
import { badge, el, empty, link, notice, table } from '../dom.js';
import { analysisHash } from '../router.js';
import { domainHash, evidenceHash } from '../navigation.js';
import { formatBytes, formatCount, formatNumber, formatTime } from '../format.js';

const TYPE_LABELS = Object.freeze({
  'service-open': 'Service opened',
  'page-view': 'Page view',
  'media-play': 'Media playback',
  'media-switch': 'Media switched',
  'message-send': 'Message sent',
  'chat-activity': 'Chat activity',
  'email-send': 'Email',
  'file-transfer': 'File transfer',
  'remote-session': 'Remote session',
  'dns-resolution': 'Name resolution',
  'dns-failure': 'Resolution failure',
  'background-activity': 'Background traffic',
  'encrypted-connection': 'Encrypted connection',
  connection: 'Connection',
  'security-indicator': 'Security indicator',
  'activity-summary': 'Summary'
});

const TYPE_KINDS = Object.freeze({
  'security-indicator': 'critical',
  'remote-session': 'weak',
  'dns-failure': 'weak',
  'service-open': 'direct',
  'media-play': 'info',
  'media-switch': 'info',
  'message-send': 'info',
  'file-transfer': 'info'
});

function safeDestination(event) {
  const name = event.destinationName;
  if (!name || name === 'unresolved external destination') return null;
  return name;
}

function eventRow(event, analysisId) {
  const destination = safeDestination(event);
  const packets = (event.evidenceRefs ?? []).slice(0, 4).map(ref => ref.packetNumber).filter(number => Number.isInteger(number));
  return el('div', { class: 'story-event' },
    el('div', { class: 'story-event-time mono small muted' }, event.timestamp == null ? '—' : formatTime(event.timestamp)),
    el('div', { class: 'story-event-body' },
      el('div', { class: 'story-event-heading' },
        badge(TYPE_LABELS[event.type] ?? event.type, TYPE_KINDS[event.type] ?? ''),
        destination
          ? link(domainHash(analysisId, destination), destination, { class: 'mono story-destination' })
          : el('span', { class: 'muted small' }, 'unresolved external destination')
      ),
      el('div', { class: 'story-event-summary' }, event.summary),
      event.count > 1
        ? el('div', { class: 'small muted' }, `${formatCount(event.count, 'occurrence')} aggregated`)
        : null,
      el('div', { class: 'chip-row small' },
        packets.length
          ? [el('span', { class: 'muted' }, 'Evidence:'), ...packets.map(number =>
            link(evidenceHash(analysisId, number), `pkt ${number}`, { class: 'mono' }))]
          : el('span', { class: 'muted' }, 'No packet references retained'),
        (event.findingIds ?? []).map(id => link(
          analysisHash(analysisId, 'findings', { query: { finding: id } }), id, { class: 'mono' }))
      )
    )
  );
}

function episodePanel(episode, analysisId) {
  return el('section', { class: 'story-episode' },
    el('div', { class: 'story-episode-header' },
      el('h3', {}, `Episode ${episode.index} — ${episode.title}`),
      el('div', { class: 'small muted' },
        `${formatTime(episode.start)} → ${formatTime(episode.end)} · ${formatBytes((episode.bytesSent ?? 0) + (episode.bytesReceived ?? 0))} · ${formatCount(episode.eventCount, 'event')}`)
    ),
    el('div', { class: 'story-event-list' },
      ...(episode.events ?? []).map(event => eventRow(event, analysisId)))
  );
}

function hostPanel(host, analysisId) {
  return el('section', { class: 'panel story-host' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h2', { class: 'mono' }, host.host),
        el('p', { class: 'muted' }, `Source host · ${formatCount(host.episodeCount, 'episode')} · ${formatCount(host.eventCount, 'event')} · ${formatBytes((host.bytesSent ?? 0) + (host.bytesReceived ?? 0))}`)
      ),
      link(analysisHash(analysisId, 'packets', { query: { srcIp: host.host } }), 'View packets', { class: 'button secondary' })
    ),
    el('div', { class: 'chip-row' }, (host.services ?? []).map(service => badge(service, 'info'))),
    ...(host.episodes ?? []).map(episode => episodePanel(episode, analysisId)),
    el('details', { class: 'story-narrative-details' },
      el('summary', {}, 'Read as plain narrative'),
      el('pre', { class: 'story-narrative mono' }, (host.narrative ?? []).join('\n'))
    )
  );
}

export async function renderActivity(ctx) {
  const { main, api, route, announce } = ctx;
  const analysisId = route.analysisId;
  main.appendChild(loadingPanel('Reconstructing the activity storyline…'));
  const data = await api.storyline(analysisId);
  main.replaceChildren();

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Activity Storyline'),
        el('p', { class: 'muted' }, 'A deterministic, evidence-linked account of what each source host did. Destinations are DNS names only; the original addresses remain available in packet and flow evidence.')
      ),
      link(analysisHash(analysisId, 'dashboard'), 'Back to dashboard', { class: 'button secondary' })
    )
  ));

  if (!data.available) {
    main.appendChild(el('section', { class: 'panel' }, empty('No host activity was available for this capture.')));
    announce('No storyline events were extracted.');
    return () => {};
  }

  main.appendChild(notice('Source hosts are shown as IP addresses. Destinations are shown only as DNS names; unresolved destinations are labelled and never replaced with an address.', 'info'));

  const summary = data.summary ?? {};
  main.appendChild(el('section', { class: 'panel' },
    el('div', { class: 'grid summary' },
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(summary.hosts)), el('span', { class: 'label' }, 'source hosts')),
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(summary.episodes)), el('span', { class: 'label' }, 'episodes')),
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(summary.events)), el('span', { class: 'label' }, 'events')),
      el('div', { class: 'metric' }, el('span', { class: 'value' }, formatNumber(summary.unresolvedDestinations)), el('span', { class: 'label' }, 'unresolved destinations'))
    )
  ));

  const container = el('div', { class: 'story-hosts' });
  const typeFilter = el('select', {
    id: 'story-type-filter',
    'aria-label': 'Filter storyline events by type',
    onchange: event => render(event.target.value)
  }, [el('option', { value: '' }, 'All event types'),
    ...Object.entries(TYPE_LABELS).map(([value, label]) => el('option', { value }, label))]);

  const render = type => {
    container.replaceChildren();
    let shown = 0;
    for (const host of data.hosts ?? []) {
      const episodes = (host.episodes ?? []).map(episode => ({
        ...episode,
        events: (episode.events ?? []).filter(event => !type || event.type === type)
      })).filter(episode => episode.events.length);
      if (!episodes.length) continue;
      shown += episodes.reduce((sum, episode) => sum + episode.events.length, 0);
      container.appendChild(hostPanel({ ...host, episodes }, analysisId));
    }
    if (!shown) container.appendChild(empty('No storyline events match this filter.'));
  };

  main.appendChild(el('section', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('h2', {}, 'Host timelines'),
      typeFilter
    ),
    container
  ));
  render('');

  if ((data.files ?? []).length) {
    const rows = [...data.files].sort((a, b) => String(a.id).localeCompare(String(b.id))).map(file => [
      el('span', {}, file.fileName ?? '(name unavailable)'),
      el('span', { class: 'small muted' }, formatBytes(file.sizeBytes)),
      el('span', { class: 'mono small' }, file.sha256 ? `${file.sha256.slice(0, 20)}…` : (file.hashStatus ?? 'unavailable')),
      el('span', { class: 'small muted' }, file.source ?? '')
    ]);
    main.appendChild(el('section', { class: 'panel' },
      el('div', { class: 'panel-header' },
        el('div', {},
          el('h2', {}, 'File artifacts'),
          el('p', { class: 'muted' }, 'Metadata only. File content is never stored or shown; hashes are reported only for complete streams.')
        )
      ),
      el('div', { class: 'table-wrap' }, table(['File', 'Size', 'SHA-256', 'Source'], rows))
    ));
  }
  announce(`${summary.events ?? 0} storyline events across ${summary.hosts ?? 0} hosts loaded.`);
  return () => {};
}
