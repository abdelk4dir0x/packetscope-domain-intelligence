import { pollAnalysis, uploadCapture } from '../api.js';
import {
  badge, button, el, empty, link, notice, replace, table
} from '../dom.js';
import { analysisHash } from '../router.js';
import { formatBytes, formatCount, formatNumber, formatTime } from '../format.js';
import { statusBadge } from '../components.js';

function parseErrorsList(errors = []) {
  if (!errors.length) return null;
  return el('div', { class: 'stack' },
    el('h3', {}, `Parse errors (${errors.length})`),
    el('ul', { class: 'error-list' },
      errors.map(error => el('li', {},
        el('strong', {}, error.component ? `${error.component}: ` : ''),
        error.reason ?? 'unknown parse error',
        error.packetNumber != null ? el('span', { class: 'muted' }, ` · packet ${error.packetNumber}`) : null,
        error.byteOffset != null ? el('span', { class: 'muted' }, ` · byte ${error.byteOffset}`) : null
      ))
    )
  );
}

function progressStats(progress) {
  const extra = progress?.extra ?? {};
  const parts = [];
  if (extra.dnsObservations != null) parts.push(`${formatNumber(extra.dnsObservations)} DNS observations`);
  if (extra.domainRecords != null) parts.push(`${formatNumber(extra.domainRecords)} domain records`);
  if (extra.flows != null) parts.push(`${formatNumber(extra.flows)} flows`);
  if (extra.findings != null) parts.push(`${formatNumber(extra.findings)} findings`);
  if (extra.errors != null) parts.push(`${formatNumber(extra.errors)} errors`);
  return parts;
}

function analysisSummary(analysis) {
  const summary = analysis.summary;
  if (!summary) return empty('No summary is available yet.');
  return el('div', { class: 'stats-inline' },
    el('span', {}, `${formatCount(summary.packetCount, 'packet')}`),
    el('span', {}, `${formatCount(summary.dnsObservations, 'DNS observation')}`),
    el('span', {}, `${formatCount(summary.domainRecords, 'domain record')}`),
    el('span', {}, `${formatCount(summary.flows, 'flow')}`),
    el('span', {}, `${formatCount(summary.findings, 'finding')}`),
    el('span', {}, `${formatCount(summary.errorCount, 'parse error')}`)
  );
}

export async function renderImport(ctx) {
  const { main, api, state, announce } = ctx;
  let disposed = false;
  let uploadController = null;
  let pollController = null;
  let watchedId = null;

  const uploadStatus = el('div', { class: 'stack', 'aria-live': 'polite' });
  const recentContainer = el('div', {});

  const fileInput = el('input', {
    id: 'capture-file', name: 'capture', type: 'file',
    accept: '.pcap,.pcapng,application/vnd.tcpdump.pcap',
    'aria-describedby': 'capture-help'
  });
  const dropZone = el('div', { class: 'upload-zone', id: 'upload-zone' },
    el('p', {}, el('strong', {}, 'Drop a .pcap or .pcapng capture here')),
    el('p', { class: 'muted', id: 'capture-help' }, 'The file is streamed to a temporary local file, analyzed on this machine, and deleted when the analysis completes. Nothing leaves this computer.'),
    fileInput,
    el('p', { class: 'small muted' }, `Upload limit: ${formatBytes(state.bootstrap?.limits?.maxUploadBytes ?? 1024 * 1024 * 1024)}.`)
  );

  function setUploadError(error) {
    replace(uploadStatus,
      notice(error?.message ?? String(error), 'danger'),
      error?.code ? el('p', { class: 'small muted' }, `Error code: ${error.code}`) : null
    );
    announce(`Import failed: ${error?.message ?? error}`);
  }

  function showUploadProgress(file, onCancel) {
    const bar = el('progress', { max: 100, value: 0, 'aria-label': 'Upload progress' });
    const label = el('p', { class: 'small' }, `Uploading ${file.name}…`);
    const cancel = button('Cancel upload', { class: 'button secondary small danger', onclick: () => onCancel() });
    replace(uploadStatus,
      el('section', { class: 'panel' },
        el('h2', {}, `Importing ${file.name}`),
        el('div', { class: 'progress-track' }, label, bar),
        el('div', { class: 'form-actions mt' }, cancel)
      )
    );
    return ({ loaded, total, fraction }) => {
      if (disposed) return;
      bar.value = Math.round(fraction * 100);
      label.textContent = `Uploading ${file.name}: ${formatBytes(loaded)} of ${formatBytes(total)} (${bar.value}%)`;
    };
  }

  function showAnalysisProgress(analysis) {
    if (disposed) return;
    const progress = analysis.progress ?? {};
    const stats = progressStats(progress);
    const bar = el('progress', { max: 100, value: progress.percent ?? 0, 'aria-label': 'Analysis progress' });
    const cancel = analysis.status === 'running'
      ? button('Cancel analysis', {
        class: 'button secondary danger',
        onclick: async () => {
          pollController?.abort();
          try {
            await api.cancelAnalysis(analysis.id);
            announce('Analysis cancelled.');
            await refreshRecent();
            replace(uploadStatus, notice('Analysis cancelled. The temporary upload was removed.', 'warning'));
          } catch (error) {
            setUploadError(error);
          }
        }
      })
      : null;
    replace(uploadStatus,
      el('section', { class: 'panel', 'aria-busy': analysis.status === 'running' ? 'true' : undefined },
        el('div', { class: 'panel-header' },
          el('h2', {}, analysis.filename),
          statusBadge(analysis.status)
        ),
        el('div', { class: 'progress-track' },
          el('p', {}, progress.text ?? 'Waiting for the analysis worker…'),
          bar
        ),
        stats.length ? el('div', { class: 'stats-inline mt' }, stats.map(item => el('span', {}, item))) : null,
        analysis.status === 'running'
          ? el('p', { class: 'small muted' }, 'The capture is analyzed by a background worker. The page stays responsive and can be closed; the analysis remains in this session.')
          : null,
        analysis.status === 'complete'
          ? el('div', { class: 'stack mt' },
            notice('Analysis complete. The temporary capture file has been deleted.', 'success'),
            analysisSummary(analysis),
            el('div', { class: 'form-actions' },
              link(analysisHash(analysis.id, 'dashboard'), 'Open dashboard', { class: 'button' }),
              link(analysisHash(analysis.id, 'packets'), 'Open packet explorer', { class: 'button secondary' })
            )
          )
          : null,
        analysis.status === 'failed'
          ? el('div', { class: 'stack mt' },
            notice(analysis.error?.message ?? 'The analysis failed.', 'danger'),
            parseErrorsList(analysis.errors ?? [])
          )
          : null,
        cancel ? el('div', { class: 'form-actions mt' }, cancel) : null
      )
    );
  }

  async function watchAnalysis(id) {
    if (disposed) return;
    watchedId = id;
    pollController?.abort();
    pollController = new AbortController();
    replace(uploadStatus, el('section', { class: 'panel', 'aria-busy': 'true' }, el('p', { class: 'muted' }, 'Attaching to analysis…')));
    try {
      const final = await pollAnalysis(api, id, {
        signal: pollController.signal,
        onUpdate: analysis => {
          if (watchedId === id) showAnalysisProgress(analysis);
        }
      });
      if (disposed) return;
      showAnalysisProgress(final);
      announce(`Analysis ${final.status}.`);
      await ctx.refreshBootstrap();
      await refreshRecent();
    } catch (error) {
      if (error?.name === 'AbortError') return;
      setUploadError(error);
    }
  }

  async function beginUpload(file) {
    uploadController?.abort();
    pollController?.abort();
    uploadController = new AbortController();
    if (!file) return;
    if (!/\.(pcap|pcapng)$/iu.test(file.name)) {
      setUploadError(new Error('Choose a capture with a .pcap or .pcapng extension.'));
      return;
    }
    const max = state.bootstrap?.limits?.maxUploadBytes;
    if (max && file.size > max) {
      setUploadError(new Error(`This capture is larger than the ${formatBytes(max)} upload limit.`));
      return;
    }
    announce(`Uploading ${file.name}.`);
    const updateProgress = showUploadProgress(file, () => {
      uploadController?.abort();
      replace(uploadStatus, notice('Upload cancelled. No temporary file was kept.', 'warning'));
      announce('Upload cancelled.');
    });
    try {
      const analysis = await uploadCapture(file, {
        token: api.token,
        signal: uploadController.signal,
        onProgress: updateProgress
      });
      if (disposed) return;
      announce('Upload complete. Analysis started.');
      await ctx.refreshBootstrap();
      await refreshRecent();
      await watchAnalysis(analysis.id);
    } catch (error) {
      if (error?.name === 'AbortError') return;
      setUploadError(error);
      await refreshRecent();
    }
  }

  fileInput.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (file) beginUpload(file);
    fileInput.value = '';
  });
  for (const [name, handler] of [
    ['dragenter', event => { event.preventDefault(); dropZone.classList.add('dragging'); }],
    ['dragover', event => { event.preventDefault(); dropZone.classList.add('dragging'); }],
    ['dragleave', event => { event.preventDefault(); dropZone.classList.remove('dragging'); }],
    ['drop', event => {
      event.preventDefault();
      dropZone.classList.remove('dragging');
      const file = event.dataTransfer?.files?.[0];
      if (file) beginUpload(file);
    }]
  ]) dropZone.addEventListener(name, handler);

  async function refreshRecent() {
    if (disposed) return;
    let analyses;
    try {
      const payload = await api.analyses();
      analyses = payload.analyses ?? [];
      state.analyses = analyses;
      ctx.updateNav?.();
    } catch (error) {
      replace(recentContainer, notice(`Recent analyses could not be loaded: ${error.message}`, 'danger'));
      return;
    }
    if (!analyses.length) {
      replace(recentContainer, empty('No analyses yet in this session. Import a capture to begin.'));
      return;
    }
    const rows = analyses.map(analysis => {
      const actions = [];
      if (analysis.status === 'complete') {
        actions.push(link(analysisHash(analysis.id, 'dashboard'), 'Open dashboard', { class: 'button small' }));
        actions.push(link(analysisHash(analysis.id, 'packets'), 'Packets', { class: 'button secondary small' }));
      } else if (analysis.status === 'running') {
        actions.push(button('Show progress', {
          class: 'button small',
          onclick: () => watchAnalysis(analysis.id)
        }));
      } else {
        actions.push(button('Show details', {
          class: 'button secondary small',
          onclick: () => showAnalysisProgress(analysis)
        }));
      }
      actions.push(button('Remove', {
        class: 'button secondary small danger',
        onclick: async () => {
          if (!window.confirm(`Remove ${analysis.filename} from this session?`)) return;
          try {
            await api.deleteAnalysis(analysis.id);
            announce('Analysis removed from this session.');
            await ctx.refreshBootstrap();
            await refreshRecent();
          } catch (error) {
            setUploadError(error);
          }
        }
      }));
      const facts = analysis.summary
        ? `${formatCount(analysis.summary.packetCount, 'packet')} · ${formatCount(analysis.summary.domainRecords, 'domain record')} · ${formatCount(analysis.summary.findings, 'finding')}`
        : analysis.progress?.text ?? '—';
      return [
        el('div', {},
          el('strong', { class: 'break' }, analysis.filename),
          el('div', { class: 'small muted' }, `Started ${formatTime(analysis.createdAt * 1000)}`)
        ),
        statusBadge(analysis.status),
        el('div', { class: 'small' }, facts),
        el('div', { class: 'row' }, actions)
      ];
    });
    replace(recentContainer,
      table(['Capture', 'Status', 'Results', 'Actions'], rows)
    );
  }

  main.appendChild(el('header', { class: 'panel' },
    el('h1', {}, 'Import a capture'),
    el('p', { class: 'muted' }, 'Analyze a PCAP or PCAPNG capture locally. Packet Dossier never sends capture data off this machine.'),
    notice('All detection outputs are indicators for analyst review, not confirmed verdicts. The local server binds to 127.0.0.1 only and makes no outbound calls.', 'warning')
  ));
  main.appendChild(el('section', { class: 'panel hero-panel' },
    el('div', {},
      el('h2', {}, 'Build a defensible packet dossier'),
      el('p', {}, 'Every association is backed by DNS, TLS, QUIC or HTTP evidence. Findings are indicators for review, never verdicts, and completed sessions stay immutable.'),
      el('div', { class: 'row' },
        badge('Local-only', 'success'),
        badge('No dependencies', 'info'),
        badge('Evidence-backed', 'direct')
      )
    ),
    el('img', {
      class: 'hero-logo',
      src: '/assets/packet-dossier-logo-peeking.png',
      alt: 'Packet Dossier peeking packet logo'
    })
  ));
  main.appendChild(el('section', { class: 'panel' }, dropZone));
  main.appendChild(uploadStatus);
  main.appendChild(el('section', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('h2', {}, 'Recent analyses'),
      el('p', { class: 'small muted' }, 'Kept in memory for this session only.')
    ),
    recentContainer
  ));
  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'What the analyzer reports'),
    el('div', { class: 'grid three' },
      el('div', {}, el('h3', {}, 'Domains'), el('p', { class: 'small' }, 'DNS answers, CNAME chains, TLS SNI, QUIC SNI and HTTP Host evidence, each with a confidence class.')),
      el('div', {}, el('h3', {}, 'Unknown domains'), el('p', { class: 'small' }, 'Unknown means no evidence was sufficient. The explicit reason is always shown, never guessed.')),
      el('div', {}, el('h3', {}, 'Indicators'), el('p', { class: 'small' }, 'Findings describe what was observed, why it may matter, and what to check next. They are never verdicts.'))
    )
  ));

  await refreshRecent();

  return () => {
    disposed = true;
    uploadController?.abort();
    pollController?.abort();
  };
}
