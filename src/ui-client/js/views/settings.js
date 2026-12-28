import { loadingPanel, section } from '../components.js';
import { badge, button, checkbox, el, link, notice } from '../dom.js';
import { analysisHash } from '../router.js';

const ARRAY_FIELDS = Object.freeze([
  ['internalCIDR', 'Internal_Host CIDRs', 'One CIDR per line, for example 10.0.0.0/8 or 2001:db8::/32.'],
  ['knownDohResolvers', 'Known DoH resolver IP addresses', 'One IP literal per line.'],
  ['knownDohEndpoints', 'Known DoH endpoints', 'One hostname per line.'],
  ['allowlist', 'Detection allowlist domains', 'One domain per line. Allowlisted domains are not flagged by domain-based rules.'],
  ['popularDomains', 'Popular domains', 'One domain per line. Used by DGA and lookalike comparisons.'],
  ['hashAddressDomains', 'Hash-address domains', 'One domain per line. Domains whose labels encode hashes.'],
  ['lookalikeTargets', 'Lookalike target domains', 'One domain per line.'],
  ['blocklist', 'Optional blocklist', 'One domain or IP per line; wildcard entries may start with *.'],
  ['suppressions', 'False-positive suppressions', 'One entry per line: ruleId|host|domain|ip. Empty fields are wildcards. Applied only to future analyses.'],
  ['fileHashBlocklist', 'Known-bad SHA-256 file hashes', 'One 64-character hex digest per line. Matching is metadata-only; file content is never stored.']
]);

const THRESHOLDS = Object.freeze([
  ['dgaLength', 'DGA minimum name length', 4, 100, 1],
  ['dgaNgramThreshold', 'DGA n-gram threshold', 0, 1, 0.01],
  ['dgaConsonantVowelRatio', 'DGA consonant/vowel ratio', 0.5, 20, 0.1],
  ['dgaDistinctRatio', 'DGA distinct-character ratio', 0, 1, 0.01],
  ['dgaNumericRatio', 'DGA numeric ratio', 0, 1, 0.01],
  ['dgaMinimumIndicators', 'DGA minimum indicators', 1, 6, 1],
  ['dgaUnresolvedMinimumIndicators', 'DGA minimum indicators when unresolved', 1, 6, 1],
  ['dgaUnresolvedMinimumLength', 'DGA unresolved minimum label length', 4, 100, 1],
  ['tunnelNameLength', 'Tunnel minimum name length', 8, 253, 1],
  ['tunnelDistinctSubdomains', 'Tunnel distinct subdomains', 2, 100000, 1],
  ['tunnelMinimumQueries', 'Tunnel minimum queries', 2, 100000, 1],
  ['tunnelWindowUs', 'Tunnel window (µs)', 1000000, 1e15, 1000000],
  ['nxdomainThreshold', 'NXDOMAIN threshold', 2, 100000, 1],
  ['nxdomainWindowUs', 'NXDOMAIN window (µs)', 1000000, 1e15, 1000000],
  ['beaconMinimum', 'Beacon minimum observations', 2, 100000, 1],
  ['beaconCv', 'Beacon coefficient-of-variation ceiling', 0, 10, 0.01],
  ['beaconRegularity', 'Beacon minimum regularity share', 0, 1, 0.01],
  ['beaconTolerance', 'Beacon interval tolerance', 0, 1, 0.01],
  ['beaconSpanUs', 'Beacon minimum span (µs)', 1000000, 1e15, 1000000],
  ['rareThreshold', 'Rare-domain connection threshold', 1, 10000, 1],
  ['lookalikeMaxDistance', 'Lookalike maximum edit distance', 0, 3, 1]
]);

function arrayTextarea(name, label, help, values) {
  const id = `settings-${name}`;
  return el('div', { class: 'field' },
    el('label', { for: id }, label),
    el('textarea', { id, name, spellcheck: 'false' }, (values ?? []).join('\n')),
    el('span', { class: 'small muted' }, help)
  );
}

function parseList(text) {
  return String(text ?? '').split(/\r?\n/gu).map(item => item.trim()).filter(item => item && !item.startsWith('#'));
}

function parseListFile(text) {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) return parsed.map(String);
    for (const key of ['domains', 'entries', 'blocklist', 'baseline', 'items']) {
      if (Array.isArray(parsed[key])) return parsed[key].map(String);
    }
    throw new Error('the JSON file does not contain a domain array');
  }
  return parseList(trimmed);
}

function fileLoader(input, textarea, status) {
  input.addEventListener('change', async () => {
    const file = input.files?.[0];
    if (!file) return;
    try {
      const values = parseListFile(await file.text());
      textarea.value = values.join('\n');
      status.textContent = `Loaded ${values.length} entries from ${file.name}. Save settings to apply them to future analyses.`;
    } catch (error) {
      status.textContent = `Could not read ${file.name}: ${error.message}`;
    }
    input.value = '';
  });
}

function settingsForm(settings, api, ctx) {
  const form = el('form', { class: 'stack' });
  form.appendChild(el('div', { class: 'grid two' },
    ARRAY_FIELDS.map(([name, label, help]) => arrayTextarea(name, label, help, settings[name]))
  ));

  const blocklistInput = el('input', { type: 'file', accept: '.txt,.list,.json', 'aria-label': 'Load optional blocklist file' });
  const blocklistStatus = el('p', { class: 'small muted' });
  const blocklistArea = form.querySelector('#settings-blocklist');
  fileLoader(blocklistInput, blocklistArea, blocklistStatus);

  const baselineArea = arrayTextarea('baseline', 'Optional baseline domains', 'Domains known to be expected in this environment. Newly seen domains exclude this baseline.', settings.baseline ?? []);
  const baselineInput = el('input', { type: 'file', accept: '.txt,.json', 'aria-label': 'Load baseline file' });
  const baselineStatus = el('p', { class: 'small muted' });
  fileLoader(baselineInput, baselineArea.querySelector('textarea'), baselineStatus);

  const baselineName = el('input', {
    id: 'settings-baselineName', name: 'baselineName', value: settings.baselineName ?? '',
    maxlength: '200', placeholder: 'Baseline name shown in reports'
  });

  const thresholdFields = THRESHOLDS.map(([name, label, min, max, step]) => el('div', { class: 'field' },
    el('label', { for: `threshold-${name}` }, label),
    el('input', {
      id: `threshold-${name}`, name: `threshold:${name}`, type: 'number',
      min: String(min), max: String(max), step: String(step),
      value: settings.thresholds?.[name] ?? ''
    })
  ));

  form.appendChild(el('div', { class: 'settings-section' },
    el('h2', {}, 'Optional blocklist and baseline import'),
    el('p', { class: 'small muted' }, 'Files stay on this machine. A plain text file uses one entry per line; a JSON file may be an array or an object with a domains array.'),
    el('div', { class: 'fields' },
      el('div', { class: 'field' }, el('label', {}, 'Blocklist file'), blocklistInput, blocklistStatus),
      el('div', { class: 'field' }, el('label', {}, 'Baseline file'), baselineInput, baselineStatus)
    ),
    baselineArea,
    el('div', { class: 'field' },
      el('label', { for: 'settings-baselineName' }, 'Baseline name'),
      baselineName
    )
  ));

  form.appendChild(el('div', { class: 'settings-section' },
    el('h2', {}, 'Activity storyline'),
    el('p', { class: 'small muted' }, 'The storyline is deterministic and evidence-linked. Destinations are DNS names only; message excerpts are short and disabled by default.'),
    el('div', { class: 'fields' },
      el('div', { class: 'field' },
        checkbox('Generate an activity storyline', settings.storyline?.enabled !== false, {
          id: 'storyline-enabled', name: 'storyline:enabled', value: 'true'
        })),
      el('div', { class: 'field' },
        checkbox('Include short message excerpts (redacted, maximum 80 characters)', settings.storyline?.messageExcerpts === true, {
          id: 'storyline-excerpts', name: 'storyline:messageExcerpts', value: 'true'
        })),
      el('div', { class: 'field' },
        el('label', { for: 'storyline-idleGapMs' }, 'Idle gap between episodes (ms)'),
        el('input', {
          id: 'storyline-idleGapMs', name: 'storyline:idleGapMs', type: 'number',
          min: '1000', max: '86400000', step: '1000', value: settings.storyline?.idleGapMs ?? 300000
        })),
      el('div', { class: 'field' },
        el('label', { for: 'storyline-maxEventsPerHost' }, 'Maximum events per host'),
        el('input', {
          id: 'storyline-maxEventsPerHost', name: 'storyline:maxEventsPerHost', type: 'number',
          min: '10', max: '10000', step: '10', value: settings.storyline?.maxEventsPerHost ?? 400
        }))
    )
  ));

  form.appendChild(el('div', { class: 'settings-section' },
    el('h2', {}, 'TLS decryption (optional)'),
    el('p', { class: 'small muted' }, 'An NSS key log enables offline decryption for future analyses. Keys are never copied into reports or exports.'),
    el('div', { class: 'field' },
      el('label', { for: 'settings-keyLogFilePath' }, 'Local NSS key-log path'),
      el('input', {
        id: 'settings-keyLogFilePath', name: 'keyLogFilePath',
        value: settings.keyLogFilePath ?? '', maxlength: '1024',
        placeholder: '/path/to/nss-keylog.txt'
      })
    )
  ));

  form.appendChild(el('div', { class: 'settings-section' },
    el('h2', {}, 'Detection thresholds'),
    el('p', { class: 'small muted' }, 'Thresholds apply to future analyses only. Completed analyses keep the settings they started with.'),
    el('div', { class: 'fields' }, thresholdFields)
  ));

  form.appendChild(el('div', { class: 'form-actions' },
    button('Save settings for future analyses', { type: 'submit' }),
    button('Reset form', {
      class: 'button secondary',
      onclick: event => {
        event.preventDefault();
        ctx.reload();
      }
    })
  ));

  form.addEventListener('submit', async event => {
    event.preventDefault();
    const data = new FormData(form);
    const next = {};
    for (const [name, label, help] of ARRAY_FIELDS) {
      next[name] = parseList(data.get(name));
    }
    next.baseline = parseList(data.get('baseline'));
    next.baselineName = String(data.get('baselineName') ?? '').trim() || null;
    next.keyLogFilePath = String(data.get('keyLogFilePath') ?? '').trim() || null;
    next.storyline = {
      enabled: data.has('storyline:enabled'),
      messageExcerpts: data.has('storyline:messageExcerpts'),
      idleGapMs: Number(data.get('storyline:idleGapMs')),
      maxEventsPerHost: Number(data.get('storyline:maxEventsPerHost'))
    };
    next.thresholds = {};
    for (const [name] of THRESHOLDS) {
      const raw = data.get(`threshold:${name}`);
      next.thresholds[name] = raw === '' ? undefined : Number(raw);
      if (next.thresholds[name] === undefined) delete next.thresholds[name];
    }
    try {
      const payload = await api.updateSettings(next);
      ctx.state.bootstrap.settings = payload.settings;
      ctx.announce('Settings saved for future analyses.');
      await ctx.refreshBootstrap();
      // Re-render from the server's normalized values so the form visibly
      // reflects what was actually saved.
      ctx.state.settingsSaved = true;
      ctx.reload();
    } catch (error) {
      ctx.setInlineMessage(error.message, 'danger');
    }
  });
  return form;
}

export async function renderSettings(ctx) {
  const { main, api, route, state } = ctx;
  main.appendChild(loadingPanel('Loading settings…'));
  const [settings, session] = await Promise.all([
    api.settings(),
    route.analysisId ? api.sessionSettings(route.analysisId).catch(() => null) : Promise.resolve(null)
  ]);
  main.replaceChildren();
  const message = el('div', {});

  if (state.settingsSaved) {
    main.appendChild(notice('Settings saved for future analyses. Existing analyses are unchanged.', 'success'));
    state.settingsSaved = false;
  }

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Settings'),
        el('p', { class: 'muted' }, 'These are defaults for future analyses. They never change a completed analysis or its findings.'),
        session ? link(analysisHash(route.analysisId, 'dashboard'), 'Back to analysis dashboard', { class: 'button secondary small' }) : null
      ),
      badge('Future imports only', 'warning')
    ),
    notice('Changing Internal_Host CIDRs, thresholds, DoH resolvers or blocklists cannot alter an existing session. Re-import the capture to apply new settings.', 'warning'),
    message
  ));

  if (session?.current) {
    main.appendChild(el('section', { class: 'panel' },
      el('h2', {}, 'This analysis used'),
      el('p', { class: 'small muted' }, session.notice ?? 'Analysis results are immutable.'),
      el('ul', { class: 'mono-list' },
        el('li', {}, `Internal CIDRs: ${(session.current.internalCIDR ?? []).join(', ') || 'none'}`),
        el('li', {}, `Known DoH resolvers: ${(session.current.knownDohResolvers ?? []).join(', ') || 'none'}`),
        el('li', {}, `Known DoH endpoints: ${(session.current.knownDohEndpoints ?? []).join(', ') || 'none'}`),
        el('li', {}, `Baseline: ${session.current.baselineName ?? 'none'}`),
        el('li', {}, `Blocklist entries: ${session.current.blocklistCount ?? 0}`)
      )
    ));
  }

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Configuration'),
    settingsForm(settings, api, ctx)
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Glossary'),
    el('div', { class: 'glossary' },
      Object.entries(state.bootstrap?.glossary ?? {}).map(([term, definition]) =>
        el('div', {}, el('strong', {}, term), el('p', { class: 'small' }, definition)))
    )
  ));

  ctx.setInlineMessage = (text, kind = 'success') => {
    message.replaceChildren(notice(text, kind));
  };
  return () => {};
}
