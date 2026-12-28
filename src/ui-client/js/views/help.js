import { el, link } from '../dom.js';
import { analysisHash } from '../router.js';

export async function renderHelp(ctx) {
  const { main, route, state } = ctx;
  const analysisId = route.analysisId ?? state.activeAnalysisId;
  main.replaceChildren();
  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Glossary and help'),
        el('p', { class: 'muted' }, 'Short definitions for terms used across Packet Dossier. Hover or focus a dotted term in the interface to read the same definition.')
      ),
      analysisId ? link(analysisHash(analysisId, 'dashboard'), 'Back to dashboard', { class: 'button secondary' }) : link('#/import', 'Import a capture', { class: 'button' })
    )
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Glossary'),
    el('div', { class: 'glossary' },
      Object.entries(state.bootstrap?.glossary ?? {}).map(([term, definition]) =>
        el('div', {}, el('strong', {}, term), el('p', { class: 'small' }, definition)))
    )
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'How confidence works'),
    el('ul', {},
      el('li', {}, el('strong', {}, 'Direct observation: '), 'the name came from the identical flow (TLS SNI, QUIC SNI or HTTP Host) or from DNS evidence tied to the flow.'),
      el('li', {}, el('strong', {}, 'Strong correlation: '), 'DNS evidence supports the association inside a valid TTL window and the IP is not shared by multiple domains.'),
      el('li', {}, el('strong', {}, 'Weak correlation: '), 'timing or TTL evidence is insufficient. It is shown but never promoted.'),
      el('li', {}, el('strong', {}, 'Unverified: '), 'no sufficient evidence. The reason is always shown. Packet Dossier does not guess.')
    )
  ));

  main.appendChild(el('section', { class: 'panel' },
    el('h2', {}, 'Keyboard and accessibility'),
    el('ul', {},
      el('li', {}, 'Every navigation control, table row link, graph node and graph edge is reachable by keyboard.'),
      el('li', {}, 'Activate links and clickable rows with Enter; use Space on graph nodes and buttons.'),
      el('li', {}, 'Status changes are announced through a polite live region.'),
      el('li', {}, 'Confidence and severity are written as text, not conveyed by color alone.'),
      el('li', {}, 'Use the Dark theme toggle in the header; the preference is stored locally in this browser.')
    )
  ));

  return () => {};
}
