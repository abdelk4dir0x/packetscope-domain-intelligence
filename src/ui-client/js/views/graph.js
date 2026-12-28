import { loadingPanel, searchForm } from '../components.js';
import { badge, el, empty, link, notice, svgEl } from '../dom.js';
import { analysisHash, hashWithQuery } from '../router.js';
import { navigationHash } from '../navigation.js';
import { COLUMN, NODE_HEIGHT, NODE_WIDTH, layoutGraph } from '../graph-layout.js';

function nodeClass(node) {
  return `node ${node.type}`;
}

function edgeClass(edge) {
  if (edge.associationOnly) return 'edge association';
  if (String(edge.confidence).startsWith('Direct')) return 'edge direct';
  return 'edge strong';
}

function graphMarkers() {
  const marker = (id, kind) => svgEl('marker', {
    id, viewBox: '0 0 10 10', refX: 9, refY: 5,
    markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse'
  }, svgEl('path', { class: `arrow-head ${kind}`, d: 'M 0 0 L 10 5 L 0 10 z' }));
  return svgEl('defs', {},
    marker('arrow-direct', 'direct'),
    marker('arrow-strong', 'strong'),
    marker('arrow-association', 'association')
  );
}

export async function renderGraph(ctx) {
  const { main, api, route, announce } = ctx;
  const analysisId = route.analysisId;
  const query = new URLSearchParams(route.query);
  main.appendChild(loadingPanel('Laying out the evidence graph…'));
  const data = await api.graph(analysisId, query.toString() ? `?${query}` : '');
  main.replaceChildren();
  const base = analysisHash(analysisId, 'graph');
  const expanded = new Set(String(query.get('expand') ?? '').split(',').map(item => item.trim()).filter(Boolean));
  const layout = layoutGraph(data.nodes ?? [], data.edges ?? []);

  main.appendChild(el('header', { class: 'panel' },
    el('div', { class: 'panel-header' },
      el('div', {},
        el('h1', {}, 'Network Graph'),
        el('p', { class: 'muted' }, 'Host → domain associations proven by Direct observation or Strong correlation. DNS-derived edges require a valid TTL window and are not drawn for shared IPs. Expand a domain to reveal DNS associations to IP addresses.')
      ),
      el('div', { class: 'row' },
        link(analysisHash(analysisId, 'domains'), 'Domains', { class: 'button secondary' }),
        link(analysisHash(analysisId, 'packets'), 'Packets', { class: 'button secondary' })
      )
    ),
    notice(data.noFalseEdgeRule ?? 'Edges are only drawn when the evidence supports the association.', 'warning')
  ));

  main.appendChild(el('section', { class: 'panel' },
    searchForm(base, [
      el('div', { class: 'field' },
        el('label', { for: 'graph-confidence' }, 'Confidence'),
        el('select', { id: 'graph-confidence', name: 'confidence' },
          el('option', { value: '' }, 'All proven edges'),
          ['Direct_Observation', 'Strong_Correlation'].map(value =>
            el('option', { value, selected: query.get('confidence') === value }, value.replaceAll('_', ' ')))
        )
      ),
      el('div', { class: 'field' },
        el('label', { for: 'graph-protocol' }, 'Protocol'),
        el('input', { id: 'graph-protocol', name: 'protocol', value: query.get('protocol') ?? '', placeholder: 'TLS, HTTP, DNS…' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'graph-evidence' }, 'Evidence type'),
        el('input', { id: 'graph-evidence', name: 'evidenceType', value: query.get('evidenceType') ?? '', placeholder: 'TLS_SNI, HTTP_HOST…' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'graph-host' }, 'Internal host'),
        el('input', { id: 'graph-host', name: 'internalHost', value: query.get('internalHost') ?? '', placeholder: '10.0.0.5' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'graph-start' }, 'From (µs)'),
        el('input', { id: 'graph-start', name: 'start', type: 'number', step: '1', value: query.get('start') ?? '' })
      ),
      el('div', { class: 'field' },
        el('label', { for: 'graph-end' }, 'To (µs)'),
        el('input', { id: 'graph-end', name: 'end', type: 'number', step: '1', value: query.get('end') ?? '' })
      )
    ], {
      submitLabel: 'Apply graph filters',
      hidden: { expand: query.get('expand') },
      extra: link(base, 'Reset filters', { class: 'button secondary small' })
    })
  ));

  const controls = el('div', { class: 'graph-toolbar' },
    el('button', {
      class: 'button secondary small', type: 'button', 'aria-label': 'Zoom in graph',
      onclick: () => zoomBy(1.2)
    }, 'Zoom in'),
    el('button', {
      class: 'button secondary small', type: 'button', 'aria-label': 'Zoom out graph',
      onclick: () => zoomBy(1 / 1.2)
    }, 'Zoom out'),
    el('button', {
      class: 'button secondary small', type: 'button', 'aria-label': 'Reset graph zoom and pan',
      onclick: () => { scale = 1; translateX = 0; translateY = 0; applyTransform(); }
    }, 'Reset view'),
    el('span', { class: 'small muted', id: 'zoom-label' }, '100%'),
    expanded.size ? link(hashWithQuery(base, { ...Object.fromEntries(query), expand: null }), 'Collapse all domains', { class: 'button secondary small' }) : null
  );

  const legend = el('div', { class: 'graph-legend' },
    el('span', {}, el('span', { class: 'legend-line direct' }), 'Direct observation'),
    el('span', {}, el('span', { class: 'legend-line strong' }), 'Strong correlation (valid TTL, not shared)'),
    el('span', {}, el('span', { class: 'legend-line association' }), 'DNS association (expanded)'),
    el('span', {}, `${layout.nodes.length} nodes · ${layout.edges.length} proven edges`),
    layout.hiddenNodeCount ? el('span', {}, `${layout.hiddenNodeCount} unconnected nodes hidden`) : null
  );

  if (!layout.edges.length) {
    main.appendChild(el('section', { class: 'panel' },
      legend,
      notice('No edges meet the evidence rule. Weak or Unverified associations are intentionally not drawn; review them in the packet explorer or domain investigation page.', 'warning')
    ));
    announce('Graph has no proven edges.');
    return () => {};
  }

  const viewport = svgEl('g', { id: 'graph-viewport' });
  let scale = 1;
  let translateX = 0;
  let translateY = 0;
  const applyTransform = () => {
    viewport.setAttribute('transform', `translate(${translateX} ${translateY}) scale(${scale})`);
    const label = controls.querySelector('#zoom-label');
    if (label) label.textContent = `${Math.round(scale * 100)}%`;
  };
  const zoomBy = factor => {
    scale = Math.min(3, Math.max(0.35, scale * factor));
    applyTransform();
  };

  for (const [type, title] of [
    ['internal', 'INTERNAL HOSTS'],
    ['domain', 'DOMAINS'],
    ['ip', 'IP ADDRESSES']
  ]) {
    viewport.appendChild(svgEl('rect', {
      class: `graph-column-band ${type}`,
      x: COLUMN[type] - 22, y: 46,
      width: NODE_WIDTH + 44, height: Math.max(300, layout.height - 96), rx: 12
    }));
    viewport.appendChild(svgEl('text', {
      class: 'graph-column-title', x: COLUMN[type] + NODE_WIDTH / 2, y: 32,
      'text-anchor': 'middle'
    }, title));
  }

  for (const edge of layout.edges) {
    const shortLabel = String(edge.label ?? '')
      .replace(/Direct[_ ]Observation/giu, 'Direct')
      .replace(/Strong[_ ]Correlation/giu, 'Strong')
      .replace(/DNS[_ ]Association/giu, 'DNS')
      .replace(/[()]/gu, '')
      .replace(/TLS[_ ]SNI/giu, 'SNI')
      .replace(/HTTP[_ ]HOST/giu, 'Host')
      .replace(/DNS[_ ]A/giu, 'DNS')
      .replace(/\s+/gu, ' ')
      .trim();
    const group = svgEl('g', {
      class: 'edge-group',
      tabindex: '0',
      role: 'link',
      'aria-label': `${edge.label} from ${edge.from} to ${edge.to}`,
      onclick: event => {
        event.stopPropagation();
        const href = navigationHash(edge.navigation, analysisId);
        if (href) ctx.navigate(href);
      },
      onkeydown: event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          const href = navigationHash(edge.navigation, analysisId);
          if (href) ctx.navigate(href);
        }
      }
    },
    svgEl('title', {}, edge.label),
    svgEl('path', { class: 'edge-hit', d: edge.path }),
    svgEl('path', { class: edgeClass(edge), d: edge.path }),
    svgEl('rect', {
      class: `edge-label-bg ${edgeClass(edge).split(' ').at(-1)}`,
      x: edge.labelX - Math.max(20, shortLabel.length * 3.0),
      y: edge.labelY - 11,
      width: Math.max(40, shortLabel.length * 6.0),
      height: 15, rx: 4
    }),
    svgEl('text', {
      class: 'edge-label', x: edge.labelX, y: edge.labelY, 'text-anchor': 'middle'
    }, shortLabel)
    );
    viewport.appendChild(group);
  }

  for (const node of layout.nodes) {
    const href = navigationHash(node.navigation, analysisId);
    const nodeGroup = svgEl('g', {
      class: nodeClass(node),
      tabindex: '0',
      role: 'link',
      'aria-label': `${node.type} ${node.label}${node.expandable ? ', expandable' : ''}`,
      onclick: event => {
        if (event.target.closest?.('.expand')) return;
        if (href) ctx.navigate(href);
      },
      onkeydown: event => {
        if (event.target.closest?.('.expand')) return;
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          if (href) ctx.navigate(href);
        }
      }
    },
    svgEl('title', {}, `${node.type}: ${node.label}`),
    svgEl('rect', { x: node.x, y: node.y, width: node.width, height: NODE_HEIGHT, rx: 9 }),
    svgEl('circle', {
      class: 'node-icon', cx: node.x + 18, cy: node.y + NODE_HEIGHT / 2, r: 9
    }),
    svgEl('text', {
      class: 'node-icon-label', x: node.x + 18, y: node.y + NODE_HEIGHT / 2 + 3.5,
      'text-anchor': 'middle'
    }, node.type === 'internal' ? 'H' : node.type === 'domain' ? 'D' : 'IP'),
    svgEl('text', {
      class: 'node-label', x: node.x + 34, y: node.y + NODE_HEIGHT / 2 + 4
    }, node.label.length > 28 ? `${node.label.slice(0, 27)}…` : node.label)
    );
    if (node.type === 'domain' && node.expandable) {
      const next = new Set(expanded);
      if (next.has(node.domain?.canonical)) next.delete(node.domain?.canonical);
      else next.add(node.domain?.canonical);
      const targetHash = hashWithQuery(base, { ...Object.fromEntries(query), expand: [...next].sort().join(',') || null });
      const expand = svgEl('g', {
        class: 'expand',
        tabindex: '0',
        role: 'button',
        'aria-label': node.expanded ? `Collapse ${node.label}` : `Expand ${node.label}`,
        onclick: event => {
          event.stopPropagation();
          ctx.navigate(targetHash);
        },
        onkeydown: event => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            event.stopPropagation();
            ctx.navigate(targetHash);
          }
        }
      },
      svgEl('circle', { cx: node.x + node.width - 16, cy: node.y + node.height / 2, r: 9 }),
      svgEl('text', { x: node.x + node.width - 16, y: node.y + node.height / 2 + 4, 'text-anchor': 'middle' }, node.expanded ? '−' : '+')
      );
      nodeGroup.appendChild(expand);
    }
    viewport.appendChild(nodeGroup);
  }

  const svg = svgEl('svg', {
    class: 'graph-canvas',
    viewBox: `0 0 ${layout.width} ${layout.height}`,
    width: '100%',
    height: layout.height,
    role: 'img',
    'aria-label': 'Interactive host, domain and IP evidence graph'
  }, graphMarkers(), viewport);

  let dragging = false;
  let pointerX = 0;
  let pointerY = 0;
  svg.addEventListener('pointerdown', event => {
    if (event.target.closest?.('.node,.edge-group')) return;
    dragging = true;
    pointerX = event.clientX;
    pointerY = event.clientY;
    svg.setPointerCapture?.(event.pointerId);
  });
  svg.addEventListener('pointermove', event => {
    if (!dragging) return;
    translateX += event.clientX - pointerX;
    translateY += event.clientY - pointerY;
    pointerX = event.clientX;
    pointerY = event.clientY;
    applyTransform();
  });
  const stopDrag = event => {
    dragging = false;
    try { svg.releasePointerCapture?.(event.pointerId); } catch { /* ignore */ }
  };
  svg.addEventListener('pointerup', stopDrag);
  svg.addEventListener('pointercancel', stopDrag);
  svg.addEventListener('wheel', event => {
    event.preventDefault();
    scale = Math.min(3, Math.max(0.35, scale * (event.deltaY < 0 ? 1.12 : 1 / 1.12)));
    applyTransform();
  }, { passive: false });

  main.appendChild(el('section', { class: 'panel' },
    el('div', { class: 'panel-header' }, controls, legend),
    el('div', { class: 'graph-layout' }, svg),
    el('p', { class: 'small muted' }, 'Click any node or edge to open its filtered packets. Drag the background to pan, use the mouse wheel or buttons to zoom. The graph is rendered with local SVG; no external library or network resource is used.')
  ));
  applyTransform();
  announce(`Graph loaded with ${layout.nodes.length} nodes and ${layout.edges.length} edges.`);
  return () => {};
}
