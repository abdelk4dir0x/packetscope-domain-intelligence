import { createApi, readToken } from './api.js';
import { announce, clear, el, link, notice, setTitle } from './dom.js';
import { analysisHash, parseRoute, routeTitle } from './router.js';
import { errorPanel } from './components.js';
import { renderImport } from './views/import.js';
import { renderDashboard } from './views/dashboard.js';
import { renderPackets } from './views/packets.js';
import { renderDomainsIndex } from './views/domains.js';
import { renderInvestigation } from './views/investigation.js';
import { renderHosts } from './views/hosts.js';
import { renderActivity } from './views/activity.js';
import { renderGraph } from './views/graph.js';
import { renderFindings } from './views/findings.js';
import { renderExport } from './views/export.js';
import { renderSettings } from './views/settings.js';
import { renderHelp } from './views/help.js';

const THEME_KEY = 'packetscope.theme';

const state = {
  token: readToken(),
  api: null,
  bootstrap: { analyses: [], settings: null, glossary: {}, limits: {} },
  analyses: [],
  activeAnalysisId: null,
  cleanup: null,
  viewApi: null,
  route: null,
  scrollPositions: new Map()
};

function safeStorageGet(key) {
  try { return window.localStorage.getItem(key); } catch { return null; }
}
function safeStorageSet(key, value) {
  try { window.localStorage.setItem(key, value); } catch { /* storage may be disabled */ }
}

function preferredTheme() {
  const stored = safeStorageGet(THEME_KEY);
  if (stored === 'light' || stored === 'dark') return stored;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function applyTheme(theme, announceChange = false) {
  const value = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.theme = value;
  safeStorageSet(THEME_KEY, value);
  const toggle = document.getElementById('theme-toggle');
  if (toggle) {
    toggle.textContent = value === 'dark' ? 'Light theme' : 'Dark theme';
    toggle.setAttribute('aria-pressed', value === 'dark' ? 'true' : 'false');
  }
  if (announceChange) announce(`${value === 'dark' ? 'Dark' : 'Light'} theme enabled.`);
}

function chooseActiveAnalysis() {
  if (state.route?.analysisId) {
    state.activeAnalysisId = state.route.analysisId;
    return;
  }
  if (state.activeAnalysisId && state.analyses.some(item => item.id === state.activeAnalysisId)) return;
  const complete = state.analyses.find(item => item.status === 'complete');
  state.activeAnalysisId = complete?.id ?? null;
}

const NAV_ITEMS = Object.freeze([
  { key: 'import', label: 'Import', screen: null },
  { key: 'dashboard', label: 'Dashboard', screen: 'dashboard' },
  { key: 'packets', label: 'Packets', screen: 'packets' },
  { key: 'domains', label: 'Domains', screen: 'domains' },
  { key: 'hosts', label: 'Hosts', screen: 'hosts' },
  { key: 'activity', label: 'Activity', screen: 'activity' },
  { key: 'graph', label: 'Graph', screen: 'graph' },
  { key: 'findings', label: 'Findings', screen: 'findings' },
  { key: 'export', label: 'Export', screen: 'export' },
  { key: 'settings', label: 'Settings', screen: 'settings' },
  { key: 'help', label: 'Help', screen: null }
]);

function updateNav() {
  const nav = document.getElementById('primary-nav');
  if (!nav) return;
  clear(nav);
  const route = state.route ?? parseRoute(window.location.hash);
  const active = state.activeAnalysisId;
  for (const item of NAV_ITEMS) {
    let href;
    if (item.key === 'import') href = '#/import';
    else if (item.key === 'help') href = '#/help';
    else if (item.key === 'settings') href = active ? analysisHash(active, 'settings') : '#/settings';
    else if (!active) continue;
    else href = analysisHash(active, item.screen);
    const current = item.key === route.name || (item.key === 'domains' && route.name === 'investigation');
    nav.appendChild(link(href, item.label, {
      class: 'nav-link',
      'aria-current': current ? 'page' : undefined
    }));
  }
}

function setError(error) {
  const main = document.getElementById('app');
  if (!main) return;
  const existing = main.querySelector('[data-transient-error]');
  existing?.remove();
  const panel = el('div', { 'data-transient-error': 'true' }, errorPanel(error));
  main.prepend(panel);
  panel.scrollIntoView({ block: 'nearest' });
  announce(`Action failed: ${error?.message ?? error}`);
}

let routeGeneration = 0;

const screenKey = route => `${route?.analysisId ?? '-'}|${route?.name ?? 'import'}`;

async function renderRoute({ focus = true } = {}) {
  const generation = ++routeGeneration;
  const main = document.getElementById('app');
  if (!main) return;
  const previousRoute = state.route;
  if (previousRoute) state.scrollPositions.set(screenKey(previousRoute), window.scrollY);

  const route = parseRoute(window.location.hash);
  const sameScreen = previousRoute && screenKey(previousRoute) === screenKey(route);
  // Only detail-only changes (opening a packet, selecting a finding) may be
  // patched in place. Filters, sorting and pagination must re-render the view.
  const sameContent = sameScreen
    && typeof state.viewApi?.update === 'function'
    && typeof state.viewApi?.contentKey === 'function'
    && state.viewApi.contentKey(previousRoute) === state.viewApi.contentKey(route);
  if (sameContent) {
    state.route = route;
    chooseActiveAnalysis();
    updateNav();
    setTitle(routeTitle(route));
    try {
      await state.viewApi.update(route);
      if (generation !== routeGeneration) return;
      main.removeAttribute('aria-busy');
    } catch (error) {
      if (error?.name !== 'AbortError') setError(error);
    }
    return;
  }

  try { await state.cleanup?.(); } catch { /* cleanup must not block navigation */ }
  state.cleanup = null;
  state.viewApi = null;
  if (generation !== routeGeneration) return;

  state.route = route;
  chooseActiveAnalysis();
  updateNav();
  setTitle(routeTitle(route));
  clear(main);
  main.setAttribute('aria-busy', 'true');

  const ctx = {
    api: state.api,
    state,
    route,
    main,
    navigate: hash => {
      if (window.location.hash === hash) renderRoute({ focus: false });
      else window.location.hash = hash;
    },
    reload: () => renderRoute({ focus: false }),
    announce,
    setError,
    refreshBootstrap,
    updateNav,
    setInlineMessage: () => {}
  };

  try {
    let view = null;
    switch (route.name) {
      case 'import': view = await renderImport(ctx); break;
      case 'dashboard': view = await renderDashboard(ctx); break;
      case 'packets': view = await renderPackets(ctx); break;
      case 'domains-index': view = await renderDomainsIndex(ctx); break;
      case 'investigation': view = await renderInvestigation(ctx); break;
      case 'hosts': view = await renderHosts(ctx); break;
      case 'activity': view = await renderActivity(ctx); break;
      case 'graph': view = await renderGraph(ctx); break;
      case 'findings': view = await renderFindings(ctx); break;
      case 'export': view = await renderExport(ctx); break;
      case 'settings': view = await renderSettings(ctx); break;
      case 'help': view = await renderHelp(ctx); break;
      default:
        main.appendChild(el('section', { class: 'panel' },
          el('h1', {}, 'Page not found'),
          el('p', {}, 'That link does not match a Packet Dossier screen.'),
          el('p', {}, link('#/import', 'Return to Import', { class: 'button' }))
        ));
    }
    const cleanup = typeof view === 'function' ? view : view?.cleanup ?? null;
    if (generation !== routeGeneration) {
      try { await cleanup?.(); } catch { /* ignore */ }
      return;
    }
    state.cleanup = cleanup;
    state.viewApi = typeof view?.update === 'function' ? view : null;
    main.removeAttribute('aria-busy');
    const restoreY = state.scrollPositions.get(screenKey(route)) ?? 0;
    requestAnimationFrame(() => window.scrollTo(0, restoreY));
    if (focus) main.focus({ preventScroll: true });
  } catch (error) {
    if (error?.name === 'AbortError') return;
    main.removeAttribute('aria-busy');
    clear(main);
    main.appendChild(errorPanel(error, { retry: () => renderRoute({ focus: false }) }));
    announce(`Could not load ${routeTitle(route)}.`);
  }
}

async function refreshBootstrap() {
  const payload = await state.api.bootstrap();
  state.bootstrap = payload;
  state.analyses = payload.analyses ?? [];
  updateNav();
  return state.bootstrap;
}

async function start() {
  applyTheme(preferredTheme());
  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next, true);
  });
  document.querySelector('.brand')?.addEventListener('click', event => {
    if (event.target.closest('a')) return;
    window.location.hash = '#/import';
  });

  if (!window.location.hash) {
    window.history.replaceState(null, '', '#/import');
  }

  if (!state.token) {
    clear(document.getElementById('app'));
    document.getElementById('app').appendChild(errorPanel(new Error('The per-session security token is missing. Reload the local Packet Dossier page from the server URL.')));
    return;
  }
  state.api = createApi({ token: state.token });
  try {
    await refreshBootstrap();
  } catch (error) {
    clear(document.getElementById('app'));
    document.getElementById('app').appendChild(errorPanel(error));
    return;
  }
  chooseActiveAnalysis();
  updateNav();
  window.addEventListener('hashchange', () => renderRoute());
  await renderRoute({ focus: false });
}

start();
