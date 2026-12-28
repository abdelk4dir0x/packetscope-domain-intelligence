const SVG_NS = 'http://www.w3.org/2000/svg';

function isNode(value) {
  return value != null && typeof value === 'object' && typeof value.nodeType === 'number';
}

function appendChildren(node, children) {
  for (const child of children) {
    if (child == null || child === false || child === true) continue;
    if (Array.isArray(child)) {
      appendChildren(node, child);
      continue;
    }
    if (isNode(child)) node.appendChild(child);
    else node.appendChild(document.createTextNode(String(child)));
  }
}

function applyAttributes(node, attributes, namespace) {
  for (const [key, value] of Object.entries(attributes ?? {})) {
    if (value == null || value === false) continue;
    if (key === 'class') {
      node.setAttribute('class', Array.isArray(value) ? value.filter(Boolean).join(' ') : String(value));
      continue;
    }
    if (key === 'dataset') {
      for (const [name, item] of Object.entries(value)) {
        if (item != null) node.dataset[name] = String(item);
      }
      continue;
    }
    if (key.startsWith('on') && typeof value === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), value);
      continue;
    }
    if (['checked', 'disabled', 'selected', 'required', 'readOnly', 'multiple', 'autofocus'].includes(key)) {
      node[key] = Boolean(value);
      continue;
    }
    if (key === 'value') {
      node.value = value;
      continue;
    }
    if (key === 'text') {
      node.textContent = String(value);
      continue;
    }
    if (key === 'style') {
      // Inline styles are forbidden by the application's CSP. Callers must
      // use a class instead.
      continue;
    }
    if (key === 'html' || key === 'innerHTML') {
      throw new Error('raw HTML is not allowed in the PacketScope client');
    }
    if (namespace === SVG_NS) node.setAttribute(key, String(value));
    else node.setAttribute(key, String(value));
  }
}

export function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  applyAttributes(node, attributes);
  appendChildren(node, children);
  return node;
}

export function svgEl(tag, attributes = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  applyAttributes(node, attributes, SVG_NS);
  appendChildren(node, children);
  return node;
}

export function frag(...children) {
  const node = document.createDocumentFragment();
  appendChildren(node, children);
  return node;
}

export function clear(node) {
  if (!node) return node;
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

export function replace(node, ...children) {
  clear(node);
  appendChildren(node, children);
  return node;
}

export function text(value) {
  return document.createTextNode(String(value ?? ''));
}

export function link(href, label, attributes = {}) {
  return el('a', { href, ...attributes }, label);
}

export function badge(label, kind = '') {
  const classes = ['badge', kind].filter(Boolean).join(' ');
  return el('span', { class: classes }, label);
}

export function button(label, attributes = {}) {
  return el('button', { type: 'button', class: 'button', ...attributes }, label);
}

export function field(labelText, control, attributes = {}) {
  const id = control.getAttribute?.('id') ?? attributes.id ?? null;
  return el('div', { class: 'field' },
    el('label', { for: id ?? undefined }, labelText),
    control
  );
}

export function select(options, value, attributes = {}) {
  const node = el('select', attributes);
  for (const option of options) {
    const item = typeof option === 'string' ? { value: option, label: option } : option;
    node.appendChild(el('option', {
      value: item.value,
      selected: String(item.value) === String(value ?? '')
    }, item.label ?? item.value));
  }
  node.value = value ?? '';
  return node;
}

export function checkbox(labelText, checked, attributes = {}) {
  const input = el('input', { type: 'checkbox', checked, ...attributes });
  return el('label', { class: 'checkbox' }, input, ` ${labelText}`);
}

export function table(headers, rows, attributes = {}) {
  const thead = el('thead', {}, el('tr', {}, headers.map(header => {
    if (isNode(header)) return el('th', { scope: 'col' }, header);
    return el('th', { scope: 'col' }, header);
  })));
  const tbody = el('tbody');
  for (const row of rows) {
    tbody.appendChild(el('tr', {}, row.map(cell => {
      if (isNode(cell)) {
        if (cell.tagName === 'TH') return cell;
        return el('td', {}, cell);
      }
      return el('td', {}, cell);
    })));
  }
  return el('table', attributes, thead, tbody);
}

export function definitionList(entries) {
  const list = el('dl', { class: 'facts' });
  for (const entry of entries) {
    if (!entry) continue;
    const [term, value] = entry;
    list.appendChild(el('dt', {}, term));
    list.appendChild(el('dd', {}, value == null || value === '' ? '—' : value));
  }
  return list;
}

export function notice(message, kind = '') {
  return el('div', { class: `notice ${kind}`.trim(), role: kind === 'danger' ? 'alert' : undefined }, message);
}

export function empty(message) {
  return el('p', { class: 'empty' }, message);
}

export function term(label, glossary, key = label) {
  const definition = glossary?.[key] ?? glossary?.[label];
  if (!definition) return text(label);
  return el('abbr', { title: definition }, label);
}

export function announce(message) {
  const node = document.getElementById('announcer');
  if (!node) return;
  node.textContent = '';
  window.setTimeout(() => { node.textContent = String(message ?? ''); }, 30);
}

export function setTitle(title) {
  document.title = title ? `${title} · Packet Dossier` : 'Packet Dossier · Offline Domain Intelligence';
}

export function safeFilename(value) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f]/gu, '')
    .replace(/[^a-zA-Z0-9._-]+/gu, '-')
    .replace(/^-+|-+$/gu, '')
    .slice(0, 120) || 'download';
}
