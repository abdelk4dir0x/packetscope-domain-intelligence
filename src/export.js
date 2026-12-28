import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync, inflateSync } from 'node:zlib';
import { canonicalJson } from './models.js';
import { csvCell, sanitize } from './normalize.js';
import { formatBytes, formatTimestamp } from './storyline.js';
import { glossaryEntries, htmlReport } from './ui.js';

const confidenceRank = {
  Direct_Observation: 0, Strong_Correlation: 1, Weak_Correlation: 2, Unverified: 3
};
const mappingValues = db => db?.mappings instanceof Map ? [...db.mappings.values()] : [...(db?.mappings ?? [])];
const canonical = domain => domain?.canonical ?? String(domain ?? '').toLowerCase();
const safeWrite = (path, data) => {
  if (!path) return;
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, data);
};

function confidenceFor(db, mapping) {
  const classes = (db.flowAttributions ?? [])
    .filter(attribution => canonical(attribution.domain) === canonical(mapping.domain) && attribution.ipAddress === mapping.ipAddress)
    .map(attribution => attribution.confidenceClass)
    .filter(Boolean);
  return [...new Set(classes)].sort((a, b) => (confidenceRank[a] ?? 9) - (confidenceRank[b] ?? 9));
}

function evidenceText(refs) {
  return (refs ?? []).flat(4).filter(Boolean)
    .map(ref => `packet ${ref.packetNumber} offset ${ref.byteOffset}${ref.captureTimestamp != null ? ` t=${ref.captureTimestamp}` : ''}`)
    .join('; ');
}

function mappingExport(db, mapping) {
  const target = `domain:${canonical(mapping.domain)}`;
  const notes = (db.notes ?? []).filter(note => note.targetId === target || note.targetId === `ip:${mapping.ipAddress}`).map(note => note.text);
  const tags = (db.tags ?? []).filter(tag => tag.targetId === target || tag.targetId === `ip:${mapping.ipAddress}`).map(tag => tag.value);
  return {
    ...mapping,
    confidenceClasses: confidenceFor(db, mapping),
    userCreatedLabel: mapping.isUserCreated ? 'User-created' : 'Evidence-derived',
    evidenceReferences: (mapping.evidenceRefs ?? []).flat(4).filter(Boolean),
    analystNotes: [...new Set([...(mapping.notes ?? []).map(note => note.text ?? note), ...notes].filter(Boolean))],
    analystTags: [...new Set([...(mapping.tags ?? []).map(tag => tag.value ?? tag), ...tags].filter(Boolean))]
  };
}

/** Requirement 20: deterministic JSON with all confidence classes, sources, and evidence. */
export function exportJson(db, path) {
  const base = JSON.parse(db.canonicalExport());
  const value = {
    format: 'packetscope-domain-intelligence',
    formatVersion: 1,
    analysis: db.analysis ?? null,
    mappings: (base.mappings ?? []).map(mapping => mappingExport(db, mapping)),
    flowAttributions: base.flowAttributions ?? [],
    assignments: base.assignments ?? [],
    dns: base.dns ?? [],
    tls: base.tls ?? [],
    quic: base.quic ?? [],
    http: base.http ?? [],
    httpResponses: base.httpResponses ?? [],
    flows: base.flows ?? [],
    findings: (base.findings ?? []).map(finding => ({ ...finding, indicatorLabel: 'Indicator for analyst review' })),
    storyline: db.storyline ?? null,
    protocolEvents: base.protocolEvents ?? [],
    decryption: db.decryption ?? null,
    files: base.files ?? [],
    notes: base.notes ?? [],
    tags: base.tags ?? [],
    errors: base.errors ?? [],
    reassemblyEvents: base.reassemblyEvents ?? [],
    glossary: glossaryEntries
  };
  const text = JSON.stringify(value, null, 2);
  safeWrite(path, text);
  return value;
}

/**
 * Compact shareable summary. It deliberately omits packet rows, raw evidence
 * references, observation arrays and file content: only metrics, findings and
 * the storyline narrative remain. Output is deterministic and small enough to
 * attach to a ticket or email.
 */
export function exportSummaryJson(db, path) {
  const findings = [...(db?.findings ?? [])].sort((a, b) => String(a.id).localeCompare(String(b.id)));
  const severityCounts = {};
  for (const finding of findings) severityCounts[finding.severity] = (severityCounts[finding.severity] ?? 0) + 1;
  const hosts = [...(db?.storyline?.hosts ?? [])]
    .sort((a, b) => String(a.host).localeCompare(String(b.host)))
    .map(host => ({
      host: host.host,
      episodeCount: host.episodeCount,
      eventCount: host.eventCount,
      services: [...(host.services ?? [])].slice(0, 8),
      findingIds: [...(host.findingIds ?? [])].sort(),
      episodes: [...(host.episodes ?? [])]
        .sort((a, b) => a.index - b.index)
        .map(episode => ({
          index: episode.index,
          title: episode.title,
          start: episode.start,
          end: episode.end,
          eventCount: episode.eventCount,
          events: [...(episode.events ?? [])].map(event => ({
            timestamp: event.timestamp,
            type: event.type,
            destinationName: event.destinationName,
            summary: event.summary,
            count: event.count
          }))
        }))
    }));
  const value = {
    format: 'packetscope-summary',
    formatVersion: 1,
    analysis: db?.analysis ?? null,
    metrics: {
      packets: (db?.packetRows ?? []).length,
      flows: (db?.flows ?? []).length,
      domainMappings: mappingValues(db).length,
      flowAttributions: (db?.flowAttributions ?? []).length,
      dnsObservations: (db?.dns ?? []).length,
      tlsObservations: (db?.tls ?? []).length,
      httpObservations: (db?.http ?? []).length,
      parseErrors: (db?.errors ?? []).length,
      fileArtifacts: (db?.files ?? []).length,
      storylineEvents: db?.storyline?.summary?.events ?? 0
    },
    severityCounts,
    findings: findings.map(finding => ({
      id: finding.id,
      ruleId: finding.ruleId,
      label: finding.label,
      severity: finding.severity,
      occurrences: finding.occurrences ?? null,
      domainCount: finding.domainCount ?? (finding.affectedDomains ?? []).length,
      domainsPreview: (finding.domainsPreview ?? (finding.affectedDomains ?? []).slice(0, 8))
        .slice(0, 8).map(domain => canonical(domain)),
      affectedIps: [...(finding.affectedIps ?? [])].slice(0, 8).sort(),
      affectedHosts: [...(finding.affectedHosts ?? [])].slice(0, 8).sort(),
      timestamp: finding.timestamp ?? 0
    })),
    storyline: { summary: db?.storyline?.summary ?? null, hosts },
    files: [...(db?.files ?? [])].sort((a, b) => String(a.id).localeCompare(String(b.id))).map(file => ({
      id: file.id,
      fileName: file.fileName ?? null,
      sizeBytes: file.sizeBytes,
      sha256: file.sha256 ?? null,
      hashStatus: file.hashStatus ?? null,
      source: file.source ?? null
    }))
  };
  const text = JSON.stringify(value, null, 2);
  safeWrite(path, text);
  return value;
}

/** Requirement 20: CSV with confidence, evidence references, notes, tags, and user-created labels. */
export function exportCsv(db, path) {
  const header = [
    'domain', 'canonicalDomain', 'ipAddress', 'confidenceClasses', 'evidenceSourceType',
    'firstSeen', 'lastSeen', 'evidenceReferences', 'origin', 'notes', 'tags'
  ];
  const mappings = mappingValues(db)
    .map(mapping => mappingExport(db, mapping))
    .sort((a, b) => canonical(a.domain).localeCompare(canonical(b.domain))
      || String(a.ipAddress).localeCompare(String(b.ipAddress))
      || String(a.evidenceSourceType).localeCompare(String(b.evidenceSourceType)));
  const lines = [header.join(',')];
  for (const mapping of mappings) {
    lines.push([
      mapping.domain?.original ?? '',
      mapping.domain?.canonical ?? '',
      mapping.ipAddress ?? '',
      mapping.confidenceClasses.join('; '),
      mapping.evidenceSourceType ?? '',
      mapping.firstSeen ?? '',
      mapping.lastSeen ?? '',
      evidenceText(mapping.evidenceReferences),
      mapping.userCreatedLabel,
      mapping.analystNotes.join('; '),
      mapping.analystTags.join('; ')
    ].map(csvCell).join(','));
  }
  const output = lines.join('\r\n');
  safeWrite(path, output);
  return output;
}

export function exportHtml(db, path, options = {}) {
  const output = htmlReport(db, options);
  safeWrite(path, output);
  return output;
}

function pdfString(value) {
  return sanitize(value, 512)
    .replace(/[^\x20-\x7e]/g, '?')
    .replaceAll('\\', '\\\\')
    .replaceAll('(', '\\(')
    .replaceAll(')', '\\)');
}

function wrapLine(text, max = 105) {
  const value = sanitize(text, 2000).replace(/\s+/g, ' ').trim();
  if (!value) return [''];
  const lines = [];
  let current = '';
  for (const word of value.split(' ')) {
    if (!current) { current = word; continue; }
    if ((current + ' ' + word).length > max) { lines.push(current); current = word; }
    else current += ` ${word}`;
  }
  if (current) lines.push(current);
  return lines;
}

/** Minimal, deterministic, valid PDF 1.4 writer. No compression, no external libraries. */
export function buildPdf(lines) {
  const allLines = lines.flatMap(line => wrapLine(line));
  const perPage = 58;
  const pages = [];
  for (let i = 0; i < allLines.length; i += perPage) pages.push(allLines.slice(i, i + perPage));
  if (!pages.length) pages.push(['PacketScope Domain Intelligence Report', 'No records.']);

  const objects = [];
  const pageObjectNumbers = [];
  const contentObjectNumbers = [];
  let objectNumber = 4;
  for (let i = 0; i < pages.length; i++) {
    pageObjectNumbers.push(objectNumber++);
    contentObjectNumbers.push(objectNumber++);
  }
  objects[1] = Buffer.from('<< /Type /Catalog /Pages 2 0 R >>', 'latin1');
  objects[2] = Buffer.from(`<< /Type /Pages /Count ${pages.length} /Kids [${pageObjectNumbers.map(n => `${n} 0 R`).join(' ')}] >>`, 'latin1');
  objects[3] = Buffer.from('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>', 'latin1');
  for (let i = 0; i < pages.length; i++) {
    const pageNumber = pageObjectNumbers[i], contentNumber = contentObjectNumbers[i];
    objects[pageNumber] = Buffer.from(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentNumber} 0 R >>`, 'latin1');
    const content = pages[i].map(line => `(${pdfString(line)}) Tj T*`).join('\n');
    const stream = `BT /F1 9 Tf 36 756 Td 12 TL\n${content}\nET`;
    const streamBuffer = Buffer.from(stream, 'latin1');
    objects[contentNumber] = Buffer.concat([
      Buffer.from(`<< /Length ${streamBuffer.length} >>\nstream\n`, 'latin1'),
      streamBuffer,
      Buffer.from('\nendstream', 'latin1')
    ]);
  }

  const chunks = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
  const offsets = [];
  let position = chunks[0].length;
  for (let i = 1; i < objects.length; i++) {
    offsets[i] = position;
    const object = Buffer.concat([Buffer.from(`${i} 0 obj\n`, 'latin1'), objects[i], Buffer.from('\nendobj\n', 'latin1')]);
    chunks.push(object);
    position += object.length;
  }
  const xrefStart = position;
  const xref = [`xref\n0 ${objects.length}\n`, '0000000000 65535 f \n'];
  for (let i = 1; i < objects.length; i++) xref.push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  chunks.push(Buffer.from(xref.join(''), 'latin1'));
  chunks.push(Buffer.from(`trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`, 'latin1'));
  return Buffer.concat(chunks);
}

/** Minimal RGB/RGBA PNG reader (8-bit, non-interlaced) for local logo embedding. */
function decodePngRgb(filePath, targetWidth = 288, targetHeight = 192, background = [30, 69, 39]) {
  const buffer = readFileSync(filePath);
  if (buffer.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
    throw new Error(`not a PNG: ${filePath}`);
  }
  let offset = 8;
  let width = 0, height = 0, bitDepth = 0, colorType = 0, interlace = 0;
  const dataChunks = [];
  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString('ascii', offset + 4, offset + 8);
    const chunk = buffer.subarray(offset + 8, offset + 8 + length);
    if (type === 'IHDR') {
      width = chunk.readUInt32BE(0);
      height = chunk.readUInt32BE(4);
      bitDepth = chunk[8];
      colorType = chunk[9];
      interlace = chunk[12];
    } else if (type === 'IDAT') dataChunks.push(chunk);
    else if (type === 'IEND') break;
    offset += length + 12;
  }
  const channels = colorType === 2 ? 3 : colorType === 6 ? 4 : 0;
  if (bitDepth !== 8 || !channels || interlace !== 0 || !width || !height) {
    throw new Error(`unsupported PNG format: ${filePath}`);
  }
  const raw = inflateSync(Buffer.concat(dataChunks));
  const stride = width * channels;
  const decoded = Buffer.alloc(stride * height);
  let position = 0;
  for (let y = 0; y < height; y++) {
    const filter = raw[position++];
    for (let x = 0; x < stride; x++) {
      const value = raw[position++];
      const left = x >= channels ? decoded[y * stride + x - channels] : 0;
      const above = y > 0 ? decoded[(y - 1) * stride + x] : 0;
      const upperLeft = x >= channels && y > 0 ? decoded[(y - 1) * stride + x - channels] : 0;
      let reconstructed;
      if (filter === 0) reconstructed = value;
      else if (filter === 1) reconstructed = value + left;
      else if (filter === 2) reconstructed = value + above;
      else if (filter === 3) reconstructed = value + Math.floor((left + above) / 2);
      else if (filter === 4) {
        const p = left + above - upperLeft;
        const pa = Math.abs(p - left), pb = Math.abs(p - above), pc = Math.abs(p - upperLeft);
        const predictor = pa <= pb && pa <= pc ? left : pb <= pc ? above : upperLeft;
        reconstructed = value + predictor;
      } else throw new Error(`unsupported PNG filter ${filter}`);
      decoded[y * stride + x] = reconstructed & 0xff;
    }
  }
  const resized = Buffer.alloc(targetWidth * targetHeight * 3);
  for (let y = 0; y < targetHeight; y++) {
    const sourceY = Math.floor(y * height / targetHeight);
    for (let x = 0; x < targetWidth; x++) {
      const sourceX = Math.floor(x * width / targetWidth);
      const from = (sourceY * width + sourceX) * channels;
      const to = (y * targetWidth + x) * 3;
      const alpha = channels === 4 ? decoded[from + 3] / 255 : 1;
      for (let channel = 0; channel < 3; channel++) {
        resized[to + channel] = Math.round(decoded[from + channel] * alpha + background[channel] * (1 - alpha));
      }
    }
  }
  return { width: targetWidth, height: targetHeight, data: resized };
}

let cachedLogo = null;
function reportLogos() {
  if (!cachedLogo) {
    const directory = fileURLToPath(new URL('./ui-client/assets/', import.meta.url));
    cachedLogo = [decodePngRgb(`${directory}logoheader.png`, 288, 192)];
  }
  return cachedLogo;
}

const PDF_COLORS = Object.freeze({
  green: [0.118, 0.271, 0.153],
  lime: [0.867, 0.984, 0.286],
  pink: [0.980, 0.675, 0.800],
  ink: [0.09, 0.19, 0.12],
  muted: [0.35, 0.44, 0.36],
  pale: [0.94, 0.97, 0.88],
  white: [1, 1, 1],
  critical: [0.72, 0.12, 0.18],
  high: [0.83, 0.32, 0.12],
  medium: [0.78, 0.56, 0.08],
  low: [0.25, 0.48, 0.72],
  info: [0.32, 0.40, 0.50]
});

function pdfText(x, y, size, font, color, value) {
  return `BT ${color.join(' ')} rg /${font} ${size} Tf 1 0 0 1 ${x} ${y} Tm (${pdfString(value)}) Tj ET`;
}

function pdfRect(x, y, width, height, color) {
  return `${color.join(' ')} rg ${x} ${y} ${width} ${height} re f`;
}

function styledPdfFooter(pageNumber) {
  return [
    pdfRect(0, 0, 612, 34, PDF_COLORS.pale),
    pdfText(36, 13, 8, 'F1', PDF_COLORS.muted, 'Packet Dossier · Offline analysis · Indicators for analyst review'),
    pdfText(540, 13, 8, 'F1', PDF_COLORS.muted, `Page ${pageNumber}`)
  ].join('\n');
}

/** Build a deterministic, vector-styled PDF with headings, tables and cards. */
export function buildStyledPdf(pages, images = reportLogos()) {
  const catalog = 1, pagesObject = 2, regularFont = 3, boldFont = 4;
  const imageObjects = [5];
  const pageNumbers = [], contentNumbers = [];
  let next = 6;
  for (let index = 0; index < pages.length; index++) {
    pageNumbers.push(next++);
    contentNumbers.push(next++);
  }
  const objects = [];
  objects[catalog] = Buffer.from('<< /Type /Catalog /Pages 2 0 R >>', 'latin1');
  objects[pagesObject] = Buffer.from(
    `<< /Type /Pages /Count ${pages.length} /Kids [${pageNumbers.map(n => `${n} 0 R`).join(' ')}] >>`, 'latin1');
  objects[regularFont] = Buffer.from(
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>', 'latin1');
  objects[boldFont] = Buffer.from(
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>', 'latin1');
  images.forEach((image, index) => {
    const compressed = deflateSync(image.data);
    objects[imageObjects[index]] = Buffer.concat([
      Buffer.from(
        `<< /Type /XObject /Subtype /Image /Width ${image.width} /Height ${image.height} ` +
        `/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`, 'latin1'),
      compressed,
      Buffer.from('\nendstream', 'latin1')
    ]);
  });

  for (let index = 0; index < pages.length; index++) {
    const pageNumber = pageNumbers[index], contentNumber = contentNumbers[index];
    objects[pageNumber] = Buffer.from(
      `<< /Type /Page /Parent ${pagesObject} 0 R /MediaBox [0 0 612 792] ` +
      `/Resources << /Font << /F1 ${regularFont} 0 R /F2 ${boldFont} 0 R >> ` +
      `/XObject << /Im1 ${imageObjects[0]} 0 R >> >> ` +
      `/Contents ${contentNumber} 0 R >>`, 'latin1');
    const streamBuffer = Buffer.from(`${pages[index]}\n`, 'latin1');
    objects[contentNumber] = Buffer.concat([
      Buffer.from(`<< /Length ${streamBuffer.length} >>\nstream\n`, 'latin1'),
      streamBuffer,
      Buffer.from('endstream', 'latin1')
    ]);
  }

  const chunks = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
  const offsets = [];
  let position = chunks[0].length;
  for (let index = 1; index < objects.length; index++) {
    offsets[index] = position;
    const object = Buffer.concat([
      Buffer.from(`${index} 0 obj\n`, 'latin1'), objects[index], Buffer.from('\nendobj\n', 'latin1')
    ]);
    chunks.push(object);
    position += object.length;
  }
  const xrefStart = position;
  const xref = [`xref\n0 ${objects.length}\n`, '0000000000 65535 f \n'];
  for (let index = 1; index < objects.length; index++) {
    xref.push(`${String(offsets[index]).padStart(10, '0')} 00000 n \n`);
  }
  chunks.push(Buffer.from(xref.join(''), 'latin1'));
  chunks.push(Buffer.from(
    `trailer\n<< /Size ${objects.length} /Root ${catalog} 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`, 'latin1'));
  return Buffer.concat(chunks);
}

class StyledPdfDocument {
  constructor() {
    this.pages = [];
    this.commands = [];
    this.y = 792;
    this.pageNumber = 0;
    this.newPage();
  }

  newPage() {
    if (this.commands.length) this.pages.push(`${this.commands.join('\n')}\n${styledPdfFooter(this.pageNumber)}`);
    this.pageNumber++;
    this.commands = [
      pdfRect(0, 0, 612, 792, PDF_COLORS.white),
      pdfRect(0, 742, 612, 50, PDF_COLORS.green),
      pdfText(124, 763, 19, 'F2', PDF_COLORS.white, 'Packet Dossier'),
      pdfText(274, 763, 10, 'F1', PDF_COLORS.lime, 'Offline Domain Intelligence'),
      pdfRect(0, 739, 612, 3, PDF_COLORS.lime),
      pdfText(36, 724, 8, 'F1', PDF_COLORS.muted, 'OFFLINE · LOCAL · NO TELEMETRY'),
      `q 60 0 0 40 36 747 cm /Im1 Do Q`
    ];
    this.y = 710;
  }

  ensure(height) {
    if (this.y - height < 52) this.newPage();
  }

  heading(title) {
    this.ensure(38);
    this.commands.push(pdfRect(36, this.y - 12, 4, 16, PDF_COLORS.lime));
    this.commands.push(pdfText(48, this.y - 8, 13, 'F2', PDF_COLORS.ink, title));
    this.y -= 30;
  }

  image(name, x, y, size) {
    this.commands.push(`q ${size} 0 0 ${size} ${x} ${y} cm /${name} Do Q`);
  }

  paragraph(text, { size = 9, color = PDF_COLORS.ink, indent = 36, max = 88 } = {}) {
    for (const line of wrapLine(text, max)) {
      this.ensure(14);
      this.commands.push(pdfText(indent, this.y, size, 'F1', color, line));
      this.y -= 13;
    }
  }

  meta(label, value) {
    this.ensure(17);
    this.commands.push(pdfText(36, this.y, 8, 'F2', PDF_COLORS.muted, label.toUpperCase()));
    this.commands.push(pdfText(150, this.y, 9, 'F1', PDF_COLORS.ink, value));
    this.y -= 16;
  }

  table(headers, rows, widths = [180, 100, 100, 120, 76]) {
    this.ensure(30);
    const x = 36;
    this.commands.push(pdfRect(x, this.y - 14, 540, 18, PDF_COLORS.green));
    let cursor = x + 6;
    headers.forEach((header, index) => {
      this.commands.push(pdfText(cursor, this.y - 9, 8, 'F2', PDF_COLORS.white, header));
      cursor += widths[index] ?? 100;
    });
    this.y -= 18;
    rows.forEach((row, rowIndex) => {
      if (this.y < 62) this.newPage();
      this.commands.push(pdfRect(x, this.y - 13, 540, 16,
        rowIndex % 2 ? PDF_COLORS.white : PDF_COLORS.pale));
      let cellX = x + 6;
      row.forEach((cell, index) => {
        const width = (widths[index] ?? 100) - 8;
        const truncated = String(cell ?? '').length > Math.floor(width / 5)
          ? `${String(cell).slice(0, Math.floor(width / 5) - 1)}…`
          : String(cell ?? '');
        this.commands.push(pdfText(cellX, this.y - 8, 8, 'F1', PDF_COLORS.ink, truncated));
        cellX += widths[index] ?? 100;
      });
      this.y -= 16;
    });
    this.y -= 8;
  }

  findingCard(finding) {
    const severity = String(finding.severity ?? 'Info');
    const color = PDF_COLORS[severity.toLowerCase()] ?? PDF_COLORS.info;
    const estimated = 32 + wrapLine(finding.description ?? '', 84).length * 12
      + wrapLine(finding.significance ?? '', 84).length * 12
      + wrapLine(finding.nextSteps ?? '', 84).length * 12;
    if (this.y - estimated < 52) this.newPage();
    this.commands.push(pdfRect(36, this.y - estimated + 6, 540, estimated - 12, PDF_COLORS.pale));
    this.commands.push(pdfRect(36, this.y - estimated + 6, 4, estimated - 12, color));
    const titleY = this.y;
    this.commands.push(pdfText(48, titleY, 10, 'F2', PDF_COLORS.ink,
      `${finding.label ?? finding.ruleId ?? 'Finding'}`));
    this.commands.push(pdfText(470, titleY, 8, 'F2', color, severity.toUpperCase()));
    this.y -= 16;
    this.commands.push(pdfText(48, this.y, 8, 'F1', PDF_COLORS.muted, finding.ruleId ?? ''));
    this.y -= 14;
    this.paragraph(finding.description ?? '', { size: 8, indent: 48, max: 84 });
    this.paragraph(`Why it matters: ${finding.significance ?? ''}`, { size: 8, color: PDF_COLORS.muted, indent: 48, max: 84 });
    this.paragraph(`What to check: ${finding.nextSteps ?? ''}`, { size: 8, color: PDF_COLORS.muted, indent: 48, max: 84 });
    this.y -= 8;
  }

  finish() {
    this.pages.push(`${this.commands.join('\n')}\n${styledPdfFooter(this.pageNumber)}`);
    return buildStyledPdf(this.pages);
  }
}

export function exportPdf(db, path) {
  const mappings = mappingValues(db).map(mapping => mappingExport(db, mapping))
    .sort((a, b) => canonical(a.domain).localeCompare(canonical(b.domain)) || String(a.ipAddress).localeCompare(String(b.ipAddress)));
  const findings = [...(db.findings ?? [])].sort((a, b) => String(a.id).localeCompare(String(b.id)));
  const doc = new StyledPdfDocument();

  doc.meta('Tool version', db.analysis?.toolVersion ?? 'unknown');
  doc.meta('Capture', db.analysis?.captureFileName ?? 'unknown');
  doc.meta('SHA-256', db.analysis?.captureSha256 ?? 'not recorded');
  doc.meta('Internal CIDRs', (db.analysis?.config?.internalCIDR ?? []).join(', ') || 'none');
  doc.y -= 8;
  doc.paragraph('All detection outputs are indicators for analyst review, not confirmed verdicts.');

  doc.heading('Capture summary');
  doc.table(['Metric', 'Value', '', '', ''], [
    ['Packets', String((db.packetRows ?? []).length), '', '', ''],
    ['Domain mappings', String(mappings.length), '', '', ''],
    ['DNS observations', String((db.dns ?? []).length), '', '', ''],
    ['Flows', String((db.flows ?? []).length), '', '', ''],
    ['File artifacts', String((db.files ?? []).length), '', '', ''],
    ['Findings', String(findings.length), '', '', '']
  ], [180, 100, 100, 120, 76]);

  doc.heading('Domain mappings');
  doc.table(['Domain', 'IP address', 'Source', 'Confidence', 'Origin'], mappings.map(mapping => [
    mapping.domain?.canonical ?? '', mapping.ipAddress ?? '', mapping.evidenceSourceType ?? '',
    mapping.confidenceClasses.join(', ') || 'per-flow', mapping.userCreatedLabel ?? ''
  ]));

  if (db.storyline?.hosts?.length) {
    doc.heading('Activity storyline');
    doc.paragraph('Source hosts are identified by IP address; destinations are identified only by DNS name.');
    for (const host of db.storyline.hosts) {
      doc.paragraph(`${host.host} — ${host.episodeCount} episode(s), ${host.eventCount} event(s), ${(host.services ?? []).slice(0, 4).join(', ') || 'no named services'}`, { size: 9 });
      for (const episode of host.episodes) {
        doc.paragraph(`Episode ${episode.index}: ${episode.title} (${formatTimestamp(episode.start)} – ${formatTimestamp(episode.end)})`, { size: 8, color: PDF_COLORS.muted });
        for (const event of episode.events) doc.paragraph(`${formatTimestamp(event.timestamp)}  ${event.summary}`, { size: 8, indent: 48 });
      }
    }
  }

  if ((db.files ?? []).length) {
    doc.heading('File artifacts (metadata only)');
    doc.table(['File', 'Size', 'SHA-256', 'Status', '', ''], [...db.files].sort((a, b) => String(a.id).localeCompare(String(b.id))).map(file => [
      file.fileName ?? '(name unavailable)', formatBytes(file.sizeBytes),
      file.sha256 ? `${file.sha256.slice(0, 16)}…` : 'unavailable', file.hashStatus ?? '', '', ''
    ]));
  }

  if (findings.length) {
    doc.heading(`Findings (${findings.length})`);
    for (const finding of findings) doc.findingCard(finding);
  }

  if ((db.notes ?? []).length) {
    doc.heading('Analyst notes');
    for (const note of db.notes) doc.paragraph(`${note.targetId ?? ''}: ${note.text ?? ''}`, { size: 8, color: PDF_COLORS.muted });
  }

  const output = doc.finish();
  safeWrite(path, output);
  return output;
}

/** Convenience export used by integrations and scenario harnesses. */
export function exportAll(db, directory) {
  if (!directory) throw new Error('exportAll requires a directory');
  return {
    json: exportJson(db, `${directory}/domain-intelligence.json`),
    csv: exportCsv(db, `${directory}/domain-intelligence.csv`),
    html: exportHtml(db, `${directory}/domain-intelligence.html`),
    pdf: exportPdf(db, `${directory}/domain-intelligence.pdf`)
  };
}
