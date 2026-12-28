import { HUFFMAN_CODES, HUFFMAN_LENGTHS } from './hpack-huffman.js';

export const STATIC_TABLE = Object.freeze([
  null,
  [':authority', ''], [':method', 'GET'], [':method', 'POST'], [':path', '/'], [':path', '/index.html'],
  [':scheme', 'http'], [':scheme', 'https'], [':status', '200'], [':status', '204'], [':status', '206'],
  [':status', '304'], [':status', '400'], [':status', '404'], [':status', '500'], ['accept-charset', ''],
  ['accept-encoding', 'gzip, deflate'], ['accept-language', ''], ['accept-ranges', ''], ['accept', ''],
  ['access-control-allow-origin', ''], ['age', ''], ['allow', ''], ['authorization', ''], ['cache-control', ''],
  ['content-disposition', ''], ['content-encoding', ''], ['content-language', ''], ['content-length', ''],
  ['content-location', ''], ['content-range', ''], ['content-type', ''], ['cookie', ''], ['date', ''],
  ['etag', ''], ['expect', ''], ['expires', ''], ['from', ''], ['host', ''], ['if-match', ''],
  ['if-modified-since', ''], ['if-none-match', ''], ['if-range', ''], ['if-unmodified-since', ''],
  ['last-modified', ''], ['link', ''], ['location', ''], ['max-forwards', ''], ['proxy-authenticate', ''],
  ['proxy-authorization', ''], ['range', ''], ['referer', ''], ['refresh', ''], ['retry-after', ''],
  ['server', ''], ['set-cookie', ''], ['strict-transport-security', ''], ['transfer-encoding', ''],
  ['user-agent', ''], ['vary', ''], ['via', ''], ['www-authenticate', '']
]);

let decodeTree;
function huffmanTree() {
  if (decodeTree) return decodeTree;
  decodeTree = { children: [null, null], symbol: -1 };
  for (let symbol = 0; symbol < HUFFMAN_CODES.length; symbol++) {
    let node = decodeTree;
    const code = HUFFMAN_CODES[symbol], length = HUFFMAN_LENGTHS[symbol];
    for (let bit = length - 1; bit >= 0; bit--) {
      const value = (code >>> bit) & 1;
      if (!node.children[value]) node.children[value] = { children: [null, null], symbol: -1 };
      node = node.children[value];
    }
    node.symbol = symbol;
  }
  return decodeTree;
}

export function huffmanDecode(bytes, limit = 65_536) {
  const tree = huffmanTree();
  const output = [];
  let node = tree, bitsSinceSymbol = 0, paddingValue = 0;
  for (const byte of bytes) {
    for (let bit = 7; bit >= 0; bit--) {
      const value = (byte >>> bit) & 1;
      node = node.children[value];
      bitsSinceSymbol++;
      if (!node) throw new Error('invalid HPACK Huffman code');
      if (node.symbol >= 0) {
        if (node.symbol === 256) throw new Error('HPACK Huffman EOS symbol in string');
        output.push(node.symbol);
        if (output.length > limit) throw new Error('HPACK Huffman output limit exceeded');
        node = tree; bitsSinceSymbol = 0; paddingValue = 0;
      } else {
        paddingValue = (paddingValue << 1) | value;
      }
    }
  }
  if (bitsSinceSymbol >= 8) throw new Error('invalid HPACK Huffman padding');
  if (bitsSinceSymbol > 0 && paddingValue !== (1 << bitsSinceSymbol) - 1) throw new Error('invalid HPACK Huffman padding');
  return Buffer.from(output);
}

export function huffmanEncode(bytes) {
  const output = [];
  let accumulator = 0, bits = 0;
  for (const byte of bytes) {
    const code = HUFFMAN_CODES[byte], length = HUFFMAN_LENGTHS[byte];
    for (let bit = length - 1; bit >= 0; bit--) {
      accumulator = (accumulator << 1) | ((code >>> bit) & 1);
      bits++;
      if (bits === 8) { output.push(accumulator & 255); accumulator = 0; bits = 0; }
    }
  }
  if (bits > 0) {
    accumulator = (accumulator << (8 - bits)) | ((1 << (8 - bits)) - 1);
    output.push(accumulator & 255);
  }
  return Buffer.from(output);
}

function decodeInteger(bytes, offset, prefix) {
  if (offset >= bytes.length) throw new Error('truncated HPACK integer');
  const mask = (1 << prefix) - 1;
  let value = bytes[offset] & mask;
  offset++;
  if (value < mask) return { value, next: offset };
  let shift = 0;
  while (true) {
    if (offset >= bytes.length) throw new Error('truncated HPACK integer');
    const byte = bytes[offset++];
    value += (byte & 0x7f) * (2 ** shift);
    if (!Number.isSafeInteger(value) || value > 0xffffffff) throw new Error('HPACK integer overflow');
    if ((byte & 0x80) === 0) break;
    shift += 7;
    if (shift > 28) throw new Error('HPACK integer too long');
  }
  return { value, next: offset };
}

function decodeString(bytes, offset, limit) {
  if (offset >= bytes.length) throw new Error('truncated HPACK string');
  const huffman = Boolean(bytes[offset] & 0x80);
  const length = decodeInteger(bytes, offset, 7);
  if (length.value > limit) throw new Error('HPACK string exceeds configured limit');
  const start = length.next, end = start + length.value;
  if (end > bytes.length) throw new Error('truncated HPACK string data');
  const raw = bytes.subarray(start, end);
  return { value: (huffman ? huffmanDecode(raw, limit) : raw).toString('utf8'), next: end };
}

export class HpackDecoder {
  constructor(maxTableSize = 4096) {
    this.dynamic = [];
    this.size = 0;
    this.maxSize = maxTableSize;
    this.allowedMaxSize = maxTableSize;
  }

  get(index) {
    if (index <= 0) throw new Error(`invalid HPACK index ${index}`);
    if (index < STATIC_TABLE.length) return { name: STATIC_TABLE[index][0], value: STATIC_TABLE[index][1] };
    const entry = this.dynamic[index - STATIC_TABLE.length];
    if (!entry) throw new Error(`HPACK dynamic index ${index} out of range`);
    return entry;
  }

  add(name, value) {
    const size = Buffer.byteLength(name) + Buffer.byteLength(value) + 32;
    if (size > this.maxSize) { this.dynamic = []; this.size = 0; return; }
    this.dynamic.unshift({ name, value });
    this.size += size;
    while (this.size > this.maxSize && this.dynamic.length) {
      const removed = this.dynamic.pop();
      this.size -= Buffer.byteLength(removed.name) + Buffer.byteLength(removed.value) + 32;
    }
  }

  decode(block) {
    if (block.length > 1_048_576) throw new Error('HPACK block exceeds memory limit');
    const headers = [];
    let offset = 0, sawField = false;
    while (offset < block.length) {
      const byte = block[offset];
      if (byte & 0x80) {
        const index = decodeInteger(block, offset, 7); offset = index.next;
        const entry = this.get(index.value);
        headers.push({ ...entry });
        sawField = true;
      } else if ((byte & 0xc0) === 0x40) {
        const index = decodeInteger(block, offset, 6); offset = index.next;
        let name;
        if (index.value === 0) { const parsed = decodeString(block, offset, 65_536); name = parsed.value; offset = parsed.next; }
        else name = this.get(index.value).name;
        const parsed = decodeString(block, offset, 65_536); offset = parsed.next;
        headers.push({ name, value: parsed.value });
        this.add(name, parsed.value);
        sawField = true;
      } else if ((byte & 0xf0) === 0x00 || (byte & 0xf0) === 0x10) {
        const index = decodeInteger(block, offset, 4); offset = index.next;
        let name;
        if (index.value === 0) { const parsed = decodeString(block, offset, 65_536); name = parsed.value; offset = parsed.next; }
        else name = this.get(index.value).name;
        const parsed = decodeString(block, offset, 65_536); offset = parsed.next;
        headers.push({ name, value: parsed.value });
        sawField = true;
      } else if ((byte & 0xe0) === 0x20) {
        if (sawField) throw new Error('HPACK dynamic table size update after a header field');
        const update = decodeInteger(block, offset, 5); offset = update.next;
        if (update.value > this.allowedMaxSize) throw new Error('HPACK dynamic table size update exceeds peer limit');
        this.maxSize = update.value;
        while (this.size > this.maxSize && this.dynamic.length) {
          const removed = this.dynamic.pop();
          this.size -= Buffer.byteLength(removed.name) + Buffer.byteLength(removed.value) + 32;
        }
      } else {
        throw new Error(`unsupported HPACK representation 0x${byte.toString(16)}`);
      }
      if (headers.length > 1024) throw new Error('HPACK header count limit exceeded');
    }
    return headers;
  }
}

function encodeInteger(value, prefix, pattern) {
  const mask = (1 << prefix) - 1;
  if (value < mask) return Buffer.from([pattern | value]);
  const bytes = [pattern | mask];
  value -= mask;
  while (value >= 128) { bytes.push((value % 128) + 128); value = Math.floor(value / 128); }
  bytes.push(value);
  return Buffer.from(bytes);
}

function encodeString(value, huffman) {
  const raw = Buffer.from(String(value), 'utf8');
  const encoded = huffman ? huffmanEncode(raw) : raw;
  const prefix = huffman ? 0x80 : 0;
  return Buffer.concat([encodeInteger(encoded.length, 7, prefix), encoded]);
}

export function encodeHpack(headers, { huffman = false, indexing = false } = {}) {
  const parts = [];
  for (const [name, value] of headers) {
    let staticIndex = 0;
    for (let i = 1; i < STATIC_TABLE.length; i++) if (STATIC_TABLE[i][0] === name) { staticIndex = i; break; }
    if (!value && !staticIndex) staticIndex = 0;
    if (indexing) {
      parts.push(indexing === 'indexed' && staticIndex && STATIC_TABLE[staticIndex][1] === value
        ? encodeInteger(staticIndex, 7, 0x80)
        : Buffer.concat([encodeInteger(staticIndex, 6, 0x40), staticIndex ? Buffer.alloc(0) : encodeString(name, huffman), encodeString(value, huffman)]));
    } else {
      parts.push(Buffer.concat([encodeInteger(staticIndex, 4, 0x00), staticIndex ? Buffer.alloc(0) : encodeString(name, huffman), encodeString(value, huffman)]));
    }
  }
  return Buffer.concat(parts);
}
