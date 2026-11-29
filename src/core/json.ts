// Strict JSON for receivers (6.11): valid UTF-8, one value, no duplicate keys, no lone surrogates.
// Number literals that are not plain integers within +-(2^53-1) are recorded by path, so transport
// integer fields can be checked on the raw text.

export class StrictJsonError extends Error {
  constructor(reason: string) {
    super(`invalid JSON: ${reason}`);
    this.name = 'StrictJsonError';
  }
}

/** Maximum container nesting; the top-level value counts as 1 (6.11). */
export const MAX_JSON_DEPTH = 500;

export interface StrictJson {
  value: unknown;
  /** JSON pointer-like paths (`/a/0/b`) of numbers that are not integer literals in the safe range. */
  nonIntegers: Set<string>;
}

const utf8 = new TextDecoder('utf-8', { fatal: true });

/** Parses bytes or text strictly; throws StrictJsonError. */
export function parseStrictJson(input: Uint8Array | string): StrictJson {
  let text: string;
  if (typeof input === 'string') text = input;
  else {
    try {
      text = utf8.decode(input);
    } catch {
      throw new StrictJsonError('invalid UTF-8');
    }
  }
  const nonIntegers = new Set<string>();
  let i = 0;
  const ws = () => {
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const fail = (r: string): never => {
    throw new StrictJsonError(`${r} at ${i}`);
  };
  const parseString = (): string => {
    i++; // opening quote
    let out = '';
    for (;;) {
      if (i >= text.length) fail('unterminated string');
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        i++;
        return out;
      }
      if (c < 0x20) fail('control character in string');
      if (c >= 0xd800 && c <= 0xdfff) {
        // Raw surrogates only arrive from string input; they must form a pair.
        const next = text.charCodeAt(i + 1);
        if (c <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
          out += text[i]! + text[i + 1]!;
          i += 2;
          continue;
        }
        fail('lone surrogate');
      }
      if (c !== 0x5c) {
        out += text[i];
        i++;
        continue;
      }
      const e = text[i + 1];
      i += 2;
      switch (e) {
        case '"':
          out += '"';
          break;
        case '\\':
          out += '\\';
          break;
        case '/':
          out += '/';
          break;
        case 'b':
          out += '\b';
          break;
        case 'f':
          out += '\f';
          break;
        case 'n':
          out += '\n';
          break;
        case 'r':
          out += '\r';
          break;
        case 't':
          out += '\t';
          break;
        case 'u': {
          const cu = hex4();
          if (cu >= 0xd800 && cu <= 0xdbff) {
            if (text[i] !== '\\' || text[i + 1] !== 'u') fail('lone surrogate');
            i += 2;
            const lo = hex4();
            if (lo < 0xdc00 || lo > 0xdfff) fail('lone surrogate');
            out += String.fromCharCode(cu, lo);
          } else if (cu >= 0xdc00 && cu <= 0xdfff) {
            fail('lone surrogate');
          } else out += String.fromCharCode(cu);
          break;
        }
        default:
          fail('bad escape');
      }
    }
  };
  const hex4 = (): number => {
    const h = text.slice(i, i + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(h)) fail('bad \\u escape');
    i += 4;
    return parseInt(h, 16);
  };
  const NUM = /-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/y;
  const parseValue = (path: string, depth: number): unknown => {
    ws();
    const c = text[i];
    if ((c === '{' || c === '[') && depth + 1 > MAX_JSON_DEPTH) fail('nesting too deep');
    if (c === '{') {
      i++;
      const obj: Record<string, unknown> = {};
      const seen = new Set<string>();
      ws();
      if (text[i] === '}') {
        i++;
        return obj;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') fail('expected key');
        const key = parseString();
        if (seen.has(key)) fail('duplicate key');
        seen.add(key);
        ws();
        if (text[i] !== ':') fail('expected colon');
        i++;
        const v = parseValue(`${path}/${key}`, depth + 1);
        Object.defineProperty(obj, key, { value: v, enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') {
          i++;
          return obj;
        }
        fail('expected , or }');
      }
    }
    if (c === '[') {
      i++;
      const arr: unknown[] = [];
      ws();
      if (text[i] === ']') {
        i++;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(`${path}/${arr.length}`, depth + 1));
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') {
          i++;
          return arr;
        }
        fail('expected , or ]');
      }
    }
    if (c === '"') return parseString();
    if (text.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (text.startsWith('false', i)) {
      i += 5;
      return false;
    }
    if (text.startsWith('null', i)) {
      i += 4;
      return null;
    }
    NUM.lastIndex = i;
    const m = NUM.exec(text);
    if (!m || m[0] === '' || m[0] === '-') fail('unexpected token');
    i += m![0].length;
    const n = Number(m![0]);
    if (m![1] !== undefined || m![2] !== undefined || !Number.isSafeInteger(n)) nonIntegers.add(path);
    return n;
  };
  const value = parseValue('', 0);
  ws();
  if (i !== text.length) fail('trailing data');
  return { value, nonIntegers };
}

/** True when the number at `path` exists and is an integer literal. */
export function isIntegerAt(json: StrictJson, path: string, value: unknown): value is number {
  return typeof value === 'number' && !json.nonIntegers.has(path);
}

/** True when every string (and key) in `v` is well-formed UTF-16 (no lone surrogates). */
export function isWellFormedValue(v: unknown, depth = 0): boolean {
  if (depth > 512) return false;
  if (typeof v === 'string') return wellFormed(v);
  if (Array.isArray(v)) return v.every((x) => isWellFormedValue(x, depth + 1));
  if (typeof v === 'object' && v !== null) {
    for (const [k, x] of Object.entries(v)) if (!wellFormed(k) || !isWellFormedValue(x, depth + 1)) return false;
  }
  return true;
}

function wellFormed(s: string): boolean {
  const f = (s as { isWellFormed?: () => boolean }).isWellFormed;
  if (typeof f === 'function') return f.call(s);
  return !/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s);
}
