// Client-side KQL subset interpreter. Operates on in-memory tables.
// Supported operators: where, project, project-away, project-rename, extend, summarize, order by/sort by,
// top, take/limit, distinct, count, join (inner/leftouter), union, let (scalar/tabular), render (ignored),
// getschema, mv-expand (basic). See KQL_DOC at the bottom.

export type Row = Record<string, any>;
export type Tables = Record<string, Row[]>;

export interface KqlResult {
  columns: string[];
  rows: Row[];
  stats: { scanned: number; returned: number; ms: number };
  rendered?: string;
}

export class KqlError extends Error {}

// ---------- tokenizer ----------
type Tok = { t: 'num' | 'str' | 'id' | 'op' | 'ts' | 'eof'; v: string; n?: number };
const OPS = ['!contains_cs', '!contains', '!startswith', '!endswith', '!has', '!in~', '!in', '!~', '!=', '==', '<=', '>=', '=~', '<>', '..', '|', '(', ')', ',', ';', '~', '=', '<', '>', '+', '-', '*', '/', '%', '[', ']', '{', '}', ':', '.'];

function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '/' && src[i + 1] === '/') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '"' || c === "'" || (c === '@' && (src[i + 1] === '"' || src[i + 1] === "'"))) {
      let verbatim = false;
      if (c === '@') { verbatim = true; i++; }
      const q = src[i++];
      let s = '';
      while (i < src.length && src[i] !== q) {
        if (!verbatim && src[i] === '\\' && i + 1 < src.length) {
          const n = src[i + 1];
          s += n === 'n' ? '\n' : n === 't' ? '\t' : n;
          i += 2;
        } else s += src[i++];
      }
      if (i >= src.length) throw new KqlError('Unterminated string literal');
      i++;
      out.push({ t: 'str', v: s });
      continue;
    }
    if (/[0-9]/.test(c)) {
      // Stop before the range operator in e.g. between (1..10).
      const number = /^\d+(?:\.\d+)?/.exec(src.slice(i))![0];
      const j = i + number.length;
      const num = Number(number);
      const m = /^(ms|s|m|h|d)\b/.exec(src.slice(j));
      if (m) {
        const mult = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[1]]!;
        out.push({ t: 'ts', v: src.slice(i, j + m[1].length), n: num * mult });
        i = j + m[1].length;
      } else { out.push({ t: 'num', v: String(num), n: num }); i = j; }
      continue;
    }
    // KQL join keys may be qualified with $left. and $right.
    const side = /^\$(left|right)\b/i.exec(src.slice(i));
    if (side) { out.push({ t: 'id', v: side[0].toLowerCase() }); i += side[0].length; continue; }
    // datetime(...) commonly uses an unquoted ISO literal in KQL.
    const date = /^datetime\s*\(\s*(\d{4}-\d{2}-\d{2}(?:[Tt ][0-9:.]+(?:[Zz]|[+-]\d{2}:\d{2})?)?)\s*\)/i.exec(src.slice(i));
    if (date) {
      out.push({ t: 'id', v: 'datetime' }, { t: 'op', v: '(' }, { t: 'str', v: date[1] }, { t: 'op', v: ')' });
      i += date[0].length;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i;
      while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j++;
      // hyphenated operator names
      const rest = src.slice(i);
      const hy = /^(project-away|project-rename|project-keep|mv-expand|order\s+by)/i.exec(rest);
      if (hy) { out.push({ t: 'id', v: hy[1].toLowerCase().replace(/\s+/, ' ') }); i += hy[1].length; continue; }
      out.push({ t: 'id', v: src.slice(i, j) });
      i = j;
      continue;
    }
    if (c === '[' ) { out.push({ t: 'op', v: '[' }); i++; continue; }
    const op = OPS.find((o) => src.startsWith(o, i));
    if (!op) throw new KqlError(`Unexpected character '${c}' at position ${i}`);
    out.push({ t: 'op', v: op });
    i += op.length;
  }
  out.push({ t: 'eof', v: '' });
  return out;
}

// ---------- AST ----------
type Expr =
  | { k: 'lit'; v: any }
  | { k: 'col'; name: string }
  | { k: 'bin'; op: string; l: Expr; r: Expr }
  | { k: 'un'; op: string; e: Expr }
  | { k: 'call'; fn: string; args: Expr[] }
  | { k: 'in'; neg: boolean; ci: boolean; e: Expr; list: Expr[] }
  | { k: 'between'; neg: boolean; e: Expr; lo: Expr; hi: Expr }
  | { k: 'idx'; e: Expr; i: Expr };

class Parser {
  p = 0;
  constructor(public toks: Tok[]) {}
  peek(o = 0) { return this.toks[this.p + o]; }
  next() { return this.toks[this.p++]; }
  isOp(v: string, o = 0) { const t = this.peek(o); return t.t === 'op' && t.v === v; }
  isId(v: string, o = 0) { const t = this.peek(o); return t.t === 'id' && t.v.toLowerCase() === v; }
  eatOp(v: string) { if (this.isOp(v)) { this.p++; return true; } return false; }
  eatId(v: string) { if (this.isId(v)) { this.p++; return true; } return false; }
  expectOp(v: string) { if (!this.eatOp(v)) throw new KqlError(`Expected '${v}' but found '${this.peek().v || 'end of query'}'`); }
  ident(): string {
    const t = this.next();
    if (t.t !== 'id') throw new KqlError(`Expected identifier but found '${t.v || 'end of query'}'`);
    return t.v;
  }

  expr(): Expr { return this.or(); }
  or(): Expr { let l = this.and(); while (this.isId('or')) { this.p++; l = { k: 'bin', op: 'or', l, r: this.and() }; } return l; }
  and(): Expr { let l = this.cmp(); while (this.isId('and')) { this.p++; l = { k: 'bin', op: 'and', l, r: this.cmp() }; } return l; }
  cmp(): Expr {
    let l = this.add();
    for (;;) {
      const t = this.peek();
      if (t.t === 'op' && ['==', '!=', '<>', '<', '>', '<=', '>=', '=~', '!~'].includes(t.v)) {
        this.p++; l = { k: 'bin', op: t.v, l, r: this.add() };
      } else if (t.t === 'op' && ['!contains', '!startswith', '!endswith', '!has', '!contains_cs'].includes(t.v)) {
        this.p++; l = { k: 'bin', op: t.v, l, r: this.add() };
      } else if (t.t === 'op' && (t.v === '!in' || t.v === '!in~')) {
        this.p++; l = this.inList(l, true, t.v === '!in~');
      } else if (t.t === 'id') {
        const v = t.v.toLowerCase();
        if (['contains', 'contains_cs', 'startswith', 'endswith', 'has', 'has_cs', 'matches', 'hasprefix', 'has_any', 'has_all'].includes(v)) {
          if (v === 'matches') { this.p++; this.eatId('regex'); l = { k: 'bin', op: 'matches', l, r: this.add() }; }
          else if (v === 'has_any' || v === 'has_all') { this.p++; const r = this.inList(l, false, true) as any; l = { k: 'call', fn: v, args: [l, ...r.list] }; }
          else { this.p++; l = { k: 'bin', op: v, l, r: this.add() }; }
        } else if (v === 'in') { this.p++; const ci = this.eatOp('~'); l = this.inList(l, false, ci); }
        else if (v === 'between') {
          this.p++; this.expectOp('(');
          const lo = this.add(); this.expectOp('..'); const hi = this.add(); this.expectOp(')');
          l = { k: 'between', neg: false, e: l, lo, hi };
        } else if (v === 'not' && this.isId('between', 1)) {
          this.p += 2; this.expectOp('(');
          const lo = this.add(); this.expectOp('..'); const hi = this.add(); this.expectOp(')');
          l = { k: 'between', neg: true, e: l, lo, hi };
        } else break;
      } else break;
    }
    return l;
  }
  inList(e: Expr, neg: boolean, ci: boolean): Expr {
    this.expectOp('(');
    const list: Expr[] = [];
    if (!this.isOp(')')) { do list.push(this.expr()); while (this.eatOp(',')); }
    this.expectOp(')');
    return { k: 'in', neg, ci, e, list };
  }
  add(): Expr {
    let l = this.mul();
    while (this.isOp('+') || this.isOp('-')) { const op = this.next().v; l = { k: 'bin', op, l, r: this.mul() }; }
    return l;
  }
  mul(): Expr {
    let l = this.unary();
    while (this.isOp('*') || this.isOp('/') || this.isOp('%')) { const op = this.next().v; l = { k: 'bin', op, l, r: this.unary() }; }
    return l;
  }
  unary(): Expr {
    if (this.isOp('-')) { this.p++; return { k: 'un', op: '-', e: this.unary() }; }
    if (this.isId('not')) { this.p++; this.expectOp('('); const e = this.expr(); this.expectOp(')'); return { k: 'un', op: 'not', e }; }
    return this.postfix();
  }
  postfix(): Expr {
    let e = this.primary();
    for (;;) {
      if (this.isOp('[')) { this.p++; const i = this.expr(); this.expectOp(']'); e = { k: 'idx', e, i }; }
      else if (this.isOp('.') && this.peek(1).t === 'id') { this.p++; e = { k: 'idx', e, i: { k: 'lit', v: this.ident() } }; }
      else break;
    }
    return e;
  }
  primary(): Expr {
    const t = this.next();
    if (t.t === 'num') return { k: 'lit', v: t.n };
    if (t.t === 'ts') return { k: 'lit', v: t.n };
    if (t.t === 'str') return { k: 'lit', v: t.v };
    if (t.t === 'op' && t.v === '(') { const e = this.expr(); this.expectOp(')'); return e; }
    if (t.t === 'op' && t.v === '[') {
      const items: any[] = [];
      if (!this.isOp(']')) { do { const x = this.expr(); items.push(x); } while (this.eatOp(',')); }
      this.expectOp(']');
      return { k: 'call', fn: 'pack_array', args: items };
    }
    if (t.t === 'id') {
      const low = t.v.toLowerCase();
      if (low === 'true') return { k: 'lit', v: true };
      if (low === 'false') return { k: 'lit', v: false };
      if (low === 'null') return { k: 'lit', v: null };
      if (this.isOp('(')) {
        this.p++;
        const args: Expr[] = [];
        if (!this.isOp(')')) { do args.push(this.expr()); while (this.eatOp(',')); }
        this.expectOp(')');
        return { k: 'call', fn: low, args };
      }
      return { k: 'col', name: t.v };
    }
    throw new KqlError(`Syntax error near '${t.v || 'end of query'}'`);
  }
}

// ---------- evaluation ----------
interface Ctx { now: number; vars: Record<string, any>; }
const lc = (v: any) => (v == null ? '' : String(v).toLowerCase());
const tokensOf = (s: string) => lc(s).split(/[^a-z0-9]+/).filter(Boolean);

function toTime(v: any): number | null {
  if (v == null) return null;
  if (typeof v === 'number') return v;
  const d = Date.parse(v);
  return Number.isNaN(d) ? null : d;
}
const iso = (ms: number) => new Date(ms).toISOString();

function cmpVals(a: any, b: any): number {
  if (a == null && b == null) return 0;
  if (a == null) return -1;
  if (b == null) return 1;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  const ta = typeof a === 'string' && /^\d{4}-\d\d-\d\dT/.test(a), tb = typeof b === 'string' && /^\d{4}-\d\d-\d\dT/.test(b);
  if (ta && tb) return Date.parse(a) - Date.parse(b);
  if (typeof a === 'string' && typeof b === 'number' && !Number.isNaN(Number(a))) return Number(a) - b;
  if (typeof b === 'string' && typeof a === 'number' && !Number.isNaN(Number(b))) return a - Number(b);
  return String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0;
}

function ev(e: Expr, row: Row, ctx: Ctx): any {
  switch (e.k) {
    case 'lit': return e.v;
    case 'col': {
      if (e.name in row) return row[e.name];
      if (e.name in ctx.vars) return ctx.vars[e.name];
      const hit = Object.keys(row).find((k) => k.toLowerCase() === e.name.toLowerCase());
      if (hit) return row[hit];
      throw new KqlError(`Failed to resolve scalar expression named '${e.name}'`);
    }
    case 'idx': {
      const o = ev(e.e, row, ctx); const i = ev(e.i, row, ctx);
      let obj = o;
      if (typeof o === 'string') { try { obj = JSON.parse(o); } catch { return null; } }
      return obj == null ? null : obj[i] ?? null;
    }
    case 'un': {
      const v = ev(e.e, row, ctx);
      return e.op === '-' ? -v : !v;
    }
    case 'between': {
      const v = ev(e.e, row, ctx), lo = ev(e.lo, row, ctx), hi = ev(e.hi, row, ctx);
      const r = cmpVals(v, lo) >= 0 && cmpVals(v, hi) <= 0;
      return e.neg ? !r : r;
    }
    case 'in': {
      const v = ev(e.e, row, ctx);
      const r = e.list.some((x) => { const y = ev(x, row, ctx); return e.ci ? lc(v) === lc(y) : v === y || (v != null && y != null && String(v) === String(y)); });
      return e.neg ? !r : r;
    }
    case 'bin': {
      if (e.op === 'and') return !!ev(e.l, row, ctx) && !!ev(e.r, row, ctx);
      if (e.op === 'or') return !!ev(e.l, row, ctx) || !!ev(e.r, row, ctx);
      const a = ev(e.l, row, ctx), b = ev(e.r, row, ctx);
      switch (e.op) {
        case '==': return a === b || (a != null && b != null && typeof a !== typeof b && String(a) === String(b)) || (typeof a === 'string' && typeof b === 'string' && /^\d{4}-/.test(a) && a === b);
        case '!=': case '<>': return !(a === b || (a != null && b != null && String(a) === String(b)));
        case '=~': return lc(a) === lc(b);
        case '!~': return lc(a) !== lc(b);
        case '<': return cmpVals(a, b) < 0;
        case '>': return cmpVals(a, b) > 0;
        case '<=': return cmpVals(a, b) <= 0;
        case '>=': return cmpVals(a, b) >= 0;
        case 'contains': return lc(a).includes(lc(b));
        case '!contains': return !lc(a).includes(lc(b));
        case 'contains_cs': return String(a ?? '').includes(String(b));
        case '!contains_cs': return !String(a ?? '').includes(String(b));
        case 'startswith': return lc(a).startsWith(lc(b));
        case '!startswith': return !lc(a).startsWith(lc(b));
        case 'endswith': return lc(a).endsWith(lc(b));
        case '!endswith': return !lc(a).endsWith(lc(b));
        case 'has': { const t = tokensOf(a), w = tokensOf(b); return w.length > 0 && t.some((_, i) => w.every((x, j) => t[i + j] === x)); }
        case '!has': { const t = tokensOf(a), w = tokensOf(b); return !(w.length > 0 && t.some((_, i) => w.every((x, j) => t[i + j] === x))); }
        case 'has_cs': return String(a ?? '').split(/[^A-Za-z0-9]+/).includes(String(b));
        case 'hasprefix': return tokensOf(a).some((t) => t.startsWith(lc(b)));
        case 'matches': try { return new RegExp(String(b)).test(String(a ?? '')); } catch { throw new KqlError('Invalid regular expression: ' + b); }
        case '+': {
          if (typeof a === 'string' && /^\d{4}-/.test(a) && typeof b === 'number') return iso(Date.parse(a) + b);
          if (typeof a === 'string' || typeof b === 'string') return String(a ?? '') + String(b ?? '');
          return a + b;
        }
        case '-': {
          if (typeof a === 'string' && typeof b === 'string' && /^\d{4}-/.test(a) && /^\d{4}-/.test(b)) return Date.parse(a) - Date.parse(b);
          if (typeof a === 'string' && /^\d{4}-/.test(a) && typeof b === 'number') return iso(Date.parse(a) - b);
          return a - b;
        }
        case '*': return a * b;
        case '/': return b === 0 ? null : a / b;
        case '%': return a % b;
      }
      throw new KqlError('Unsupported operator ' + e.op);
    }
    case 'call': return callFn(e, row, ctx);
  }
}

const AGGS = new Set(['count', 'countif', 'dcount', 'dcountif', 'sum', 'sumif', 'avg', 'min', 'max', 'make_set', 'make_list', 'arg_max', 'arg_min', 'any', 'take_any', 'stdev', 'percentile']);

function callFn(e: Extract<Expr, { k: 'call' }>, row: Row, ctx: Ctx): any {
  if (AGGS.has(e.fn)) throw new KqlError(`Aggregation function '${e.fn}' is only valid inside summarize`);
  const a = e.args;
  const v = (i: number) => ev(a[i], row, ctx);
  switch (e.fn) {
    case 'ago': return iso(ctx.now - v(0));
    case 'now': return iso(ctx.now);
    case 'datetime': { const s = v(0); const t = toTime(s); if (t == null) throw new KqlError('Invalid datetime literal: ' + s); return iso(t); }
    case 'todatetime': { const t = toTime(v(0)); return t == null ? null : iso(t); }
    case 'timespan': case 'totimespan': return v(0);
    case 'tolower': return v(0) == null ? null : String(v(0)).toLowerCase();
    case 'toupper': return v(0) == null ? null : String(v(0)).toUpperCase();
    case 'strlen': return String(v(0) ?? '').length;
    case 'strcat': return a.map((_, i) => String(v(i) ?? '')).join('');
    case 'substring': return String(v(0) ?? '').substr(v(1), a[2] ? v(2) : undefined);
    case 'replace_string': return String(v(0) ?? '').split(String(v(1))).join(String(v(2)));
    case 'replace': case 'replace_regex': return String(v(2) ?? '').replace(new RegExp(String(v(0)), 'g'), String(v(1)));
    case 'trim': return String(v(1) ?? '').replace(new RegExp(`^(${v(0)})+|(${v(0)})+$`, 'g'), '');
    case 'split': return String(v(0) ?? '').split(String(v(1)));
    case 'extract': { const m = new RegExp(String(v(0))).exec(String(v(2) ?? '')); const g = v(1); return m ? (m[g] ?? null) : null; }
    case 'parse_json': case 'todynamic': { const x = v(0); if (typeof x !== 'string') return x; try { return JSON.parse(x); } catch { return null; } }
    case 'isempty': { const x = v(0); return x == null || x === ''; }
    case 'isnotempty': { const x = v(0); return !(x == null || x === ''); }
    case 'isnull': return v(0) == null;
    case 'isnotnull': return v(0) != null;
    case 'iff': case 'iif': return v(0) ? v(1) : v(2);
    case 'case': { for (let i = 0; i + 1 < a.length; i += 2) if (v(i)) return v(i + 1); return v(a.length - 1); }
    case 'coalesce': { for (let i = 0; i < a.length; i++) { const x = v(i); if (x != null && x !== '') return x; } return null; }
    case 'tostring': return v(0) == null ? '' : typeof v(0) === 'object' ? JSON.stringify(v(0)) : String(v(0));
    case 'toint': case 'tolong': { const n = parseInt(v(0), 10); return Number.isNaN(n) ? null : n; }
    case 'toreal': case 'todouble': { const n = parseFloat(v(0)); return Number.isNaN(n) ? null : n; }
    case 'tobool': return String(v(0)).toLowerCase() === 'true';
    case 'round': { const p = a[1] ? v(1) : 0; const f = 10 ** p; return Math.round(v(0) * f) / f; }
    case 'floor': return Math.floor(v(0));
    case 'ceiling': return Math.ceil(v(0));
    case 'abs': return Math.abs(v(0));
    case 'log': return Math.log(v(0));
    case 'sqrt': return Math.sqrt(v(0));
    case 'bin': case 'floor_bin': {
      const x = v(0), s = v(1);
      if (typeof x === 'number') return Math.floor(x / s) * s;
      const t = toTime(x); return t == null ? null : iso(Math.floor(t / s) * s);
    }
    case 'startofday': { const t = toTime(v(0)); return t == null ? null : iso(Math.floor(t / 86400000) * 86400000); }
    case 'startofhour': { const t = toTime(v(0)); return t == null ? null : iso(Math.floor(t / 3600000) * 3600000); }
    case 'hourofday': { const t = toTime(v(0)); return t == null ? null : new Date(t).getUTCHours(); }
    case 'dayofweek': { const t = toTime(v(0)); return t == null ? null : new Date(t).getUTCDay() * 86400000; }
    case 'datetime_diff': { const u = String(v(0)); const d = (toTime(v(1)) ?? 0) - (toTime(v(2)) ?? 0); const m = ({ second: 1000, minute: 60000, hour: 3600000, day: 86400000 } as any)[u] ?? 1; return Math.trunc(d / m); }
    case 'format_datetime': { const t = toTime(v(0)); return t == null ? null : iso(t).replace('T', ' ').slice(0, 19); }
    case 'array_length': { const x = v(0); return Array.isArray(x) ? x.length : null; }
    case 'array_index_of': { const x = v(0); return Array.isArray(x) ? x.indexOf(v(1)) : -1; }
    case 'set_has_element': { const x = v(0); return Array.isArray(x) && x.includes(v(1)); }
    case 'pack_array': return a.map((_, i) => v(i));
    case 'strcat_delim': return a.slice(1).map((_, i) => String(v(i + 1) ?? '')).join(String(v(0)));
    case 'base64_decode_tostring': try { return atob(String(v(0))); } catch { return null; }
    case 'ipv4_is_private': { const s = String(v(0) ?? ''); return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(s); }
    case 'has_any': { const x = v(0); return a.slice(1).some((_, i) => tokensOf(x).includes(lc(v(i + 1)))); }
    case 'has_all': { const x = v(0); return a.slice(1).every((_, i) => tokensOf(x).includes(lc(v(i + 1)))); }
    case 'toscalar': throw new KqlError('toscalar() is not supported; use let with a scalar literal');
  }
  throw new KqlError(`Unknown function '${e.fn}()'`);
}

// ---------- operators ----------
type Op =
  | { o: 'where'; e: Expr }
  | { o: 'project'; items: { name?: string; e: Expr }[] }
  | { o: 'project-away'; cols: string[] }
  | { o: 'project-keep'; cols: string[] }
  | { o: 'project-rename'; pairs: [string, string][] }
  | { o: 'extend'; items: { name?: string; e: Expr }[] }
  | { o: 'summarize'; aggs: { name?: string; e: Expr }[]; by: { name?: string; e: Expr }[] }
  | { o: 'sort'; keys: { e: Expr; desc: boolean }[] }
  | { o: 'top'; n: number; key: Expr; desc: boolean }
  | { o: 'take'; n: number }
  | { o: 'distinct'; cols: string[] }
  | { o: 'count' }
  | { o: 'getschema' }
  | { o: 'render'; kind: string }
  | { o: 'join'; kind: string; right: Pipeline; keys: [string, string][] }
  | { o: 'union'; right: Pipeline }
  | { o: 'mv-expand'; col: string };
interface Pipeline { source: string; ops: Op[] }

const nameOf = (e: Expr, i: number) => (e.k === 'col' ? e.name : `Column${i + 1}`);

function parseNamedList(p: Parser): { name?: string; e: Expr }[] {
  const items: { name?: string; e: Expr }[] = [];
  do {
    if (p.peek().t === 'id' && p.isOp('=', 1) && !p.isOp('=', 2)) {
      const name = p.ident(); p.expectOp('=');
      items.push({ name, e: p.expr() });
    } else items.push({ e: p.expr() });
  } while (p.eatOp(','));
  return items;
}

function parsePipeline(p: Parser): Pipeline {
  let source: string;
  if (p.isOp('(')) { throw new KqlError('Parenthesized sources must start with a table name'); }
  source = p.ident();
  const ops: Op[] = [];
  if (source.toLowerCase() === 'union') {
    const names: string[] = [];
    do names.push(p.ident()); while (p.eatOp(','));
    source = names[0];
    names.slice(1).forEach((n) => ops.push({ o: 'union', right: { source: n, ops: [] } }));
  }
  while (p.eatOp('|')) {
    const name = p.ident().toLowerCase();
    switch (name) {
      case 'where': case 'filter': ops.push({ o: 'where', e: p.expr() }); break;
      case 'project': ops.push({ o: 'project', items: parseNamedList(p) }); break;
      case 'project-away': case 'project-keep': { const cols: string[] = []; do cols.push(p.ident()); while (p.eatOp(',')); ops.push({ o: name as any, cols }); break; }
      case 'project-rename': { const pairs: [string, string][] = []; do { const n = p.ident(); p.expectOp('='); pairs.push([n, p.ident()]); } while (p.eatOp(',')); ops.push({ o: 'project-rename', pairs }); break; }
      case 'extend': ops.push({ o: 'extend', items: parseNamedList(p) }); break;
      case 'summarize': {
        const aggs = p.isId('by') ? [] : parseNamedList(p);
        let by: { name?: string; e: Expr }[] = [];
        if (p.eatId('by')) by = parseNamedList(p);
        ops.push({ o: 'summarize', aggs, by }); break;
      }
      case 'order by': case 'sort by': case 'order': case 'sort': {
        if (name === 'order' || name === 'sort') { if (!p.eatId('by')) throw new KqlError(`Expected 'by' after ${name}`); }
        const keys: { e: Expr; desc: boolean }[] = [];
        do {
          const e = p.expr(); let desc = true;
          if (p.eatId('asc')) desc = false; else p.eatId('desc');
          if (p.eatId('nulls')) { p.ident(); }
          keys.push({ e, desc });
        } while (p.eatOp(','));
        ops.push({ o: 'sort', keys }); break;
      }
      case 'top': {
        const n = p.next(); if (n.t !== 'num') throw new KqlError('top requires a row count');
        if (!p.eatId('by')) throw new KqlError("Expected 'by' in top");
        const key = p.expr(); let desc = true; if (p.eatId('asc')) desc = false; else p.eatId('desc');
        ops.push({ o: 'top', n: n.n!, key, desc }); break;
      }
      case 'take': case 'limit': { const n = p.next(); if (n.t !== 'num') throw new KqlError(`${name} requires a number`); ops.push({ o: 'take', n: n.n! }); break; }
      case 'distinct': { const cols: string[] = []; do cols.push(p.ident()); while (p.eatOp(',')); ops.push({ o: 'distinct', cols }); break; }
      case 'count': ops.push({ o: 'count' }); break;
      case 'getschema': ops.push({ o: 'getschema' }); break;
      case 'render': { const k = p.ident(); while (p.peek().t !== 'eof' && !p.isOp('|')) p.next(); ops.push({ o: 'render', kind: k }); break; }
      case 'mv-expand': ops.push({ o: 'mv-expand', col: p.ident() }); break;
      case 'union': { const right = p.isOp('(') ? (p.next(), (() => { const r = parsePipeline(p); p.expectOp(')'); return r; })()) : { source: p.ident(), ops: [] }; ops.push({ o: 'union', right }); break; }
      case 'join': {
        let kind = 'innerunique';
        if (p.eatId('kind')) { p.expectOp('='); kind = p.ident().toLowerCase(); }
        let right: Pipeline;
        if (p.eatOp('(')) { right = parsePipeline(p); p.expectOp(')'); } else right = { source: p.ident(), ops: [] };
        if (!p.eatId('on')) throw new KqlError("join requires 'on'");
        const keys: [string, string][] = [];
        do {
          const l = p.eatId('$left') ? (p.expectOp('.'), p.ident()) : p.ident();
          if (p.eatOp('==')) { const r = p.eatId('$right') ? (p.expectOp('.'), p.ident()) : p.ident(); keys.push([l, r]); }
          else keys.push([l, l]);
        } while (p.eatOp(','));
        ops.push({ o: 'join', kind, right, keys }); break;
      }
      default: throw new KqlError(`Unknown or unsupported operator '${name}'. Supported: where, project, extend, summarize, order by, top, take, distinct, count, join, union, mv-expand, project-away, project-rename, render, getschema`);
    }
  }
  return { source, ops };
}

function aggInit(e: Expr): { fn: string; args: Expr[] } {
  if (e.k !== 'call' || !AGGS.has(e.fn)) throw new KqlError('summarize requires aggregation functions (count(), dcount(), sum(), ...)');
  return { fn: e.fn, args: e.args };
}

function runAgg(fn: string, args: Expr[], rows: Row[], ctx: Ctx): any {
  const vals = (i = 0) => rows.map((r) => ev(args[i], r, ctx));
  switch (fn) {
    case 'count': return rows.length;
    case 'countif': return rows.filter((r) => ev(args[0], r, ctx)).length;
    case 'dcount': return new Set(vals().filter((x) => x != null).map((x) => JSON.stringify(x))).size;
    case 'dcountif': return new Set(rows.filter((r) => ev(args[1], r, ctx)).map((r) => JSON.stringify(ev(args[0], r, ctx)))).size;
    case 'sum': return vals().reduce((s, x) => s + (Number(x) || 0), 0);
    case 'sumif': return rows.filter((r) => ev(args[1], r, ctx)).reduce((s, r) => s + (Number(ev(args[0], r, ctx)) || 0), 0);
    case 'avg': { const v = vals().filter((x) => x != null).map(Number); return v.length ? Math.round((v.reduce((a, b) => a + b, 0) / v.length) * 1000) / 1000 : null; }
    case 'stdev': { const v = vals().map(Number); if (v.length < 2) return 0; const m = v.reduce((a, b) => a + b, 0) / v.length; return Math.round(Math.sqrt(v.reduce((a, b) => a + (b - m) ** 2, 0) / (v.length - 1)) * 1000) / 1000; }
    case 'percentile': { const v = vals().map(Number).sort((a, b) => a - b); const p = ev(args[1], rows[0] ?? {}, ctx); return v.length ? v[Math.min(v.length - 1, Math.ceil((p / 100) * v.length) - 1)] : null; }
    case 'min': return vals().reduce((m, x) => (x == null ? m : m == null || cmpVals(x, m) < 0 ? x : m), null as any);
    case 'max': return vals().reduce((m, x) => (x == null ? m : m == null || cmpVals(x, m) > 0 ? x : m), null as any);
    case 'make_set': return [...new Set(vals().filter((x) => x != null))].slice(0, args[1] ? ev(args[1], rows[0] ?? {}, ctx) : 1000);
    case 'make_list': return vals().filter((x) => x != null).slice(0, args[1] ? ev(args[1], rows[0] ?? {}, ctx) : 1000);
    case 'any': case 'take_any': return rows.length ? ev(args[0], rows[0], ctx) : null;
    case 'arg_max': case 'arg_min': {
      let best: Row | null = null, bv: any = null;
      for (const r of rows) { const x = ev(args[0], r, ctx); if (best === null || (fn === 'arg_max' ? cmpVals(x, bv) > 0 : cmpVals(x, bv) < 0)) { best = r; bv = x; } }
      return best;
    }
  }
}

function execOps(pl: Pipeline, tables: Tables, ctx: Ctx, stats: { scanned: number }): { rows: Row[]; cols: string[]; rendered?: string } {
  const lowerMap: Record<string, string> = {};
  Object.keys(tables).forEach((t) => (lowerMap[t.toLowerCase()] = t));
  let rows: Row[];
  let cols: string[];
  if (pl.source in ctx.vars && Array.isArray(ctx.vars[pl.source])) {
    rows = ctx.vars[pl.source]; cols = rows[0] ? Object.keys(rows[0]) : [];
  } else {
    const tn = lowerMap[pl.source.toLowerCase()];
    if (!tn) throw new KqlError(`'${pl.source}' : failed to resolve table or column expression named '${pl.source}'`);
    rows = tables[tn]; stats.scanned += rows.length;
    cols = rows[0] ? Object.keys(rows[0]).filter((c) => !c.startsWith('_')) : [];
  }
  let rendered: string | undefined;
  for (const op of pl.ops) {
    switch (op.o) {
      case 'where': rows = rows.filter((r) => !!ev(op.e, r, ctx)); break;
      case 'project': {
        const outCols = op.items.map((it, i) => it.name ?? nameOf(it.e, i));
        rows = rows.map((r) => { const n: Row = {}; op.items.forEach((it, i) => (n[outCols[i]] = ev(it.e, r, ctx))); if (r._id) n._id = r._id; return n; });
        cols = outCols; break;
      }
      case 'project-away': rows = rows.map((r) => { const n = { ...r }; op.cols.forEach((c) => delete n[c]); return n; }); cols = cols.filter((c) => !op.cols.includes(c)); break;
      case 'project-keep': rows = rows.map((r) => { const n: Row = {}; op.cols.forEach((c) => (n[c] = r[c])); if (r._id) n._id = r._id; return n; }); cols = op.cols; break;
      case 'project-rename': rows = rows.map((r) => { const n = { ...r }; op.pairs.forEach(([nw, old]) => { n[nw] = n[old]; delete n[old]; }); return n; }); cols = cols.map((c) => op.pairs.find((p) => p[1] === c)?.[0] ?? c); break;
      case 'extend': {
        const names = op.items.map((it, i) => it.name ?? nameOf(it.e, i));
        rows = rows.map((r) => { const n = { ...r }; op.items.forEach((it, i) => (n[names[i]] = ev(it.e, n, ctx))); return n; });
        names.forEach((n) => { if (!cols.includes(n)) cols.push(n); }); break;
      }
      case 'summarize': {
        const byNames = op.by.map((b, i) => b.name ?? nameOf(b.e, i));
        const aggNames = op.aggs.map((a, i) => a.name ?? (a.e.k === 'call' ? (a.e.fn === 'count' ? 'count_' : `${a.e.fn}_${a.e.args[0] && a.e.args[0].k === 'col' ? (a.e.args[0] as any).name : i}`) : `Column${i + 1}`));
        const groups = new Map<string, { key: any[]; rows: Row[] }>();
        for (const r of rows) {
          const key = op.by.map((b) => ev(b.e, r, ctx));
          const ks = JSON.stringify(key);
          let g = groups.get(ks); if (!g) groups.set(ks, (g = { key, rows: [] }));
          g.rows.push(r);
        }
        if (!op.by.length && groups.size === 0) groups.set('[]', { key: [], rows: [] });
        const defs = op.aggs.map((a) => aggInit(a.e));
        const out: Row[] = [];
        for (const g of groups.values()) {
          const n: Row = {};
          byNames.forEach((b, i) => (n[b] = g.key[i]));
          defs.forEach((d, i) => {
            const val = runAgg(d.fn, d.args, g.rows, ctx);
            if ((d.fn === 'arg_max' || d.fn === 'arg_min') && val && typeof val === 'object' && !Array.isArray(val)) {
              Object.entries(val).forEach(([k, x]) => { if (!k.startsWith('_') && !(k in n)) n[k] = x; });
            } else n[aggNames[i]] = val;
          });
          const ids = g.rows.map((r) => r._id).filter(Boolean);
          if (ids.length) n._ids = ids;
          out.push(n);
        }
        rows = out; cols = [...byNames, ...aggNames]; 
        if (op.aggs.some((a) => a.e.k === 'call' && (a.e.fn === 'arg_max' || a.e.fn === 'arg_min'))) cols = [...new Set(out.flatMap((r) => Object.keys(r).filter((k) => !k.startsWith('_'))))];
        break;
      }
      case 'sort': rows = [...rows].sort((a, b) => { for (const k of op.keys) { const c = cmpVals(ev(k.e, a, ctx), ev(k.e, b, ctx)); if (c) return k.desc ? -c : c; } return 0; }); break;
      case 'top': rows = [...rows].sort((a, b) => { const c = cmpVals(ev(op.key, a, ctx), ev(op.key, b, ctx)); return op.desc ? -c : c; }).slice(0, op.n); break;
      case 'take': rows = rows.slice(0, op.n); break;
      case 'distinct': { const seen = new Set<string>(); const out: Row[] = []; for (const r of rows) { const n: Row = {}; op.cols.forEach((c) => (n[c] = r[c])); const k = JSON.stringify(n); if (!seen.has(k)) { seen.add(k); out.push(n); } } rows = out; cols = op.cols; break; }
      case 'count': rows = [{ Count: rows.length }]; cols = ['Count']; break;
      case 'getschema': rows = cols.map((c, i) => ({ ColumnName: c, ColumnOrdinal: i, DataType: typeof (rows[0]?.[c]) === 'number' ? 'long' : 'string' })); cols = ['ColumnName', 'ColumnOrdinal', 'DataType']; break;
      case 'render': rendered = op.kind; break;
      case 'mv-expand': { const out: Row[] = []; for (const r of rows) { const v = r[op.col]; if (Array.isArray(v)) v.forEach((x) => out.push({ ...r, [op.col]: x })); else out.push(r); } rows = out; break; }
      case 'union': { const r = execOps(op.right, tables, ctx, stats); cols = [...new Set([...cols, ...r.cols])]; rows = [...rows, ...r.rows].map((x) => { const n: Row = { ...x }; cols.forEach((c) => { if (!(c in n)) n[c] = null; }); return n; }); break; }
      case 'join': {
        const r = execOps(op.right, tables, ctx, stats);
        const idx = new Map<string, Row[]>();
        for (const rr of r.rows) { const k = JSON.stringify(op.keys.map(([, rk]) => rr[rk])); (idx.get(k) ?? idx.set(k, []).get(k)!).push(rr); }
        if (!['inner', 'innerunique', 'leftouter', 'leftanti', 'leftsemi'].includes(op.kind)) throw new KqlError(`Unsupported join kind '${op.kind}'`);
        const out: Row[] = [];
        const rightExtra = r.cols.filter((c) => !op.keys.some(([, rk]) => rk === c));
        const seenLeft = new Set<string>();
        for (const l of rows) {
          const k = JSON.stringify(op.keys.map(([lk]) => l[lk]));
          // innerunique deduplicates the left side, not the right side.
          if (op.kind === 'innerunique') { if (seenLeft.has(k)) continue; seenLeft.add(k); }
          const m = idx.get(k);
          if (op.kind === 'leftanti') { if (!m) out.push(l); continue; }
          if (op.kind === 'leftsemi') { if (m) out.push(l); continue; }
          if (m) { for (const rr of m) { const n = { ...l }; rightExtra.forEach((c) => (n[c in l ? c + '1' : c] = rr[c])); out.push(n); } }
          else if (op.kind === 'leftouter') out.push({ ...l });
        }
        rows = out;
        if (!['leftanti', 'leftsemi'].includes(op.kind)) cols = [...cols, ...rightExtra.map((c) => (cols.includes(c) ? c + '1' : c))];
        break;
      }
    }
  }
  return { rows, cols, rendered };
}

export function runKql(query: string, tables: Tables, now: number): KqlResult {
  const t0 = performance.now();
  const stats = { scanned: 0 };
  const ctx: Ctx = { now, vars: {} };
  const toks = tokenize(query);
  const p = new Parser(toks);
  let result: ReturnType<typeof execOps> | null = null;
  while (p.peek().t !== 'eof') {
    if (p.eatId('let')) {
      const name = p.ident(); p.expectOp('=');
      // tabular let if starts with identifier that is a table followed by '|' or known var
      const save = p.p;
      const first = p.peek();
      const isTabular = first.t === 'id' && (Object.keys(tables).some((t) => t.toLowerCase() === first.v.toLowerCase()) || first.v in ctx.vars) && (p.isOp('|', 1) || p.isOp(';', 1) || p.peek(1).t === 'eof');
      if (isTabular) { const r = execOps(parsePipeline(p), tables, ctx, stats); ctx.vars[name] = r.rows; }
      else { p.p = save; ctx.vars[name] = ev(p.expr(), {}, ctx); }
      if (!p.eatOp(';')) { /* allow missing */ }
      continue;
    }
    if (p.eatOp(';')) continue;
    result = execOps(parsePipeline(p), tables, ctx, stats);
    if (!p.eatOp(';') && p.peek().t !== 'eof') throw new KqlError(`Unexpected '${p.peek().v}' — expected '|' or end of query`);
  }
  if (!result) throw new KqlError('Query is empty or contains only let statements');
  return { columns: result.cols, rows: result.rows, rendered: result.rendered, stats: { scanned: stats.scanned, returned: result.rows.length, ms: Math.max(1, Math.round(performance.now() - t0)) } };
}

export const KQL_DOC = `Supported KQL subset
Operators : where, project, project-away, project-rename, extend, summarize ... by, order by / sort by, top N by, take / limit, distinct, count, join kind=(inner|innerunique|leftouter|leftanti|leftsemi), union, mv-expand, getschema, render (ignored), let (scalar and tabular)
String ops: ==, !=, =~, contains, !contains, has, !has, startswith, endswith, matches regex, in, !in, has_any, has_all, between
Functions : ago, now, datetime, bin, startofday, hourofday, tostring, toint, tolower, toupper, strlen, strcat, substring, split, extract, replace_string, parse_json, iff, case, coalesce, isempty, isnotempty, round, array_length, ipv4_is_private, base64_decode_tostring
Aggregates: count, countif, dcount, dcountif, sum, sumif, avg, min, max, stdev, percentile, make_set, make_list, arg_max, arg_min, any
Not supported: externaldata, materialize, toscalar, series_*, ML plugins, user-defined functions, evaluate. Time is relative to the simulated clock.`;
