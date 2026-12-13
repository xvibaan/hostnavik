// HostNavik DOM+timer sandbox runner — original, staging only, 2026-12-13.
// Fix4 round: fix3 verifier ka intrinsic-tamper FAIL fix — internal array
// null-prototype hai, taaki Array/Object
// prototype par index accessor internal append/read/join ko na chhoo sake.
// Guest ko milne wale array (children/querySelectorAll) wapas asli
// Array.prototype ke saath jaate hain (iterable/map/push benign rahe).
// Fix3 round: fix2 verifier ke 6 bug fix —
//  (1) output log-trim linear: ek baar size hisaab, ek slice, ek stringify;
//  (2) snapshot byte-budget attr/text par bhi: kata hua dom
//      snapshotTruncated=true ke saath, dom=null nahi;
//  (3) internal handle guest ko nahi dikhta: random-naam one-shot slot
//      (host arm kare, pehli get par disarm), har handle method token-gated,
//      __hn_value/__hn_err/__hn_fire global hai hi nahi, bootstrap strict
//      isliye caller leak band, host function/stack leak nahi;
//  (4) snapshot/DOM intrinsic-tamper se surakshit: bootstrap asli intrinsic
//      capture karke Reflect.apply se chalata hai, manual JSON escaper,
//      for-of/spread/.call/.push jaisi tamperable raah bootstrap me nahi;
//  (5) class/attribute cap bypass band: setAttribute('class') class-cap se,
//      classList/className attribute-cap se guzarta hai;
//  (6) multi-arg log cap-check line banne se PEHLE: cumulative budget,
//      object arg bounded serializer se, badi line kabhi banti hi nahi.
// Saath me microtaskMode:'afterEvaluate' — microtask starvation vm-timeout
// se kat-ta hai, supervisor kill par dom nahi jaata (naapa gaya).
// Fix5 round (Team4): combined crate se jod — payload me seed DOM
// (Rust parser ka banaya, yahan dobara cap/validate hota hai), page URL,
// aur alag-alag inline script (shared deadline, ek ki galti dusri ko
// nahi rok-ti; timeout par aage ki script band). Snapshot ko bada
// budget + timeout par ek retry milta hai (load par 500ms katne wala
// kinara); phir bhi na bane to snapshotError='snapshot-timeout' saaf.
// Legacy {code} payload ka vyavhaar wahi hai.
// Fix7 status sach: status asal haalat bolta hai — 'ok' sirf saaf
// completion par (ordinary script/timer/listener galti browser-jaisi
// error-list me rehti hai, stage ok); budget khatam='timeout'; timer
// callback ya snapshot apni vm-timeout se kata='hang' (dom phir bhi
// milta hai); log-cap jaisi execution-kap='error'. Hang/cap kabhi
// 'ok' nahi bolta. Process-kill ka label supervisor/Rust layer ka hai
// ('killed'), runner khud kill nahi karta.
// Fix11 Team2 evidence jad: async callback (timer/listener/rAF/
// microtask) ka returned thenable bhi sync throw jaisa record hota
// hai (pendingAsync poll ko rokta hai, rejection timer/listener +
// asyncErrors me jaati hai); floating Promise.reject/async-IIFE
// host unhandledRejection se gin kar record banta hai, baad me
// handle ho jaye to rejectionHandled se hat jata hai. Timer/
// listener/async galti, kata snapshot, unsettled timer/async, aur
// saari script fail (scriptsRun 0) ab 'ok' nahi bolte — dom/logs
// phir bhi milte hain. Guest output forge nahi kar sakta: record
// sirf bootstrap/host likhta hai, handle token-gated barkarar hai.
// Sach note: Node vm akela security boundary nahi hai. Bahar ki bandish
// supervisor.py deta hai. Ye Chromium-grade sandbox nahi, parity daava nahi.
'use strict';
const vm = require('node:vm');
const crypto = require('node:crypto');

function bootstrap(bridge, token, slotName, pageUrl) {
  'use strict';
  const MAX_NODES = 500;
  const MAX_TIMERS = 100;
  const MAX_TEXT = 4096;
  const MAX_INTERVAL_FIRES = 1000;
  const MAX_LISTENERS_PER_EL = 100;
  const MAX_LISTENERS_TOTAL = 1000;
  const MAX_ATTRS_PER_EL = 32;
  const MAX_CLASSES = 64;
  const MAX_CLASSLIST_ARGS = 8192;
  const MAX_LOG_ENTRIES = 20000;
  const MAX_LOG_BYTES = 180000;
  const MAX_SNAPSHOT_BYTES = 240000;
  const MAX_RESULT_ESCAPED = 8192;

  // --- Asli intrinsic capture (guest baad me prototype badle to be-asar) ---
  const _apply = Reflect.apply;
  const _String = String;
  const _Number = Number;
  const _Error = Error;
  const _TypeError = TypeError;
  const _SyntaxError = SyntaxError;
  const _Map = Map;
  const _WeakMap = WeakMap;
  const _Set = Set;
  const _Promise = Promise;
  const _freeze = Object.freeze;
  const _defineProperty = Object.defineProperty;
  const _setProto = Object.setPrototypeOf;
  const _ArrayProto = Array.prototype;
  const _getOwnDesc = Object.getOwnPropertyDescriptor;
  const _hasOwn = Object.prototype.hasOwnProperty;
  const _objToString = Object.prototype.toString;
  const _isArray = Array.isArray;
  const _arrJoin = Array.prototype.join;
  const _mapGet = _Map.prototype.get;
  const _mapSet = _Map.prototype.set;
  const _mapHas = _Map.prototype.has;
  const _mapDelete = _Map.prototype.delete;
  const _mapForEach = _Map.prototype.forEach;
  const _mapSizeGet = _getOwnDesc(_Map.prototype, 'size').get;
  const _wmGet = _WeakMap.prototype.get;
  const _wmSet = _WeakMap.prototype.set;
  const _wmHas = _WeakMap.prototype.has;
  const _setHas = _Set.prototype.has;
  const _setAdd = _Set.prototype.add;
  const _strSlice = String.prototype.slice;
  const _strLower = String.prototype.toLowerCase;
  const _strUpper = String.prototype.toUpperCase;
  const _charCodeAt = String.prototype.charCodeAt;
  const _strValueOf = String.prototype.valueOf;
  const _numValueOf = Number.prototype.valueOf;
  const _boolValueOf = Boolean.prototype.valueOf;
  const _reExec = RegExp.prototype.exec;
  const _fnToString = Function.prototype.toString;
  const _promiseResolve = _Promise.resolve;
  const _promiseThen = _Promise.prototype.then;
  let _symbolDescGet = null;
  try { _symbolDescGet = _getOwnDesc(Symbol.prototype, 'description').get; }
  catch { _symbolDescGet = null; }
  const C = (fn, obj, args) => _apply(fn, obj, args);
  const sliceStr = (s, a, b) => C(_strSlice, s, b === undefined ? [a] : [a, b]);
  const codeAt = (s, i) => C(_charCodeAt, s, [i]);
  // Internal array hamesha null-prototype: guest Array/Object prototype
  // par index accessor/data laga de to bhi internal append/read/join
  // us tak pahunche hi nahi (prototype hai hi nahi, own element banta
  // hai). Append sirf arr() wale array par hota hai — audit: append ke
  // saare target arr()/classListOf/children/listener/error array hain.
  // defineProperty-append jaan-bujh kar NAHI: descriptor object guest
  // ke Object.prototype 'get'/'set' accessor utha leta hai (naapa gaya
  // FAIL), aur snapshot parts par woh slow bhi hai (500ms snapshot
  // timeout load me naapa gaya). Null-prototype hi asal bandish hai.
  const arr = () => { const a = []; _setProto(a, null); return a; };
  const append = (a, v) => { a[a.length] = v; };
  // Guest ko dene se pehle asli Array.prototype wapas: children/
  // querySelectorAll par for-of/spread/map/push benign chale. Bharna
  // null-prototype par hua, isliye har index own hai; prototype
  // accessor own element ko chhoo nahi sakta.
  const guestArr = (a) => { _setProto(a, _ArrayProto); return a; };

  // Error stack me host file path/frame na dikhe; guest badal na sake.
  try {
    _defineProperty(_Error, 'prepareStackTrace', {
      value: (e) => _String((e && e.name) || 'Error') + ': ' +
                    _String((e && e.message) || e),
      writable: false, configurable: false,
    });
  } catch { /* na lage to purana vyavhaar, kami report me */ }

  let nodeCount = 0;
  // Fix14 kata-saboot latch: DOM cap (node/attr/class/text/title)
  // par kata hissa guest try/catch se chhupa nahi sakta — cap
  // lagte hi latch sach, snapshotTruncated sach, status ok nahi.
  // Exact-fit (500 node/32 attr/4096 text) kata nahi hai.
  let domTruncated = false;
  let listenerTotal = 0;
  let nextTimerId = 1;
  let docTitle = '';
  let logEntries = 0;
  let logBytes = 0;
  let logCapHits = 0; // host ko pollJson se; guest catch kar le tab bhi sach
  const timers = new _Map();
  const timerErrors = arr();
  const listenerErrors = arr();
  const asyncErrors = arr();
  let pendingAsync = 0;
  const priv = new _WeakMap();

  // --- Chhote tamper-proof helper ---
  function isSpaceCode(c) {
    return c === 32 || (c >= 9 && c <= 13) || c === 160 || c === 5760 ||
      (c >= 8192 && c <= 8202) || c === 8232 || c === 8233 || c === 8239 ||
      c === 8287 || c === 12288 || c === 65279;
  }
  function tokenize(s) {
    const out = arr();
    let start = -1;
    for (let i = 0; i <= s.length; i++) {
      const sp = i === s.length || isSpaceCode(codeAt(s, i));
      if (!sp && start < 0) start = i;
      if (sp && start >= 0) { append(out, sliceStr(s, start, i)); start = -1; }
    }
    return out;
  }
  function arrIndex(a, v) {
    for (let i = 0; i < a.length; i++) if (a[i] === v) return i;
    return -1;
  }
  function dedupe(a) {
    const out = arr();
    for (let i = 0; i < a.length; i++) {
      if (arrIndex(out, a[i]) < 0) append(out, a[i]);
    }
    return out;
  }
  function arrRemoveAt(a, i) {
    for (let j = i; j < a.length - 1; j++) a[j] = a[j + 1];
    a.length = a.length - 1;
  }
  function copyArr(a) {
    const out = arr();
    for (let i = 0; i < a.length; i++) append(out, a[i]);
    return out;
  }
  // JSON string escaper (manual: toJSON/prototype tamper be-asar).
  const HEX = '0123456789abcdef';
  function escSeq(c) {
    if (c === 34) return '\\"';
    if (c === 92) return '\\\\';
    if (c === 8) return '\\b';
    if (c === 9) return '\\t';
    if (c === 10) return '\\n';
    if (c === 12) return '\\f';
    if (c === 13) return '\\r';
    return '\\u' + HEX[(c >> 12) & 15] + HEX[(c >> 8) & 15] +
           HEX[(c >> 4) & 15] + HEX[c & 15];
  }
  function q(s) {
    // Concat raasta (parts array nahi): escape-heavy string par tez.
    // ASCII fast-path s[i] se (primitive index, prototype chhoota nahi);
    // codeAt sirf control/surrogate par.
    let out = '"';
    let start = 0;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch === '"' || ch === '\\') {
        out += sliceStr(s, start, i) + (ch === '"' ? '\\"' : '\\\\');
        start = i + 1;
      } else if (ch < ' ' || (ch >= '\ud800' && ch <= '\udfff')) {
        const c = codeAt(s, i);
        if (c >= 0xd800 && c <= 0xdbff) {
          const n = i + 1 < s.length ? codeAt(s, i + 1) : 0;
          if (n >= 0xdc00 && n <= 0xdfff) { i++; continue; }
        }
        out += sliceStr(s, start, i) + escSeq(c);
        start = i + 1;
      }
    }
    return out + sliceStr(s, start) + '"';
  }
  // q(s) ke UTF-8 byte (bina quotes ke): budget hisaab ke liye.
  function escByteLen(s) {
    let n = 0;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch >= ' ' && ch < '\u0080' && ch !== '"' && ch !== '\\') { n += 1; continue; }
      const c = codeAt(s, i);
      if (c === 34 || c === 92) n += 2;
      else if (c < 32) n += (c === 8 || c === 9 || c === 10 || c === 12 || c === 13) ? 2 : 6;
      else if (c < 128) n += 1;
      else if (c < 2048) n += 2;
      else if (c >= 0xd800 && c <= 0xdbff) {
        const nx = i + 1 < s.length ? codeAt(s, i + 1) : 0;
        if (nx >= 0xdc00 && nx <= 0xdfff) { n += 4; i++; } else n += 6;
      } else if (c >= 0xdc00 && c <= 0xdfff) n += 6;
      else n += 3;
    }
    return n;
  }
  // s ka sabse bada prefix jiska escaped byte-length maxEsc ke andar ho.
  function fitStr(s, maxEsc) {
    if (maxEsc <= 0) return '';
    let n = 0;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch >= ' ' && ch < '\u0080' && ch !== '"' && ch !== '\\') {
        if (n + 1 > maxEsc) return sliceStr(s, 0, i);
        n += 1;
        continue;
      }
      const c = codeAt(s, i);
      let w;
      let adv = 1;
      if (c === 34 || c === 92) w = 2;
      else if (c < 32) w = (c === 8 || c === 9 || c === 10 || c === 12 || c === 13) ? 2 : 6;
      else if (c < 128) w = 1;
      else if (c < 2048) w = 2;
      else if (c >= 0xd800 && c <= 0xdbff) {
        const nx = i + 1 < s.length ? codeAt(s, i + 1) : 0;
        if (nx >= 0xdc00 && nx <= 0xdfff) { w = 4; adv = 2; } else w = 6;
      } else if (c >= 0xdc00 && c <= 0xdfff) w = 6;
      else w = 3;
      if (n + w > maxEsc) return sliceStr(s, 0, i);
      n += w;
      i += adv - 1;
    }
    return s;
  }
  function capText(s) {
    const str = _String(s);
    if (str.length > MAX_TEXT) domTruncated = true;
    return sliceStr(str, 0, MAX_TEXT);
  }
  function errMessage(e) {
    try { return fitStr(_String((e && e.message) || e), 512); }
    catch { return 'guest-threw'; }
  }
  function recordCallbackError(kind, e, isAsync) {
    const msg = fitStr(errMessage(e), 256);
    const list = kind === 'listener' ? listenerErrors : timerErrors;
    if (list.length < 20) append(list, msg);
    if (isAsync && asyncErrors.length < 20) append(asyncErrors, msg);
  }
  // Callback ka return value: thenable ho to asli Promise.resolve se
  // assimilate karke rejection pakdo. Evil then-getter/then bhi
  // assimilation job me rejection banta hai, host par throw nahi.
  // Non-thenable object ek microtask pending rehta hai, phir saaf.
  // Pending rehne wala async kaam poll ko deadline tak rokta hai —
  // aadha kaam 'settled ok' nahi bolta.
  function trackReturn(ret, kind) {
    if (!ret || (typeof ret !== 'object' && typeof ret !== 'function')) return;
    pendingAsync++;
    let p;
    try { p = C(_promiseResolve, _Promise, [ret]); }
    catch (e) { pendingAsync--; recordCallbackError(kind, e, true); return; }
    C(_promiseThen, p, [
      () => { pendingAsync--; },
      (e) => {
        pendingAsync--;
        // Fix12: reject-reason khud thenable ho to asal message
        // [object Object] me kho jata tha. Reason ko asli
        // Promise.resolve se assimilate karo (depth bandhi,
        // pendingAsync gin kar) — settle ho ya reject, asal
        // message record hota hai; kabhi settle na ho to
        // unsettled label sach bolta hai, ok nahi banta.
        assimilateReason(kind, e, 0);
      },
    ]);
  }
  function assimilateReason(kind, e, depth) {
    let thenFn = null;
    try {
      if (e && (typeof e === 'object' || typeof e === 'function') &&
          !(e && e.message)) thenFn = e.then;
    } catch { thenFn = null; }
    if (typeof thenFn !== 'function' || depth >= 3) {
      recordCallbackError(kind, e, true);
      return;
    }
    pendingAsync++;
    let p;
    try { p = C(_promiseResolve, _Promise, [e]); }
    catch (err) { pendingAsync--; recordCallbackError(kind, err, true); return; }
    C(_promiseThen, p, [
      (v) => { pendingAsync--; assimilateReason(kind, v, depth + 1); },
      (err) => { pendingAsync--; assimilateReason(kind, err, depth + 1); },
    ]);
  }
  function privOf(el) {
    const p = C(_wmGet, priv, [el]);
    if (!p) throw new _TypeError('not a node');
    return p;
  }
  function classListOf(p) {
    const v = C(_mapGet, p.attrs, ['class']);
    if (!v) return arr();
    const toks = tokenize(v);
    const out = arr();
    for (let i = 0; i < toks.length; i++) append(out, sliceStr(toks[i], 0, 64));
    return dedupe(out);
  }
  function checkClassToken(c) {
    const s = _String(c);
    if (!s) throw new _SyntaxError('classList: invalid token');
    for (let i = 0; i < s.length; i++) {
      if (isSpaceCode(codeAt(s, i))) throw new _SyntaxError('classList: invalid token');
    }
    if (s.length > 64) domTruncated = true;
    return sliceStr(s, 0, 64);
  }
  // Class value (setAttribute/className) ke distinct token, cap ke saath.
  function classTokensOfValue(v) {
    const toks = dedupe(tokenize(capText(v)));
    const out = arr();
    for (let i = 0; i < toks.length; i++) append(out, checkClassToken(toks[i]));
    const dd = dedupe(out);
    if (dd.length > MAX_CLASSES) { domTruncated = true; throw new _Error('class-cap'); }
    return dd;
  }
  function saveClasses(p, a) {
    if (a.length > MAX_CLASSES) { domTruncated = true; throw new _Error('class-cap'); }
    if (a.length === 0) { C(_mapDelete, p.attrs, ['class']); return; }
    if (!C(_mapHas, p.attrs, ['class']) &&
        C(_mapSizeGet, p.attrs, []) >= MAX_ATTRS_PER_EL) {
      { domTruncated = true; throw new _Error('attribute-cap'); }
    }
    C(_mapSet, p.attrs, ['class', C(_arrJoin, a, [' '])]);
  }
  function attrName(name) {
    return C(_strLower, sliceStr(_String(name), 0, 64), []);
  }
  function setAttr(p, name, value) {
    if (_String(name).length > 64) domTruncated = true;
    const n = attrName(name);
    if (!n) throw new _SyntaxError('setAttribute: naam khaali');
    const isNew = !C(_mapHas, p.attrs, [n]);
    if (isNew && C(_mapSizeGet, p.attrs, []) >= MAX_ATTRS_PER_EL) {
      { domTruncated = true; throw new _Error('attribute-cap'); }
    }
    if (n === 'class') classTokensOfValue(value); // class-cap jaanch, phir hi likho
    C(_mapSet, p.attrs, [n, capText(value)]);
  }

  class El {
    constructor(tag) {
      if (nodeCount >= MAX_NODES) { domTruncated = true; throw new _Error('dom-node-cap'); }
      if (_String(tag).length > 32) domTruncated = true;
      nodeCount++;
      C(_wmSet, priv, [this, {
        tag: C(_strUpper, sliceStr(_String(tag), 0, 32), []), nodeType: 1,
        children: arr(), parent: null, text: '',
        attrs: new _Map(), listeners: new _Map(), listenerCount: 0,
      }]);
    }
    get tagName() { return privOf(this).tag; }
    set tagName(_v) { throw new _TypeError('tagName: read-only'); }
    get nodeType() { return 1; }
    set nodeType(_v) { throw new _TypeError('nodeType: read-only'); }
    get children() { return guestArr(copyArr(privOf(this).children)); }
    set children(_v) { throw new _TypeError('children: read-only'); }
    get parentNode() { return privOf(this).parent; }
    set parentNode(_v) { throw new _TypeError('parentNode: read-only'); }
    get id() { return C(_mapGet, privOf(this).attrs, ['id']) || ''; }
    set id(v) { setAttr(privOf(this), 'id', v); }
    get className() { return C(_mapGet, privOf(this).attrs, ['class']) || ''; }
    set className(v) {
      const p = privOf(this);
      classTokensOfValue(v); // class-cap jaanch pehle, state tabhi badle
      if (!C(_mapHas, p.attrs, ['class']) &&
          C(_mapSizeGet, p.attrs, []) >= MAX_ATTRS_PER_EL) {
        { domTruncated = true; throw new _Error('attribute-cap'); }
      }
      C(_mapSet, p.attrs, ['class', capText(v)]);
    }
    get classList() {
      const p = privOf(this);
      return _freeze({
        add: (...cs) => {
          if (cs.length > MAX_CLASSLIST_ARGS) { domTruncated = true; throw new _Error('class-cap'); }
          const a = classListOf(p);
          for (let i = 0; i < cs.length; i++) {
            const t = checkClassToken(cs[i]);
            if (arrIndex(a, t) < 0) {
              if (a.length >= MAX_CLASSES) { domTruncated = true; throw new _Error('class-cap'); }
              append(a, t);
            }
          }
          saveClasses(p, a);
        },
        remove: (...cs) => {
          if (cs.length > MAX_CLASSLIST_ARGS) { domTruncated = true; throw new _Error('class-cap'); }
          const drop = arr();
          for (let i = 0; i < cs.length; i++) {
            append(drop, sliceStr(_String(cs[i]), 0, 64));
          }
          const a = classListOf(p);
          const out = arr();
          for (let i = 0; i < a.length; i++) {
            if (arrIndex(drop, a[i]) < 0) append(out, a[i]);
          }
          saveClasses(p, out);
        },
        contains: (c) => arrIndex(classListOf(p), sliceStr(_String(c), 0, 64)) >= 0,
        toggle: (c, force) => {
          const t = checkClassToken(c);
          const a = classListOf(p);
          const i = arrIndex(a, t);
          const want = force === undefined ? i < 0 : !!force;
          if (want && i < 0) {
            if (a.length >= MAX_CLASSES) { domTruncated = true; throw new _Error('class-cap'); }
            append(a, t);
            saveClasses(p, a);
            return true;
          }
          if (!want && i >= 0) { arrRemoveAt(a, i); saveClasses(p, a); return false; }
          return want;
        },
      });
    }
    get textContent() {
      const parts = arr();
      const stack = arr(); append(stack, this);
      while (stack.length) {
        const node = stack[stack.length - 1];
        stack.length = stack.length - 1;
        const p = privOf(node);
        if (p.text) append(parts, p.text);
        for (let i = p.children.length - 1; i >= 0; i--) {
          append(stack, p.children[i]);
        }
      }
      return C(_arrJoin, parts, ['']);
    }
    set textContent(v) {
      const p = privOf(this);
      for (let i = 0; i < p.children.length; i++) privOf(p.children[i]).parent = null;
      p.children = arr();
      p.text = capText(v);
    }
    setAttribute(name, value) { setAttr(privOf(this), name, value); }
    getAttribute(name) {
      const v = C(_mapGet, privOf(this).attrs, [attrName(name)]);
      return v === undefined ? null : v;
    }
    hasAttribute(name) { return C(_mapHas, privOf(this).attrs, [attrName(name)]); }
    removeAttribute(name) { C(_mapDelete, privOf(this).attrs, [attrName(name)]); }
    appendChild(child) {
      const p = privOf(this);
      if (!child || !C(_wmHas, priv, [child])) {
        throw new _TypeError('appendChild: not a node');
      }
      for (let n = this; n; n = privOf(n).parent) {
        if (n === child) {
          const e = new _Error('appendChild: cycle');
          // Descriptor null-prototype: Object.prototype par 'get'/'set'
          // accessor ho to bhi descriptor saaf padhe.
          const nameDesc = { value: 'HierarchyRequestError', writable: true,
            enumerable: false, configurable: true };
          _setProto(nameDesc, null);
          _defineProperty(e, 'name', nameDesc);
          throw e;
        }
      }
      const cp = privOf(child);
      if (cp.parent) {
        const pp = privOf(cp.parent);
        const i = arrIndex(pp.children, child);
        if (i >= 0) arrRemoveAt(pp.children, i);
      }
      cp.parent = this;
      append(p.children, child);
      return child;
    }
    removeChild(child) {
      const p = privOf(this);
      const i = arrIndex(p.children, child);
      if (i < 0) throw new _Error('removeChild: not a child');
      arrRemoveAt(p.children, i);
      privOf(child).parent = null;
      return child;
    }
    addEventListener(type, fn) {
      if (typeof fn !== 'function') throw new _TypeError('addEventListener: fn chahiye');
      const p = privOf(this);
      if (p.listenerCount >= MAX_LISTENERS_PER_EL ||
          listenerTotal >= MAX_LISTENERS_TOTAL) {
        throw new _Error('listener-cap');
      }
      const t = sliceStr(_String(type), 0, 64);
      let a = C(_mapGet, p.listeners, [t]);
      if (!a) { a = arr(); C(_mapSet, p.listeners, [t, a]); }
      append(a, fn);
      p.listenerCount++; listenerTotal++;
    }
    removeEventListener(type, fn) {
      const p = privOf(this);
      const a = C(_mapGet, p.listeners, [sliceStr(_String(type), 0, 64)]) || arr();
      const i = arrIndex(a, fn);
      if (i >= 0) { arrRemoveAt(a, i); p.listenerCount--; listenerTotal--; }
    }
    dispatchEvent(ev) {
      const p = privOf(this);
      const type = sliceStr(_String(ev && ev.type), 0, 64);
      const event = { type, target: this, preventDefault() {}, stopPropagation() {} };
      const a = copyArr(C(_mapGet, p.listeners, [type]) || arr());
      for (let i = 0; i < a.length; i++) {
        try { trackReturn(_apply(a[i], this, [event]), 'listener'); }
        catch (e) { recordCallbackError('listener', e, false); }
      }
      return true;
    }
    click() { this.dispatchEvent({ type: 'click' }); }
    querySelector(sel) { const r = queryAll(this, sel); return r.length ? r[0] : null; }
    querySelectorAll(sel) { return queryAll(this, sel); }
  }

  class TextNode {
    constructor(text) {
      if (nodeCount >= MAX_NODES) { domTruncated = true; throw new _Error('dom-node-cap'); }
      nodeCount++;
      C(_wmSet, priv, [this, {
        tag: '#text', nodeType: 3, children: arr(), parent: null,
        text: capText(text), attrs: new _Map(), listeners: new _Map(),
        listenerCount: 0,
      }]);
    }
    get nodeType() { return 3; }
    set nodeType(_v) { throw new _TypeError('nodeType: read-only'); }
    get children() { return []; }
    get parentNode() { return privOf(this).parent; }
    set parentNode(_v) { throw new _TypeError('parentNode: read-only'); }
    get textContent() { return privOf(this).text; }
    set textContent(v) { privOf(this).text = capText(v); }
  }

  function matches(el, sel) {
    const p = privOf(el);
    const m = C(_reExec, /^([a-zA-Z][\w-]*)?([#.])([\w-]+)$/, [sel]);
    if (m) {
      if (m[1] && p.tag !== C(_strUpper, m[1], [])) return false;
      return m[2] === '#'
        ? (C(_mapGet, p.attrs, ['id']) || '') === m[3]
        : arrIndex(classListOf(p), m[3]) >= 0;
    }
    if (C(_reExec, /^[a-zA-Z][\w-]*$/, [sel])) {
      return p.tag === C(_strUpper, sel, []);
    }
    throw new _Error('unsupported-selector: ' + sliceStr(sel, 0, 64));
  }
  function queryAll(root, sel) {
    const s = _String(sel);
    if (s.length > 256) throw new _Error('unsupported-selector: too-long');
    const out = arr();
    const seen = new _Set();
    const stack = arr();
    const rc = privOf(root).children;
    for (let i = rc.length - 1; i >= 0; i--) append(stack, rc[i]);
    while (stack.length) {
      const node = stack[stack.length - 1];
      stack.length = stack.length - 1;
      if (C(_setHas, seen, [node])) continue;
      C(_setAdd, seen, [node]);
      const p = privOf(node);
      if (p.nodeType === 1 && matches(node, s)) append(out, node);
      for (let i = p.children.length - 1; i >= 0; i--) {
        append(stack, p.children[i]);
      }
    }
    return guestArr(out);
  }
  function findById(root, id) {
    const want = sliceStr(_String(id), 0, 8192);
    const seen = new _Set();
    const stack = arr();
    const rc = privOf(root).children;
    for (let i = rc.length - 1; i >= 0; i--) append(stack, rc[i]);
    while (stack.length) {
      const node = stack[stack.length - 1];
      stack.length = stack.length - 1;
      if (C(_setHas, seen, [node])) continue;
      C(_setAdd, seen, [node]);
      const p = privOf(node);
      if (p.nodeType === 1 && C(_mapGet, p.attrs, ['id']) === want) return node;
      for (let i = p.children.length - 1; i >= 0; i--) {
        append(stack, p.children[i]);
      }
    }
    return null;
  }

  const documentElement = new El('html');
  const head = new El('head');
  const body = new El('body');
  documentElement.appendChild(head);
  documentElement.appendChild(body);

  const document = _freeze({
    documentElement, head, body,
    get title() { return docTitle; },
    set title(v) {
      if (_String(v).length > 256) domTruncated = true;
      docTitle = sliceStr(capText(v), 0, 256);
    },
    createElement(tag) { return new El(tag); },
    createTextNode(text) { return new TextNode(text); },
    getElementById(id) { return findById(documentElement, id); },
    querySelector(sel) {
      const r = queryAll(documentElement, sel);
      return r.length ? r[0] : null;
    },
    querySelectorAll(sel) { return queryAll(documentElement, sel); },
  });

  function addTimer(fn, delay, args, interval) {
    if (typeof fn !== 'function') {
      throw new _TypeError('timer: function chahiye, string code band hai');
    }
    if (C(_mapSizeGet, timers, []) >= MAX_TIMERS) throw new _Error('timer-cap');
    let d = _Number(delay);
    if (d !== d) d = 0;
    const lo = interval ? 5 : 0;
    if (d < lo) d = lo;
    if (d > 60000) d = 60000;
    const id = nextTimerId++;
    C(_mapSet, timers, [id, { fn, args: copyArr(args), interval, fires: 0 }]);
    bridge.schedule(id, d);
    return id;
  }
  function clearTimer(id) {
    const n = _Number(id);
    if (C(_mapDelete, timers, [n])) bridge.cancel(n);
  }

  globalThis.window = globalThis;
  globalThis.document = document;
  globalThis.navigator = _freeze({ userAgent: 'HostNavik-staging' });
  globalThis.location = _freeze({
    href: (typeof pageUrl === 'string' && pageUrl.length <= 2048)
      ? pageUrl : 'about:blank',
  });
  globalThis.performance = _freeze({ now: () => bridge.now() });
  globalThis.setTimeout = (fn, delay, ...args) => addTimer(fn, delay, args, false);
  globalThis.setInterval = (fn, delay, ...args) => addTimer(fn, delay, args, true);
  globalThis.clearTimeout = clearTimer;
  globalThis.clearInterval = clearTimer;
  globalThis.requestAnimationFrame =
    (fn) => addTimer(() => fn(bridge.now()), 16, [], false);
  globalThis.cancelAnimationFrame = clearTimer;
  globalThis.queueMicrotask = (fn) => {
    if (typeof fn !== 'function') throw new _TypeError('queueMicrotask: fn chahiye');
    const p = C(_promiseThen, C(_promiseResolve, _Promise, []),
      [() => { trackReturn(fn(), 'timer'); }]);
    C(_promiseThen, p, [undefined, (e) => {
      recordCallbackError('timer', e, false);
    }]);
  };

  // --- Console log: cap-check line banne se pehle, object bounded serializer ---
  function boundedJson(x, cap) {
    // Parts concat se, ancestor chain linked-list se: per-arg array
    // allocation nahi (100k object-arg log CPU seema naapi gayi thi).
    let out = '';
    let len = 0;
    let stopped = false;
    const add = (str) => {
      if (stopped) return;
      if (len + str.length > cap) {
        out += sliceStr(str, 0, cap - len);
        len = cap;
        stopped = true;
      } else {
        out += str;
        len += str.length;
      }
    };
    const serVal = (v, depth, ancestors) => {
      if (stopped) return;
      if (v === null) { add('null'); return; }
      const t = typeof v;
      if (t === 'string') {
        add(q(v.length > cap + 2 ? sliceStr(v, 0, cap + 2) : v));
        return;
      }
      if (t === 'number') {
        add(v !== v || v === Infinity || v === -Infinity ? 'null' : _String(v));
        return;
      }
      if (t === 'boolean') { add(v ? 'true' : 'false'); return; }
      if (t !== 'object') { add('null'); return; }
      // Wrapper object (new Number/String/Boolean) asli value se.
      // Tag pehle jaancho: aam object par teen throwing valueOf try
      // nahi hote. Tag spoof ho to valueOf throw karke aage girta hai.
      const tag = C(_objToString, v, []);
      if (tag === '[object Number]') {
        try { add(_String(C(_numValueOf, v, []))); return; } catch { /* aage */ }
      } else if (tag === '[object String]') {
        try {
          const str = C(_strValueOf, v, []);
          add(q(str.length > cap + 2 ? sliceStr(str, 0, cap + 2) : str));
          return;
        } catch { /* aage */ }
      } else if (tag === '[object Boolean]') {
        try { add(C(_boolValueOf, v, []) ? 'true' : 'false'); return; }
        catch { /* aage */ }
      }
      if (depth > 32) { add('"[Deep]"'); return; }
      for (let a = ancestors; a; a = a.parent) {
        if (a.v === v) { add('"[Circular]"'); return; }
      }
      const chain = { v, parent: ancestors };
      if (_isArray(v)) {
        add('[');
        for (let i = 0; i < v.length && !stopped; i++) {
          if (i) add(',');
          const el = v[i];
          const et = typeof el;
          if (el === undefined || et === 'function' || et === 'symbol') add('null');
          else serVal(el, depth + 1, chain);
        }
        add(']');
      } else {
        add('{');
        let first = true;
        let seenKeys = 0;
        for (const k in v) {
          if (stopped) break;
          if (++seenKeys > 4096) { add(first ? '"..."' : ',"..."'); break; }
          if (!C(_hasOwn, v, [k])) continue;
          const val = v[k];
          const vt = typeof val;
          if (val === undefined || vt === 'function' || vt === 'symbol') continue;
          if (!first) add(',');
          first = false;
          add(q(k.length > cap + 2 ? sliceStr(k, 0, cap + 2) : k));
          add(':');
          serVal(val, depth + 1, chain);
        }
        add('}');
      }
    };
    serVal(x, 0, null);
    return out;
  }
  // Ek arg ka log-string; limit se bada ho to limit+1 lamba sentinel
  // (caller log-cap phenkta hai) — badi line kabhi banti hi nahi.
  function logArgString(x, limit) {
    const cap = limit < MAX_TEXT ? limit + 1 : MAX_TEXT;
    if (typeof x === 'string') return sliceStr(x, 0, cap);
    if (x === null) return 'null';
    const t = typeof x;
    if (t === 'number' || t === 'boolean' || t === 'undefined') return _String(x);
    if (t === 'bigint') return sliceStr(_String(x), 0, cap);
    if (t === 'symbol') {
      let desc = '';
      try { desc = (_symbolDescGet && C(_symbolDescGet, x, [])) || ''; }
      catch { desc = ''; }
      if (desc.length > cap) return sliceStr(desc, 0, cap);
      return sliceStr('Symbol(' + desc + ')', 0, cap);
    }
    if (t === 'function') return sliceStr(C(_fnToString, x, []), 0, cap);
    return boundedJson(x, cap);
  }
  function emitLog(args) {
    const capHit = () => { logCapHits++; throw new _Error('log-cap'); };
    if (logEntries >= MAX_LOG_ENTRIES) capHit();
    const remaining = MAX_LOG_BYTES - logBytes - 4;
    if (remaining < 0) capHit();
    if (args.length > 0 && args.length - 1 > remaining) capHit();
    const parts = arr();
    let built = 0;
    for (let i = 0; i < args.length; i++) {
      const sep = i ? 1 : 0;
      const limit = remaining - built - sep;
      if (limit < 0) capHit();
      const s = logArgString(args[i], limit);
      if (s.length > limit) capHit();
      if (sep) append(parts, ' ');
      append(parts, s);
      built += sep + s.length;
    }
    const line = C(_arrJoin, parts, ['']);
    logEntries++;
    logBytes += line.length + 4;
    bridge.log(line);
  }
  globalThis.console = _freeze({
    log: (...a) => emitLog(a),
    warn: (...a) => emitLog(a),
    error: (...a) => emitLog(a),
  });

  // --- Result thenable: context ke andar hi, host function leak nahi ---
  const resultState = { s: 'none', value: undefined, error: undefined, depth: 0 };
  let valueSlot;
  let errorSlot;
  function processValue(v) {
    if (v === null || v === undefined) {
      resultState.s = 'done'; resultState.value = v; return;
    }
    const t = typeof v;
    if (t === 'string' || t === 'number' || t === 'boolean' ||
        t === 'bigint' || t === 'symbol') {
      resultState.s = 'done'; resultState.value = v; return;
    }
    const then = v.then;
    if (typeof then !== 'function') {
      resultState.s = 'done'; resultState.value = v; return;
    }
    if (++resultState.depth > 10) {
      resultState.s = 'error';
      resultState.error = new _Error('thenable-chain-too-deep');
      return;
    }
    resultState.s = 'pending';
    let called = false;
    const resolve = (x) => {
      if (called) return; called = true;
      resultState.s = 'settled'; resultState.value = x;
    };
    const reject = (e) => {
      if (called) return; called = true;
      resultState.s = 'error'; resultState.error = e;
    };
    try { _apply(then, v, [resolve, reject]); } catch (e) { reject(e); }
  }
  function encodeResult() {
    const v = resultState.value;
    if (v === undefined) return '{"t":"undefined"}';
    if (v === null) return '{"t":"null"}';
    if (typeof v === 'string') {
      return '{"t":"string","v":' + q(fitStr(v, MAX_RESULT_ESCAPED)) + '}';
    }
    if (typeof v === 'number' || typeof v === 'boolean') {
      return '{"t":"' + typeof v + '","v":' + q(_String(v)) + '}';
    }
    return '{"t":"' + typeof v + '"}';
  }

  // --- Snapshot: byte-budget har attr/text/child par, kata dom flag ke saath ---
  function snapshotJson() {
    const errJson = (a) => {
      const parts = arr(); append(parts, '[');
      for (let i = 0; i < a.length; i++) {
        if (i) append(parts, ',');
        append(parts, q(a[i]));
      }
      append(parts, ']');
      return C(_arrJoin, parts, ['']);
    };
    const timerErrJson = errJson(timerErrors);
    const listenerErrJson = errJson(listenerErrors);
    const asyncErrJson = errJson(asyncErrors);
    const errBytes = (a) => {
      let n = 2;
      for (let i = 0; i < a.length; i++) n += escByteLen(a[i]) + 2 + (i ? 1 : 0);
      return n;
    };
    const prefix = '{"title":' + q(docTitle) + ',"body":';
    const prefixBytes = 9 + escByteLen(docTitle) + 2 + 8;
    const suffixBytes = 13 + _String(nodeCount).length +
      15 + errBytes(timerErrors) +
      18 + errBytes(listenerErrors) +
      16 + errBytes(asyncErrors) +
      27;
    const bodyBudget = MAX_SNAPSHOT_BYTES - prefixBytes - suffixBytes;
    const parts = arr();
    let bytes = 0;
    let truncated = domTruncated;
    const push = (s, byteLen) => {
      append(parts, s);
      bytes += byteLen === undefined ? s.length : byteLen;
    };
    const ser = (node, depth) => {
      const p = privOf(node);
      // Ancestor closers + har level ke truncated flag ke liye reserve,
      // taaki kul snapshot byte-budget ke andar hi rahe.
      const reserve = 256 + (depth + 2) * 27;
      if (p.nodeType === 3) {
        const avail = bodyBudget - bytes - reserve - 11;
        if (avail < 0) {
          truncated = true;
          push('{"text":""}', 11);
          return;
        }
        const fitted = fitStr(p.text, avail);
        if (fitted.length < p.text.length) truncated = true;
        push('{"text":' + q(fitted) + '}', 11 + escByteLen(fitted));
        return;
      }
      const tagLower = C(_strLower, p.tag, []);
      push('{"tag":' + q(tagLower) + ',"attrs":{',
           7 + escByteLen(tagLower) + 2 + 10);
      let first = true;
      let hereTruncated = false;
      let attrStopped = false;
      C(_mapForEach, p.attrs, [(v, k) => {
        if (attrStopped) return;
        const sep = first ? 0 : 1;
        const entryBytes = sep + escByteLen(k) + 2 + 1 + escByteLen(v) + 2;
        if (bytes + entryBytes + reserve <= bodyBudget) {
          push((first ? '' : ',') + q(k) + ':' + q(v), entryBytes);
          first = false;
          return;
        }
        const avail = bodyBudget - bytes - reserve -
          (sep + escByteLen(k) + 2 + 1 + 2);
        if (avail > 0) {
          const fitted = fitStr(v, avail);
          if (fitted.length > 0) {
            push((first ? '' : ',') + q(k) + ':' + q(fitted),
                 sep + escByteLen(k) + 2 + 1 + escByteLen(fitted) + 2);
            first = false;
          }
        }
        truncated = true;
        hereTruncated = true;
        attrStopped = true;
      }]);
      push('}', 1);
      if (p.text) {
        const entryBytes = 8 + escByteLen(p.text) + 2;
        if (bytes + entryBytes + reserve <= bodyBudget) {
          push(',"text":' + q(p.text), entryBytes);
        } else {
          const avail = bodyBudget - bytes - reserve - 8 - 2;
          if (avail > 0) {
            const fitted = fitStr(p.text, avail);
            if (fitted.length > 0) {
              push(',"text":' + q(fitted), 8 + escByteLen(fitted) + 2);
            }
          }
          truncated = true;
          hereTruncated = true;
        }
      }
      if (hereTruncated) push(',"truncated":true', 17);
      if (p.children.length) {
        if (depth >= 600) {
          truncated = true;
          push(',"childrenTruncated":true', 25);
        } else if (bytes + 13 + reserve > bodyBudget) {
          truncated = true;
          push(',"childrenTruncated":true', 25);
        } else {
          push(',"children":[', 13);
          let cf = true;
          let broke = false;
          for (let i = 0; i < p.children.length; i++) {
            if (bytes + (cf ? 0 : 1) + 11 + reserve > bodyBudget) {
              truncated = true;
              broke = true;
              break;
            }
            if (!cf) push(',', 1);
            cf = false;
            ser(p.children[i], depth + 1);
          }
          push(']', 1);
          if (broke) push(',"childrenTruncated":true', 25);
        }
      }
      push('}', 1);
    };
    ser(body, 0);
    return prefix + C(_arrJoin, parts, ['']) +
      ',"nodeCount":' + nodeCount +
      ',"timerErrors":' + timerErrJson +
      ',"listenerErrors":' + listenerErrJson +
      ',"asyncErrors":' + asyncErrJson +
      ',"snapshotTruncated":' + (truncated ? 'true' : 'false') + '}';
  }

  // --- Seed DOM (fix5): host parser ka diya ped, guest se PEHLE lagta
  // hai, par yahan bhi har cap dobara jaancha jata hai — parser bug ho
  // to bhi node/attr/depth seema nahi toot-ti. on* attr aur
  // javascript: URL seed me nahi aate (aage ka bridge galti se chala
  // na de). Seed object host realm ka hai; sirf string/array padhe
  // jate hain, koi guest code is dauraan chalta hi nahi. ---
  let seedSlot;
  function seedTagOk(tag) {
    if (typeof tag !== 'string' || !tag.length || tag.length > 32) return false;
    for (let i = 0; i < tag.length; i++) {
      const c = codeAt(tag, i);
      const ok = (c >= 97 && c <= 122) || (i > 0 && c >= 48 && c <= 57) ||
        (i > 0 && c === 45);
      if (!ok) return false;
    }
    return true;
  }
  function seedAttrOk(name) {
    if (typeof name !== 'string' || !name.length || name.length > 64) return false;
    if (name.length > 2 && name[0] === 'o' && name[1] === 'n') return false;
    for (let i = 0; i < name.length; i++) {
      const c = codeAt(name, i);
      const ok = (c >= 97 && c <= 122) || (c >= 48 && c <= 57) ||
        c === 45 || c === 95 || c === 58 || c === 46;
      if (!ok) return false;
    }
    return true;
  }
  function applySeed() {
    const seed = seedSlot;
    seedSlot = undefined;
    let seeded = 0;
    let skipped = 0;
    if (!seed || typeof seed !== 'object') {
      return '{"seeded":0,"skipped":0}';
    }
    if (typeof seed.title === 'string') {
      if (seed.title.length > 256) domTruncated = true;
      docTitle = sliceStr(capText(seed.title), 0, 256);
    }
    const build = (node, parent, depth) => {
      if (depth > 128) { domTruncated = true; skipped++; return; }
      if (!node || typeof node !== 'object') { skipped++; return; }
      if (typeof node.text === 'string' && node.tag === undefined) {
        try {
          parent.appendChild(new TextNode(node.text));
          seeded++;
        } catch { skipped++; }
        return;
      }
      if (!seedTagOk(node.tag)) { skipped++; return; }
      let el;
      try { el = new El(node.tag); } catch { skipped++; return; }
      if (_isArray(node.attrs)) {
        const n = node.attrs.length < MAX_ATTRS_PER_EL
          ? node.attrs.length : MAX_ATTRS_PER_EL;
        for (let i = 0; i < n; i++) {
          const pair = node.attrs[i];
          if (!_isArray(pair) || pair.length !== 2) { skipped++; continue; }
          const name = pair[0];
          const value = pair[1];
          if (!seedAttrOk(name) || typeof value !== 'string') { skipped++; continue; }
          if ((name === 'href' || name === 'src') &&
              sliceStr(C(_strLower, value, []), 0, 11) === 'javascript:') {
            skipped++; continue;
          }
          try { setAttr(privOf(el), name, value); } catch { skipped++; }
        }
        if (node.attrs.length > MAX_ATTRS_PER_EL) {
          domTruncated = true;
          skipped += node.attrs.length - MAX_ATTRS_PER_EL;
        }
      }
      try { parent.appendChild(el); seeded++; } catch { skipped++; return; }
      if (_isArray(node.children)) {
        for (let i = 0; i < node.children.length; i++) {
          build(node.children[i], el, depth + 1);
        }
      }
    };
    if (_isArray(seed.children)) {
      for (let i = 0; i < seed.children.length; i++) {
        build(seed.children[i], body, 0);
      }
    }
    return '{"seeded":' + seeded + ',"skipped":' + skipped + '}';
  }

  // --- Internal handle: token-gated, guest ko global par dikhta hi nahi ---
  let armed = false;
  const needToken = (t) => { if (t !== token) throw new _Error('denied'); };
  const handleObj = _freeze({
    arm: (t) => { if (t === token) armed = true; },
    disarm: (t) => { if (t === token) armed = false; },
    setValue: (t, v) => { if (t === token) valueSlot = v; },
    setSeed: (t, v) => { if (t === token) seedSlot = v; },
    applySeed: (t) => { needToken(t); return applySeed(); },
    setError: (t, e) => { if (t === token) errorSlot = e; },
    fire: (id, t) => {
      if (t !== token) return 'denied';
      const tm = C(_mapGet, timers, [id]);
      if (!tm) return 'gone';
      if (!tm.interval) C(_mapDelete, timers, [id]);
      else if (++tm.fires > MAX_INTERVAL_FIRES) {
        C(_mapDelete, timers, [id]);
        bridge.cancel(id);
        return 'gone';
      }
      try { trackReturn(_apply(tm.fn, undefined, tm.args), 'timer'); }
      catch (e) { recordCallbackError('timer', e, false); }
      return C(_mapHas, timers, [id]) ? 'again' : 'done';
    },
    activeTimers: (t) => { needToken(t); return C(_mapSizeGet, timers, []); },
    dropTimer: (id, t) => {
      // Host-side fire fail (hang) par interval guest map me atka na
      // rahe: warna poll deadline tak wait karega aur wahi hang
      // dobara chalega. Token-gated, guest ko dikhta nahi.
      needToken(t);
      C(_mapDelete, timers, [id]);
      bridge.cancel(id);
      return C(_mapSizeGet, timers, []);
    },
    beginResult: (t) => {
      needToken(t);
      const v = valueSlot;
      valueSlot = undefined;
      processValue(v);
      return resultState.s;
    },
    pollJson: (t) => {
      needToken(t);
      let guard = 0;
      while (resultState.s === 'settled' && guard++ < 12) {
        processValue(resultState.value);
      }
      let r;
      if (resultState.s === 'pending' || resultState.s === 'settled') {
        r = '{"t":"pending"}';
      } else if (resultState.s === 'error') {
        r = '{"t":"error","v":' + q(errMessage(resultState.error)) + '}';
      } else if (resultState.s === 'done') r = encodeResult();
      else r = '{"t":"none"}';
      return '{"result":' + r + ',"timers":' + C(_mapSizeGet, timers, []) +
        ',"logCapHits":' + logCapHits +
        ',"pendingAsync":' + pendingAsync +
        ',"timerErrorCount":' + timerErrors.length +
        ',"listenerErrorCount":' + listenerErrors.length +
        ',"asyncErrorCount":' + asyncErrors.length + '}';
    },
    errorJson: (t) => {
      needToken(t);
      const e = errorSlot;
      errorSlot = undefined;
      return '{"message":' + q(errMessage(e)) + '}';
    },
    snapshotJson: (t) => { needToken(t); return snapshotJson(); },
  });
  // Random-naam one-shot slot: host arm karta hai, host script ki pehli get
  // par disarm ho jata hai — guest callback ke dauraan value undefined hai.
  // Naam enumeration me dikh sakta hai, par token bina arm nahi hota.
  _defineProperty(globalThis, slotName, {
    enumerable: false,
    configurable: false,
    get: () => {
      if (!armed) return undefined;
      armed = false;
      return handleObj;
    },
    set: () => {},
  });
  return handleObj;
}

// ---- Host side ----
// Floating rejection (Promise.reject / async IIFE / .then chain jo
// kisi callback se return nahi hui) yahan pakdi jati hai. Reason
// object ki property host kabhi nahi chhoota (evil getter host ko
// atka sakta hai) — primitive reason hi likha jata hai, warna
// generic record. Baad me guest handle kar le to record hat jata
// hai (rejectionHandled), isliye der se laga .catch benign hai.
const unhandledRejections = new Map();
process.on('unhandledRejection', (reason, promise) => {
  if (unhandledRejections.has(promise)) return;
  let rec = 'unhandled-rejection';
  if (typeof reason === 'string' && reason) rec = reason.slice(0, 256);
  else if (typeof reason === 'number' || typeof reason === 'boolean') {
    rec = String(reason);
  }
  if (unhandledRejections.size < 20) unhandledRejections.set(promise, rec);
  else unhandledRejections.set(promise, rec);
});
process.on('rejectionHandled', (promise) => {
  unhandledRejections.delete(promise);
});

const MAX_OUTPUT_BYTES = 262144;
const TRIM_TARGET_BYTES = 250000;

function jsonBytes(x) {
  return Buffer.byteLength(JSON.stringify(x), 'utf8');
}
// Linear trim: har log ka size ek baar, rakhe jaane wale log ek slice se,
// final stringify ek baar. Purana pop+stringify loop quadratic tha.
function trimLogsForOutput(out) {
  const logs = Array.isArray(out.logs) ? out.logs : [];
  if (logs.length) {
    const base = { ...out, logs: [], logsTrimmedForOutputCap: 99999 };
    let used = jsonBytes(base);
    let keep = 0;
    while (keep < logs.length) {
      const add = jsonBytes(logs[keep]) + (keep ? 1 : 0);
      if (used + add > TRIM_TARGET_BYTES) break;
      used += add;
      keep++;
    }
    const trimmed = logs.length - keep;
    out.logs = logs.slice(0, keep);
    if (trimmed > 0) out.logsTrimmedForOutputCap = trimmed;
    else delete out.logsTrimmedForOutputCap;
  }
  let text = JSON.stringify(out);
  if (Buffer.byteLength(text, 'utf8') > MAX_OUTPUT_BYTES) {
    // Aakhri suraksha jaal (aam raaste par nahi aana chahiye):
    // pehle log chhodo, phir result string kaato, dom bachane ki koshish.
    const totalLogs = logs.length;
    out.logs = [];
    if (totalLogs > 0) out.logsTrimmedForOutputCap = totalLogs;
    text = JSON.stringify(out);
    while (Buffer.byteLength(text, 'utf8') > MAX_OUTPUT_BYTES &&
           typeof out.result === 'string' && out.result.length > 0) {
      out.result = out.result.slice(0, Math.floor(out.result.length / 2));
      out.resultTruncatedForOutputCap = true;
      text = JSON.stringify(out);
    }
    if (Buffer.byteLength(text, 'utf8') > MAX_OUTPUT_BYTES) {
      // Hang/timeout ko output-cap ke naam par 'error' me mat ghulao:
      // asal status bacha rahe, wajah output-cap saaf rahe.
      const keep = (out.status && out.status !== 'ok') ? out.status : 'error';
      text = JSON.stringify({ status: keep, error: 'output-cap', logs: [] });
    }
  }
  return text;
}

let input = '';
let inputTooLarge = false;
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => {
  if (inputTooLarge) return;
  if (input.length + c.length > 1048576) {
    inputTooLarge = true;
    process.stdout.write(
      JSON.stringify({ status: 'error', error: 'code-too-large' }) + '\n');
    process.exit(0);
    return;
  }
  input += c;
});
process.stdin.on('end', async () => {
  let payload;
  try { payload = JSON.parse(input); }
  catch { payload = { code: input, timeoutMs: 2000 }; }
  const budgetMs = Math.min(Math.max(payload.timeoutMs | 0 || 2000, 50), 30000);
  const started = Date.now();
  const deadline = started + budgetMs;
  const logs = [];
  let logBytes = 0;
  let logsDropped = 0;
  const hostHandles = new Map();
  const callbackErrors = [];
  let callbackTimeouts = 0; // fire vm-timeout = callback hang, pakka ginna
  let callbackHostError = false; // fire host-level fail (ordinary throw nahi)
  let logCapHitsSeen = 0; // pollJson se bootstrap ka counter
  let notifyEmpty = null;
  let handle = null;
  const token = crypto.randomBytes(24).toString('hex');
  const slotName = '__hn_' + crypto.randomBytes(12).toString('hex');

  const sandbox = Object.create(null);
  const ctx = vm.createContext(sandbox, {
    name: 'hostnavik-dom-timer',
    codeGeneration: { strings: false, wasm: false },
    // Microtask isi context ki queue me, har script ke baad timeout ke
    // andar drain hote hain — starvation host ko nahi atkati.
    microtaskMode: 'afterEvaluate',
  });

  const scriptCache = new Map();
  function callHandle(method, args, timeoutMs) {
    // Arm host-held handle se (guest code nahi chalta), phir vm-timeout
    // wala script slot se handle leta hai; pehli get par slot disarm,
    // isliye guest callback ke dauraan handle dikhai nahi deta.
    handle.arm(token);
    try {
      const expr = slotName + '.' + method + '(' +
        args.map((a) => JSON.stringify(a)).join(',') +
        (args.length ? ',' : '') + JSON.stringify(token) + ')';
      let script = scriptCache.get(expr);
      if (!script) {
        script = new vm.Script(expr);
        if (scriptCache.size < 256) scriptCache.set(expr, script);
      }
      const v = script.runInContext(ctx, { timeout: timeoutMs });
      if (typeof v !== 'string' && typeof v !== 'number') {
        throw new Error('handle-non-primitive');
      }
      return v;
    } finally {
      handle.disarm(token);
    }
  }
  function fitHostMessage(msg) {
    let s = String(msg).slice(0, 512);
    while (jsonBytes(s) > 1024 && s.length > 0) {
      s = s.slice(0, Math.floor(s.length / 2));
    }
    return s;
  }
  function hostErrMessage(e) {
    if (e instanceof Error) return fitHostMessage(e.message || e);
    if (!handle) return 'guest-threw';
    try {
      handle.setError(token, e);
      const s = callHandle('errorJson', [], 300);
      return fitHostMessage(JSON.parse(s).message || 'guest-threw');
    } catch {
      return 'guest-threw (message timeout)';
    }
  }
  // Note: vm timeout error host `instanceof Error` NAHI hota (naapa gaya),
  // aur guest object ki property host chhoo nahi sakta — isliye timeout
  // ki pehchan context ke andar nikli hui message string se hoti hai.
  function isVmTimeoutMsg(msg) {
    return /script execution timed out|async timed out/i.test(msg);
  }
  // Snapshot budget: pehle 500ms fixed tha, load par kat jata tha aur
  // dom=null ho jata tha (fix4 seema). Ab budget payload se aata hai
  // (clamp 100..5000, default 1500) aur vm-timeout par EK retry milta
  // hai — snapshot shudh serialization hai, retry se state nahi
  // badalta; kul kharcha 2x budget par bandha hai, supervisor/Rust
  // deadline usi hisaab se badi hai. Phir bhi kat jaye to
  // snapshotError='snapshot-timeout' saaf milta hai, chhupa nahi.
  const snapshotMs = Math.min(
    Math.max(payload.snapshotTimeoutMs | 0 || 1500, 100), 5000);
  function takeSnapshot() {
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const s = callHandle('snapshotJson', [], snapshotMs);
        if (typeof s !== 'string' ||
            Buffer.byteLength(s, 'utf8') > MAX_OUTPUT_BYTES) {
          return { dom: null, snapshotError: 'snapshot-too-large',
                   snapshotAttempts: attempt };
        }
        return { dom: JSON.parse(s), snapshotAttempts: attempt };
      } catch (e) {
        const msg = hostErrMessage(e);
        if (isVmTimeoutMsg(msg)) {
          if (attempt === 2) {
            return { dom: null, snapshotError: 'snapshot-timeout',
                     snapshotAttempts: attempt };
          }
          continue;
        }
        return { dom: null, snapshotError: msg, snapshotAttempts: attempt };
      }
    }
    return { dom: null, snapshotError: 'snapshot-timeout', snapshotAttempts: 2 };
  }

  const bridge = {
    log(line) {
      if (typeof line !== 'string') return;
      const s = line.slice(0, 8192);
      if (logs.length < 20000 && logBytes + s.length + 4 <= 190000) {
        logs.push(s); logBytes += s.length + 4;
      } else logsDropped++;
    },
    now() { return Date.now() - started; },
    schedule(id, delay) {
      if (typeof id !== 'number' || typeof delay !== 'number') return;
      const h = setTimeout(() => {
        hostHandles.delete(id);
        let verdict;
        try {
          verdict = callHandle('fire', [id | 0], 500);
        } catch (e) {
          verdict = 'error';
          const msg = hostErrMessage(e);
          // Ordinary guest throw fire() ke andar timerErrors me jata
          // hai; yahan aana matlab host-level fail hai. Vm-timeout ya
          // error-message extraction ka timeout = callback hang.
          if (isVmTimeoutMsg(msg) || msg === 'guest-threw (message timeout)') {
            callbackTimeouts++;
          } else callbackHostError = true;
          if (callbackErrors.length < 20) {
            callbackErrors.push(fitHostMessage(msg).slice(0, 128));
          }
          // Atka interval dobara na chale, poll deadline tak na atke.
          try { callHandle('dropTimer', [id | 0], 500); } catch { /* flag upar hai */ }
        }
        if (verdict === 'again') bridge.schedule(id, delay);
        else if (notifyEmpty) { const n = notifyEmpty; notifyEmpty = null; n(); }
      }, delay);
      hostHandles.set(id, h);
    },
    cancel(id) {
      if (typeof id !== 'number') return;
      const h = hostHandles.get(id);
      if (h) { clearTimeout(h); hostHandles.delete(id); }
    },
  };

  let out;
  const scriptErrors = [];
  let scriptTooLargeSkipped = false;
  let seedInfo = null;
  let scriptsRun = 0;
  try {
    const setup = new vm.Script('(' + bootstrap.toString() + ')')
      .runInContext(ctx, { timeout: 1000 });
    handle = setup(bridge, token, slotName,
      typeof payload.url === 'string' ? payload.url : undefined);
    if (payload.seed && typeof payload.seed === 'object') {
      handle.setSeed(token, payload.seed);
      seedInfo = JSON.parse(callHandle('applySeed', [], 1000));
    }
    let value;
    if (Array.isArray(payload.scripts)) {
      // Page mode: har inline script alag, ek hi shared deadline.
      // Runtime/syntax galti scriptErrors me, agli script chalti hai
      // (browser jaisa); timeout par baaki script band (budget khatam
      // ya hostile loop — aage chalana seema todta). Script ginti/
      // size cap supervisor+Rust par hai, yahan bhi sakht jaanch.
      if (payload.scripts.length > 32) throw new Error('script-count-cap');
      for (let i = 0; i < payload.scripts.length; i++) {
        const src = payload.scripts[i];
        if (typeof src !== 'string' || src.length > 262144) {
          scriptErrors.push({ index: i, error: 'script-too-large' });
          scriptTooLargeSkipped = true;
          continue;
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          const e = new Error('script execution timed out');
          e.__hnScriptTimeout = true;
          throw e;
        }
        try {
          const script = new vm.Script(src, { filename: 'page-' + i + '.js' });
          value = script.runInContext(ctx, { timeout: remaining });
          scriptsRun++;
        } catch (e) {
          const msg = hostErrMessage(e);
          if (isVmTimeoutMsg(msg)) {
            scriptErrors.push({ index: i, error: 'timeout' });
            const te = new Error(msg);
            te.__hnScriptTimeout = true;
            throw te;
          }
          if (scriptErrors.length < 32) {
            scriptErrors.push({ index: i, error: msg.slice(0, 256) });
          }
        }
      }
    } else {
      const script = new vm.Script(String(payload.code), { filename: 'page.js' });
      value = script.runInContext(ctx, { timeout: budgetMs });
      scriptsRun = 1;
    }
    handle.setValue(token, value);
    callHandle('beginResult', [], 500);
    let poll = { result: { t: 'pending' }, timers: 0, pendingAsync: 0 };
    let drainedTurns = 0;
    while (true) {
      poll = JSON.parse(callHandle('pollJson', [], 500));
      if (typeof poll.logCapHits === 'number') {
        logCapHitsSeen = poll.logCapHits | 0;
      }
      if (poll.result.t !== 'pending' && poll.timers === 0 &&
          (poll.pendingAsync | 0) === 0) {
        // Floating rejection ka host event ek turn baad aata hai;
        // do turn drain karke phir jaancho, warna Promise.reject
        // print se pehle gayab ho jata tha. Drain me naya timer/
        // async bane to poll phir chalega (deadline bandha hai).
        if (drainedTurns < 2) {
          drainedTurns++;
          await new Promise((res) => setImmediate(res));
          continue;
        }
        break;
      }
      drainedTurns = 0;
      if (Date.now() >= deadline) break;
      let tick;
      await Promise.race([
        new Promise((res) => { notifyEmpty = res; }),
        new Promise((res) => {
          tick = setTimeout(res, Math.min(5, Math.max(1, deadline - Date.now())));
        }),
      ]);
      clearTimeout(tick);
      notifyEmpty = null;
    }
    const stillActive = poll.timers | 0;
    const pendingAsyncEnd = poll.pendingAsync | 0;
    for (const h of hostHandles.values()) clearTimeout(h);
    if (poll.result.t === 'pending') {
      const e = new Error('async timed out');
      e.__hnAsyncTimeout = true;
      throw e;
    }
    if (poll.result.t === 'error') {
      throw new Error(String(poll.result.v || 'async error'));
    }
    let result = null;
    if (poll.result.t === 'string') result = poll.result.v;
    else if (poll.result.t === 'number') result = Number(poll.result.v);
    else if (poll.result.t === 'boolean') result = poll.result.v === 'true';
    else if (poll.result.t === 'null' || poll.result.t === 'undefined' ||
             poll.result.t === 'none') result = null;
    else result = String(poll.result.t);
    const snap = takeSnapshot();
    // Status sach (fix7 + fix11): hang/cap/snapshot-fail ke saath
    // timer/listener/async/unhandled galti, kata snapshot,
    // unsettled timer/async, aur saari script fail bhi kabhi
    // 'ok' nahi. Dom/result/logs har haal me milte hain — label
    // badalna overblock nahi hai, caller faisla kare. Ek script
    // fail + baaki chale to scriptErrors record ke saath 'ok'
    // reh sakta hai (galti chhupi nahi).
    let status = 'ok';
    let statusError = null;
    if (callbackTimeouts > 0) {
      status = 'hang'; statusError = 'callback-timeout';
    } else if (snap.snapshotError === 'snapshot-timeout') {
      status = 'hang'; statusError = 'snapshot-timeout';
    } else if (snap.snapshotError) {
      status = 'error'; statusError = snap.snapshotError;
    } else if (callbackHostError) {
      status = 'error'; statusError = 'callback-error';
    } else if (logCapHitsSeen > 0 || logsDropped > 0) {
      status = 'error'; statusError = 'log-cap';
    } else if (unhandledRejections.size > 0) {
      status = 'error'; statusError = 'unhandled-rejection';
    } else if ((poll.timerErrorCount | 0) > 0 ||
               (poll.listenerErrorCount | 0) > 0 ||
               (poll.asyncErrorCount | 0) > 0) {
      status = 'error'; statusError = 'callback-error';
    } else if (pendingAsyncEnd > 0) {
      status = 'error'; statusError = 'unsettled-async';
    } else if (stillActive > 0) {
      status = 'error'; statusError = 'unsettled-timers';
    } else if (snap.dom && snap.dom.snapshotTruncated === true) {
      status = 'error'; statusError = 'snapshot-truncated';
    } else if (scriptTooLargeSkipped) {
      status = 'error'; statusError = 'script-too-large';
    } else if (Array.isArray(payload.scripts) &&
               payload.scripts.length > 0 && scriptsRun === 0 &&
               scriptErrors.length > 0) {
      status = 'error'; statusError = 'script-error';
    }
    out = { status, result, logs, dom: snap.dom, callbackErrors,
            callbackTimeouts, logCapHits: logCapHitsSeen,
            asyncErrors: Array.from(unhandledRejections.values()),
            unhandledRejections: unhandledRejections.size,
            pendingAsyncAtEnd: pendingAsyncEnd,
            activeTimersAtEnd: stillActive,
            settled: stillActive === 0 && pendingAsyncEnd === 0,
            scriptErrors, scriptsRun, seed: seedInfo,
            snapshotAttempts: snap.snapshotAttempts };
    if (statusError) out.error = statusError;
    if (status === 'hang') out.hangReason = statusError;
    if (snap.snapshotError) out.snapshotError = snap.snapshotError;
  } catch (e) {
    for (const h of hostHandles.values()) clearTimeout(h);
    const msg = hostErrMessage(e);
    const timedOut = isVmTimeoutMsg(msg) ||
      (e instanceof Error &&
        (e.__hnAsyncTimeout === true || e.__hnScriptTimeout === true));
    out = { status: timedOut ? 'timeout' : 'error', error: msg, logs,
            callbackErrors, callbackTimeouts,
            logCapHits: logCapHitsSeen,
            asyncErrors: Array.from(unhandledRejections.values()),
            unhandledRejections: unhandledRejections.size,
            scriptErrors, scriptsRun, seed: seedInfo };
    if (handle) {
      const snap = takeSnapshot();
      out.dom = snap.dom;
      out.snapshotAttempts = snap.snapshotAttempts;
      if (snap.snapshotError) out.snapshotError = snap.snapshotError;
    }
  }
  if (logsDropped > 0) out.logsDropped = logsDropped;
  process.stdout.write(trimLogsForOutput(out) + '\n');
});
