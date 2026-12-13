#!/usr/bin/env python3
"""HostNavik DOM+timer sandbox supervisor — original, staging, 2026-12-13.

Fix2: stdout/stderr/stdin teeno alag thread me saath-saath drain hote
hain, isliye legit ~100-256KB snapshot/log output pipe buffer (~64KiB)
par atak kar deadlock nahi karta. Output cap asal enforce hai: stdout
262144 byte se bada ho to process kill + saaf 'output-cap' error, cap
ke andar ka pura output bina kata milta hai.

Bandish (bahar ki layer):
  1. unshare -rn  : naya user+network namespace, network raasta band.
                    unshare na mile/fail ho to fail-closed (denied),
                    jab tak --allow-no-netns saaf na diya jaye.
  2. node --permission : fs / child-process / addon default band.
  3. env scrub + khaali temp cwd + absolute binary path.
  4. hard deadline par process-group kill, RSS cap par kill, output cap.

Fix6: Rust pipeline me supervisor apne process group me chalta hai
aur --in-own-process-group par node bhi usi group me rehta hai
(alag session nahi), taaki Rust ka deadline group-kill supervisor +
node dono ko mare, orphan na bache. Standalone chalane par purana
alag-session raasta waisa hi hai. SIGTERM/SIGINT handler node ko
maar kar niklta hai (Rust caller mare to PDEATHSIG se SIGTERM yahin
aata hai). Exit ke baad drain join kul 1s budget me bandhe hain,
5+5+2s sequential nahi.

Fix5: stdin par structured JSON payload bhi chalta hai
({scripts, seed, url, timeoutMs, snapshotTimeoutMs} — combined crate
ka pipeline); raw code wala purana raasta waisa hi hai. Structured
payload par ginti/size cap yahin dobara jaancha jata hai, aur hard
deadline snapshot budget (2 koshish) ko gin kar banti hai taaki
snapshot retry supervisor kill se na kate.

Fix7 status sach: supervisor apne kill ko 'killed' bolta hai
(error me wajah: supervisor-timeout-kill / output-cap / signal-N),
RSS kill 'memory' (error rss-cap-kill), runner ka hang/timeout/error
jaisa hai waisa aage jata hai. Runner galti se hang/cap par 'ok'
bol de to yahan dobara jaanch kar label theek hota hai
(statusCorrectedFrom='ok' nishan ke saath) — koi raasta hang ko
'ok' nahi kehta. Anjaan status fail-closed 'error' banta hai.

Fix8 (fix7 fresh verifier FAIL ka jad-fix): 'ok' sirf tab jab process
saaf exit (returncode 0) + ek hi sachha JSON (duplicate key kahin bhi
= fail-closed error) + counter sakht non-negative integer. Ok JSON ke
baad SIGKILL/exit-nonzero, ok ke saath kill/cap error field, stderr
heap-OOM, counter type-confusion (string/float/bool), callbackErrors
dict-roop, dom gayab — sab downgrade (killed/error/memory), dom/logs
bacha kar. Khaali hangReason/snapshotError/error saboot nahi gina
jata (overblock nahi). Aage ka asar: jhootha ok pure agent ko gumrah
karega, isliye har shak fail-closed disha me jata hai.

Fix9 (fix8 team2 fresh verifier FAIL): saboot-roop normalize hota hai
— evidence string trim/lowercase/separator-normalize karke exact
token match (` timeout `, `Timeout`, `log-cap\\n` ab pakde jate
hain), dict entry me khaali `error` ho to `message` padha jata hai,
khaali/whitespace entry saboot nahi gini jati (khaali callback entry
overblock band). Stderr OOM jaanch case-insensitive shabd-set hai
(`out of memory`, `allocation failed`, akela shabd `oom`, hyphen
roop) aur 8KiB rakhe-buf se aage bhi rolling scan se khojti hai,
isliye cap ke paar wala OOM phrase bhi `ok` nahi bacha sakta.
Normalize sirf downgrade disha me hai: guest nakli saboot phenk kar
apna label bigaad sakta hai, `ok` kabhi nahi bana sakta (trusted-
layer seam barkarar).

Zero spend, production nahi, Chromium hataya nahi gaya, parity daava nahi.
"""
import argparse, codecs, json, os, re, signal, subprocess, sys, tempfile, threading, time, unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_OUT = 262_144
MAX_ERR = 8_192


def rss_mb(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except Exception:
        pass
    return 0



# --- Fix11 evidence jad: ek hi normalize/scan niyam har parat par.
# Fold: NFKD + combining/Cf hatao (shabd judta hai, separator nahi),
# small-caps/Armenian/Cyrillic/Greek lookalike haath-map, camelCase
# shabd-seema (OutOfMemoryError -> out of memory error). Normalize
# sirf downgrade disha me hai; page ka text/attr/log saboot nahi
# banta kyunki scan sirf structural field dekhta hai (neeche).
_FOLD_MAP = {}
for _a, _b in [
    ("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘꞯʀꜱᴛᴜᴠᴡxʏᴢ", "abcdefghijklmnopqrstuvwxyz"),
    ("օմո", "omn"),  # Armenian lookalike: օօմ = oom roop
    ("аеорсхуАЕОРСХУ", "aeopcxyAEOPCXY"),  # Cyrillic lookalike
    ("мМнвктНВКТ", "mMhbktHBKT"),  # Cyrillic м=m (оом=oom jad)
    ("οαеΟΑΕ", "oaeOAE"),  # Greek lookalike
    ("μΜρτνκχ", "mMptvkx"),  # Greek μ=m (οομ=oom jad)
]:
    for _x, _y in zip(_a, _b):
        _FOLD_MAP[_x] = _y


def _fold_char(ch):
    if ch.isascii():
        return ch
    if ch in _FOLD_MAP:
        return _FOLD_MAP[ch]
    out = []
    for c in unicodedata.normalize("NFKD", ch):
        cat = unicodedata.category(c)
        if cat in ("Mn", "Me", "Cf"):
            continue  # zero-width/format/tag: hatao, shabd jodo
        out.append(_FOLD_MAP.get(c, c))
    return "".join(out)


def _fold_text(s):
    return "".join(_fold_char(c) for c in s)


def _is_blank(s):
    """Khaali-niyam: whitespace/Cf-only string saboot nahi."""
    return _fold_text(s).strip() == ""


def _norm_words(s):
    """Saboot normalize: fold + camel-seema + lowercase, har
    non-alnum separator ek space. `heap-out-of-memory`,
    `HeapOutOfMemory`, fullwidth/small-caps roop ek bante hain.
    Shabd-seema pakki rehti hai: `zoom`/`memoryx` alag shabd hai."""
    folded = _fold_text(s)
    spaced = []
    for i, ch in enumerate(folded):
        if i and ch.isupper():
            prev = folded[i - 1]
            nxt = folded[i + 1] if i + 1 < len(folded) else ""
            if prev.islower() or prev.isdigit() or \
                    (prev.isupper() and nxt.islower()):
                spaced.append(" ")
        spaced.append(ch)
    return re.sub(r"[^a-z0-9]+", " ", "".join(spaced).lower()).strip()


def _norm_token(s):
    return _norm_words(s).replace(" ", "-")


def _compact(s):
    return re.sub(r"[^a-z0-9]+", "", _fold_text(s).lower())


# --- Fix12: naam-shabd suchi ki jagah aakaar/arth niyam.
# Stem segmentation: glued token (timerspending, errorfreemode,
# memoryexhausted, deadlineexceeded) stem tukdo me tootta hai, isliye
# kram/plural/naya jod apne aap pakda jata hai; ek anjaan tukda
# (>=2 akshar) chalega (workererrors), par terror (t+error) nahi.
_STEMS = set("""error errors failure failures exception exceptions
rejection rejections pending active timer timers async callback
callbacks settled unsettled truncated truncation timeout timeouts
cap caps hit hits log logs output script scripts status state free
less no not never without non none zero cleared clean has have is
was mode count total remaining left outstanding waiting queued
running unfinished incomplete unresolved task tasks job jobs promise
promises work operation operations handler handlers handling
boundary reporting tracking level policy config setting settings
enabled disabled max maximum limit limits allowed threshold rate
ratio percent ms delay duration interval deadline at end of in
flight open closed done ready loading worker listener listeners page
js runtime execution snapshot children child node nodes size length
too big large huge long exceeded exceed exceeds reached occurred
failed hang hung stalled stall killed denied fatal crash uncaught
unhandled unknown overflow stack memory heap ram allocation allocate
allocating alloc malloc exhausted insufficient enough space full out
time timed code input payload oversized overlong call signal boom
detail message reason result value name type kind phase stage step cannot couldnt cant unable
fault faults issue issues problem problems crashed awaiting scheduled
deferred busy live request requests took load wall clock missed
pressure critical errored failing broken unhealthy progress processing
something anything attempts attempt aborted rejected severe high
budget ceiling quota still currently remain remains terminated
navigation render rendering connection dom response responses
results data body text html cut cropped clipped shortened
cancelled canceled disconnected unreachable unavailable closed
died wrong went session unexpectedly suddenly just
renderer tab tabs froze frozen stuck halted panicked vanished
unresponsive missing blank reset abandoned elided dropped trimmed
entry entries allowance depleted breached drained saturated
overflowed offline asleep silent absent empty exploded disappeared
refused omitted purged removed discarded erased deleted wiped
incomplete follows short ages forever duration response reply
answer signal heartbeat alive awake working loaded completed
finished saved succeeded resolved cleared delivered arrived fired
responded returned connected recovered restored rendered executed
success successfully healthy online ready done good fine normal
welcome hello thanks please morning visitors photo user cat lunch
""".split())
_PLURAL = {"errors": "error", "failures": "failure",
           "exceptions": "exception", "rejections": "rejection",
           "timers": "timer", "callbacks": "callback",
           "timeouts": "timeout", "hits": "hit", "caps": "cap",
           "tasks": "task", "jobs": "job", "promises": "promise",
           "operations": "operation", "listeners": "listener",
           "scripts": "script", "nodes": "node", "limits": "limit",
           "settings": "setting", "handlers": "handler",
           "logs": "log", "faults": "fault", "issues": "issue",
           "problems": "problem", "requests": "request",
           "attempts": "attempt", "responses": "response",
           "results": "result"}


def _segment(token):
    """Glued token ko stem tukdo me todo; ek anjaan tukda >=2 chalega.
    Na toote to None. DP: pehle poora-stem cover, phir ek-unknown."""
    if len(token) < 4 or len(token) > 64 or not token.isalpha():
        return None
    from functools import lru_cache

    @lru_cache(maxsize=None)
    def go(i, unknown_used):
        if i == len(token):
            return ()
        best = None
        for j in range(len(token), i + 1, -1):
            piece = token[i:j]
            if piece in _STEMS:
                rest = go(j, unknown_used)
                if rest is not None:
                    cand = (piece,) + rest
                    if best is None or len(cand) < len(best):
                        best = cand
        if best is not None:
            return best
        if not unknown_used:
            for j in range(i + 2, len(token)):
                rest = go(j, True)
                if rest is not None and rest:
                    return (token[i:j],) + rest
        return None

    out = go(0, False)
    return list(out) if out and len(out) > 1 else None


def _expand_words(words):
    """Har lambe glued shabd ko stem tukdo me kholo (marker/OOM/key
    teeno ke liye ek niyam)."""
    out = []
    for w in words:
        if w in _STEMS or len(w) < 5:
            out.append(w)
        else:
            seg = _segment(w)
            # Fix14: morphology predicate (motionless/unresponsive)
            # anjaan-tukda segmentation se na toote; glued roop
            # (workerkilled) saare-stem tukdo par hi khulta hai.
            if seg and _predicate_class(w) and \
                    not all(piece in _STEMS for piece in seg):
                seg = None
            out.extend(seg if seg else [w])
    return out


def _singular(w):
    """Plural ek-roop aakaar se (fix14): workers->worker,
    pages->page, entries->entry, processes->process. status/this/
    gas jaise shabd nahi katte (us/is/ss seema)."""
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 4 and w.endswith(("ses", "xes", "zes", "ches", "shes")):
        return w[:-2]
    if len(w) > 3 and w.endswith("s") and \
            not w.endswith(("ss", "us", "is")):
        return w[:-1]
    return w


def _key_tokens(key):
    """Key ke arth-token: camel/snake toda, glued segment, plural
    ek-roop. (raw_tokens, singular_tokens) — plural jaankari
    counter niyam (timeouts) ke liye bachi rehti hai."""
    raw = _expand_words(_norm_words(key).split())
    return raw, [_singular(_PLURAL.get(t, t)) for t in raw]


def _is_oom_words(words):
    """OOM arth-grammar, phrase-suchi nahi: resource (memory/heap/
    ram) x failure (exhausted/full/limit-exceeded/insufficient/
    out-of), ya alloc-parivar x negation/failure aas-paas ke
    shabd me. `insufficient RAM`, `RAM exhausted`, `heap space
    exhausted`, `couldn't allocate`, `allocating memory failed`
    sab ek niyam se; `memory lane`, `allocation succeeded`,
    `insufficient space` (disk) benign."""
    if not words:
        return False
    words = _expand_words(words)
    wset = set(words)
    if wset & {"oom", "oomkilled", "enomem", "badalloc",
               "outofmemory", "outofmemoryerror"}:
        return True
    if "gc" in wset and "overhead" in wset:
        return True
    if "java" in wset and "heap" in wset and "space" in wset:
        return True
    resource = {"memory", "heap", "ram"}
    for i, w in enumerate(words):
        if w in resource:
            nxt = words[i + 1:i + 4]
            if any(x in ("exhausted", "full", "depleted", "overflow")
                   for x in nxt) or \
                    ("pressure" in nxt and any(
                        x in ("critical", "severe", "high", "fatal")
                        for x in nxt)):
                return True
            if "limit" in nxt and any(
                    x in ("exceeded", "reached", "hit")
                    for x in words[i + 1:i + 5]):
                return True
            prev = words[max(0, i - 3):i]
            if prev[-2:] == ["out", "of"] or \
                    any(x in ("insufficient",) for x in prev) or \
                    prev[-2:] in (["not", "enough"], ["no", "more"]) or \
                    (prev and prev[-1] == "no" and
                     any(x in ("left", "remaining", "available")
                         for x in nxt)):
                return True
            if any(x in ("left", "remaining") for x in nxt) and \
                    any(x in ("none", "zero", "0") for x in nxt):
                return True
        if w in ("allocate", "allocating", "allocation", "alloc",
                 "malloc"):
            prev = words[max(0, i - 3):i]
            nxt = words[i + 1:i + 6]
            neg = any(x in ("cannot", "cant", "couldnt", "unable",
                            "failed", "bad", "not") for x in prev) or \
                any(prev[k].endswith("n") and prev[k + 1] == "t"
                    for k in range(len(prev) - 1)) or \
                prev[-2:] == ["not", "able"]
            fail_after = any(x in ("failed", "failure", "error",
                                   "exceeded") for x in nxt)
            if neg or fail_after:
                return True
    return False


def _is_oom_text(s):
    return _is_oom_words(_norm_words(s).split())


# --- Fix14 structural arth-grammar: shabd-suchi se aage.
# Jad (fix13 verifier FAIL): unknown value sirf band shabd-suchi
# (allowed-words) se pakda jata tha; naya arth-shabd, negation ulta
# arth, plural roop — sab leak. Naya niyam aakaar par hai:
#   1. Predicate pehchan morphology se: -ed/-en participle, -ing
#      state, -less, un-/in-/im- + adj-suffix, irregular past/state
#      band varg. Naya bad-shabd (exploded/disappeared/refused)
#      suchi me na ho tab bhi predicate banta hai.
#   2. Polarity: affirmed bad/pending/anjaan predicate = saboot;
#      negated bad = saaf; negated good-completion (never loaded,
#      not cleared, no response) = saboot; affirmed good = saaf.
#      Anjaan predicate structural assertion me fail-closed hai —
#      'ok' sirf saaf completion par, anjaan haalat-dava saaf nahi.
#   3. Plural aakaar se ek-roop (_singular), suchi se nahi.
# Page content (title/text/attrs/logs/result) scan context me hi
# chhootta hai; ye grammar sirf structural field/marker/status par.
_BAD_PRED = set("""error failure exception rejection failed failing
crashed crash denied aborted fatal uncaught unhandled killed
terminated hung hang stalled stall timeout overflow broken
unhealthy fault issue problem rejected errored died cancelled
canceled disconnected unreachable unavailable closed expired wrong
froze frozen stuck dead gone lost broke shut cut reset asleep
offline down blank empty absent silent missing defunct inert
kaput zombie truncation truncated denied refused vanished
disappeared exploded halted panicked abandoned elided dropped
trimmed omitted purged removed discarded shortened clipped cropped
erased deleted wiped exceeded breached exhausted depleted drained
saturated overflowed missed denied unreachable interruption
 disruption outage downtime glitch""".split())
_GOOD_PRED = set("""loaded completed finished saved succeeded
success successful resolved cleared settled done ready healthy
online live alive awake working passed pass recovered restored
connected delivered arrived fired responded answered returned
rendered executed ran present visible shown available responsive
load fire resolve settle clear complete finish respond answer
return arrive deliver connect recover save render execute run
start began begun opened established ok good fine normal idle
clean free
presented displayed painted mounted hydrated published posted sent
received acknowledged confirmed verified approved accepted applied
installed registered uploaded downloaded imported exported generated
created built compiled deployed launched initialized initialised
started submitted shipped usable accessible reachable readable
writable operable functional operational interactive drawn shown
completed done""".split())
# Fix15: jaan-bujh app/UI ghatna varg (marker/key me benign, nested
# assertion me nahi): photo cropped / form submitted / panel hidden
# runner saboot nahi. Anjaan -ed is varg se bahar fail-closed hai.
_BENIGN_EVENT = set("""cropped resized edited compressed converted
formatted skipped paused resumed muted unmuted liked shared
bookmarked followed printed copied pasted typed clicked tapped
hovered scrolled zoomed rotated flipped filtered sorted selected
checked unchecked toggled expanded collapsed hidden animated
highlighted focused blurred pressed dragged dropped-file""".split())
_BENIGN_DOMAIN = set("""photo image picture video audio media
banner advertisement fetch user visitor customer""".split())
# Absence me benign varg: bina-charge/delay jaisi aam baat structural
# note me saboot nahi; anjaan ummeed-noun fail-closed hai.
_BENIGN_ABSENCE = set("""charge cost fee price ad advertisement
sugar doubt hassle worry spam clutter delay interruption
disruption outage downtime glitch""".split())
_PENDING_PRED = set("""pending unsettled unresolved outstanding
awaiting deferred waiting queued running loading incomplete
unfinished busy processing progress spinning hanging active""".split())
# active akela status/label benign hai; subject ke saath pending
# arth key-grammar me hai, value assertion me nahi.
_PENDING_PRED.discard("active")
_NEUTRAL = set("""occurred happened went took became become seems
seemed looks looked""".split())
_GREETING = set("""welcome hello hi thanks thank please bye
goodbye morning afternoon evening visitors visitor""".split())
_EXPECTED_NOUN = set("""response reply answer result output data
signal heartbeat connection access permission entry record""".split())
_EN_PARTICIPLE = set("""frozen broken hidden forgotten stolen
fallen swollen beaten driven shaken written taken given shown
drawn grown known thrown worn torn born""".split())
_RUNNER_SUBJECT = set("""script callback async timer listener
worker page js runtime execution promise operation task job request
response snapshot dom process run load navigation render rendering
connection work session renderer tab browser engine thread socket
client server host guest sandbox isolate context frame window
document element node queue pipeline handler queue output log
entry record item row line message event content payload detail
info history result data body text html code input""".split())
_DATA_SUBJECT = set("""log output snapshot dom data result response
body text html page entry record item row line message event
content payload detail info history queue error callback""".split())
_NEG = set("""no not never without none non""".split())


def _predicate_class(w):
    """Shabd ka predicate varg aakaar se: bad/good/pending/unknown
    (morphology wala anjaan predicate) ya None (predicate nahi)."""
    if w in _BAD_PRED:
        return "bad"
    if w in _GOOD_PRED:
        return "good"
    if w in _PENDING_PRED:
        return "pending"
    if w in _NEUTRAL or w in _GREETING:
        return None
    if w in _EN_PARTICIPLE:
        return "unknown"
    if len(w) >= 5 and w.endswith("ed") and not w.endswith("eed") \
            and w not in ("indeed", "hundred", "sacred", "kindred"):
        return "unknown"
    if len(w) >= 6 and w.endswith("ing") and w not in (
            "string", "during", "morning", "evening", "ceiling",
            "king", "thing", "spring"):
        return "unknown"
    if len(w) >= 6 and w.endswith("less") and w not in (
            "unless", "nevertheless"):
        return "bad"
    for pre in ("un", "in", "im", "ir", "non"):
        if w.startswith(pre) and len(w) >= len(pre) + 4 and \
                w.endswith(("ive", "able", "ible", "ed", "en",
                            "ing", "ous")):
            return "bad"
    return None


def _neg_prefix_stem(w):
    """un-/in-/im-/ir-/non-/dis- upasarg ka stem (undelivered ->
    delivered): dohri negation pehchan ke liye."""
    for pre in ("un", "in", "im", "ir", "non", "dis"):
        if w.startswith(pre) and len(w) >= len(pre) + 4:
            stem = w[len(pre):]
            if _predicate_class(stem) or stem.endswith("ed"):
                return stem
    return None


def _adj_shape(w):
    """Visheshan aakaar: -able/-ible/-ive/-ous/-ful/-al (usable,
    readable, functional). Negated roop hi saboot hai, affirmed
    akela nahi (worker usable saaf hai)."""
    return len(w) >= 6 and w.endswith(
        ("able", "ible", "ive", "ous", "ful")) or \
        (len(w) >= 8 and w.endswith("al") and
         w not in ("arrival", "denial", "removal", "signal"))


def _assertion_label(words, classes):
    wset = set(words)
    if wset & {"killed", "terminated", "dead", "died"}:
        return ("killed", "killed")
    if wset & {"hang", "hung", "stalled", "stall", "froze",
               "frozen", "spinning", "stuck"}:
        return ("hang", "callback-timeout")
    if wset & {"timeout", "timed"}:
        return ("timeout", "timeout")
    if classes and classes <= {"pending"}:
        return ("error", "unsettled-async")
    return ("error", "callback-error")


def _assertion_verdict(words, bare=True):
    """Chhota structural haalat-dava (<=6 shabd) polarity se:
    affirmed bad/pending/anjaan predicate saboot, negated bad
    saaf, negated good/anjaan saboot, affirmed good saaf, absence
    (no response) saboot. Lambi ordinary sentence, greeting,
    akela label (loading/hello) benign. bare=False (config value)
    akela shabd enum chhoot, dava-phrase saboot hi hai."""
    if not words or len(words) > 6:
        return None
    if len(words) == 1 and not bare:
        return None
    preds = [(i, w, _predicate_class(w)) for i, w in enumerate(words)]
    preds = [(i, w, c) for i, w, c in preds if c]
    neg_idx = [i for i, w in enumerate(words) if w in _NEG]
    free_neg = any(w in ("free", "less") for w in words)

    def negated(i, cls):
        if any(j < i for j in neg_idx):
            return True
        # error-free / pending-free: free bad/pending ko kaatta hai.
        return free_neg and cls in ("bad", "pending")

    # Greeting/ordinary: bad dava na ho to benign (thanks for
    # visiting, welcome to our page).
    if set(words) & _GREETING and not any(
            c in ("bad", "pending") and not negated(i, c)
            for i, w, c in preds) and not any(
            c == "good" and negated(i, c) for i, w, c in preds):
        return None
    # Absence (fix15 jad): no/without/none + anjaan ummeed-noun bhi
    # saboot hai (no beacon from gateway, without receipt) — noun
    # suchi par nahi. Bad/pending noun negated saaf hai (no errors,
    # no pending, without interruption); benign-absence varg
    # (without charge) aur greeting saaf hai.
    for j in neg_idx:
        if words[j] not in ("no", "without", "none"):
            continue
        for w in words[j + 1:j + 4]:
            if w in ("any", "longer", "more", "further", "a", "an",
                     "the"):
                continue
            cls = _predicate_class(w)
            if cls in ("bad", "pending") or w in _BENIGN_ABSENCE \
                    or w in _GREETING or w in _NEUTRAL:
                break
            if w in ("from", "of", "for", "to", "in", "on", "at"):
                break
            return ("error", "callback-error")
    # Negated visheshan-aakaar (not usable/readable/functional):
    # good-capability ulta hai, suchi bina. not applicable/required
    # jaisi aam baat chhoot hai.
    for j in neg_idx:
        if words[j] in ("not", "never", "no"):
            for w in words[j + 1:j + 3]:
                if w in ("applicable", "required", "needed",
                         "necessary", "longer", "more", "yet", "now",
                         "again", "only", "just"):
                    continue
                if _predicate_class(w) is None and _adj_shape(w):
                    return ("error", "callback-error")
                break
    success_guard = bool(set(words) & {"successfully", "success"})
    evidence_classes = set()
    for i, w, cls in preds:
        neg = negated(i, cls)
        # Dohri negation: not undelivered / not unresponsive —
        # upasarg wala predicate bahari negation se saaf hai.
        if neg and _neg_prefix_stem(w):
            continue
        if cls in ("bad", "pending") and not neg:
            # Akela label benign: loading/waiting/running.
            if len(words) == 1 and w in ("loading", "waiting",
                                         "running", "processing",
                                         "busy", "hanging",
                                         "spinning"):
                continue
            evidence_classes.add(cls)
        elif cls == "good" and neg:
            evidence_classes.add(cls)
        elif cls == "unknown" and neg and len(words) >= 2:
            evidence_classes.add(cls)
        elif cls == "unknown" and not neg:
            if success_guard:
                continue
            # Akela -ing label benign (visiting); -ed/-en/-less/
            # un- akela bhi haalat hai (halted/stuck/unresponsive).
            if len(words) == 1 and w.endswith("ing"):
                continue
            evidence_classes.add(cls)
    if evidence_classes:
        return _assertion_label(words, evidence_classes)
    return None


def _marker_verdict(text):
    """Marker arth-grammar (fix14 structural): scriptErrors/
    callbackErrors entry runner-cap/loss/duration dava ho to
    saboot. Filler-band hata: core concept aakaar se — truncated
    kahin bhi (negation chhod), loss-predicate + data-vishay,
    took+long/ages, exceeded+duration, hang+runner-vishay, aur
    affirmed predicate + runner/data-vishay. Photo cropped /
    fetch failed / user cancelled vishay-varg se bahar benign;
    negated dava (not truncated, never froze) benign."""
    words = [_singular(w) for w in
             _expand_words(_norm_words(text).split())]
    if not words or len(words) > 8:
        return None
    wset = set(words)
    compact = "".join(words)
    if _is_oom_words(words):
        return ("memory", "heap-out-of-memory")
    if compact.startswith("signal") and compact[6:].isdigit():
        return ("killed", f"signal-{compact[6:]}")
    if len(words) == 2 and words[0] == "signal" and words[1].isdigit():
        return ("killed", f"signal-{words[1]}")
    neg_idx = [i for i, w in enumerate(words) if w in _NEG]

    def affirmed(word):
        return any(w == word and not any(j < i for j in neg_idx)
                   for i, w in enumerate(words))

    def any_affirmed(ws):
        return any(affirmed(w) for w in ws)

    # Kata-hua concept kahin bhi, negation chhod kar.
    if any_affirmed(("truncated", "truncation")):
        if wset & {"log", "output", "entry", "message"}:
            return ("error", "log-cap")
        return ("error", "snapshot-truncated")
    # Loss-predicate + data-vishay (entries dropped, html trimmed,
    # output cut short). Cut short/off akela bhi idiom saboot hai.
    success_guard = bool(wset & {"successfully", "success"})
    loss = ("elided", "trimmed", "dropped", "omitted", "purged",
            "removed", "discarded", "shortened", "clipped",
            "erased", "deleted", "wiped", "lost", "missing",
            "abridged", "condensed", "pruned", "snipped",
            "curtailed", "abbreviated")
    # Fix15: loss-predicate + anjaan vishay bhi kata saboot hai
    # (vault abridged), vishay suchi par nahi. Benign-domain vishay
    # (photo deleted) aur success-guard chhoot hai; cropped sirf
    # data-vishay par hai (photo cropped benign barkarar).
    benign_domain_only = bool(wset & _BENIGN_DOMAIN) and not \
        (wset & _DATA_SUBJECT)
    if not success_guard and not benign_domain_only and \
            ((affirmed("cut") and wset & {"short", "off"}) or
             (any_affirmed(loss) and len(words) >= 2) or
             (affirmed("cropped") and wset & _DATA_SUBJECT)):
        if wset & {"log", "entry", "message", "output"}:
            return ("error", "log-cap")
        return ("error", "snapshot-truncated")
    if any_affirmed(("incomplete", "unfinished")) and \
            len(words) >= 2 and not success_guard:
        return ("error", "snapshot-truncated")
    # Duration-excess aakaar: anjaan vishay + indefinitely/endlessly
    # (uplink lingered indefinitely) timeout hai, suchi bina.
    if any_affirmed(("indefinitely", "endlessly", "eternally")) \
            and len(words) >= 2:
        return ("timeout", "timeout")
    # Duration-excess: took far/way/too long, took ages/forever,
    # exceeded allowed duration, longer than allowed.
    if affirmed("took") and (wset & {"age", "ages", "forever",
                                     "eternity"} or
                             ("long" in wset and
                              (wset & {"too", "far", "way", "much",
                                       "so", "very", "really"} or
                               len(words) <= 4))):
        if "callback" in wset:
            return ("hang", "callback-timeout")
        if "snapshot" in wset:
            return ("hang", "snapshot-timeout")
        return ("timeout", "timeout")
    if any_affirmed(("exceeded", "exceed", "exceeds")) and \
            wset & {"duration", "deadline", "window"}:
        return ("timeout", "timeout")
    if "longer" in wset and wset & {"allowed", "than", "limit",
                                    "expected"}:
        return ("timeout", "timeout")
    if affirmed("stack") and wset & {"overflow", "exceeded"}:
        return ("error", "stack-overflow")
    # Hang: runner-vishay ya hung-up ya akela roop.
    if any_affirmed(("hang", "hung", "stalled", "stall")) and \
            (wset & _RUNNER_SUBJECT or "up" in wset or
             len(words) <= 3):
        if "callback" in wset:
            return ("hang", "callback-timeout")
        if "snapshot" in wset:
            return ("hang", "snapshot-timeout")
        return ("hang", "callback-timeout")
    # Timeout aakaar: timeout + aux/runner-vishay/ank hi (fetch
    # failed wala TimeoutError marker nahi banta).
    aux = {"was", "is", "has", "been", "be", "got", "were", "are",
           "the", "a", "an", "of", "for", "after", "before",
           "during", "while", "at", "in", "on", "to", "out",
           "timed", "time", "timeout", "error", "failure",
           "occurred", "exceeded", "reached", "hit",
           "ms", "s", "sec", "second", "minute", "limit", "cap"}
    if (affirmed("timeout") or
            any(words[i:i + 2] in (["timed", "out"], ["time", "out"])
                for i in range(len(words) - 1))) and \
            all(w in aux or w in _RUNNER_SUBJECT or w.isdigit()
                for w in words):
        if "callback" in wset:
            return ("hang", "callback-timeout")
        if "snapshot" in wset:
            return ("hang", "snapshot-timeout")
        return ("timeout", "timeout")
    if affirmed("deadline") and wset & {"exceeded", "passed",
                                        "expired", "reached",
                                        "hit", "elapsed",
                                        "missed"}:
        return ("timeout", "timeout")
    if "time" in wset and "limit" in wset and \
            any_affirmed(("exceeded", "reached", "hit")):
        return ("timeout", "timeout")
    if affirmed("expired") and wset & _RUNNER_SUBJECT:
        return ("timeout", "timeout")
    for core, label, status in (("log", "log-cap", "error"),
                                ("output", "output-cap", "killed")):
        if core in wset and ("cap" in wset or
                             ("limit" in wset and
                              wset & {"exceeded", "reached", "hit",
                                      "full"})):
            return (status, label)
    size_subject = wset & {"script", "code", "input", "payload",
                           "output", "response", "request"}
    size_core = ("too" in wset and wset & {"big", "large", "huge",
                                           "long"}) or \
        (wset & {"size", "length"} and
         wset & {"exceeded", "reached", "hit"}) or \
        bool(wset & {"huge", "oversized", "overlong"}) or \
        (wset & {"big", "large"} and len(words) <= 3)
    if size_subject and size_core:
        if size_subject == {"output"}:
            return ("killed", "output-cap")
        return ("error", "script-too-large")
    # Fallback dava (fix15 jad): marker = wahi assertion grammar,
    # vishay suchi bina — anjaan vishay fail-closed hai (rasterizer
    # shattered marker me bhi saboot, nested jaisa hi). Chhoot sirf
    # aakaar se: success-guard, user-agent, benign-event predicate,
    # benign-domain+failed/cancelled, error-naam wali aam script
    # galti (TypeError: ...), cannot-read jaisi aam JS galti.
    if success_guard or "user" in wset or "visitor" in wset:
        return None
    if words and words[0].endswith("error") and len(words[0]) > 5:
        return None
    if words[:1] in (["cannot"], ["cant"], ["couldnt"]) and \
            len(words) >= 2 and words[1] in (
                "read", "access", "set", "get", "call", "convert",
                "assign", "define", "find", "create"):
        return None
    preds = [w for w in words if _predicate_class(w)]
    if preds and all(w in _BENIGN_EVENT for w in preds):
        return None
    if wset & _BENIGN_DOMAIN and preds and all(
            w in _BENIGN_EVENT or w in ("failed", "cancelled",
                                        "canceled")
            for w in preds):
        return None
    return _assertion_verdict(words, bare=True)


class OomScanner:
    """Stderr rolling OOM khoj: poori stream, unicode fold ke saath.
    Chunk-seema par kata UTF-8/camel/phrase jud jata hai; sirf
    normalize tail rakha jata hai. Shabd-seema pakki: phrase ke
    baad separator aane par hi pakda jata hai, EOF par finish()."""

    def __init__(self):
        self.tail = " "
        self.found = False
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.pending = ""  # camel acronym seema ke liye ek char rok
        self.prev = ""

    def _emit(self, text):
        out = []
        last_space = self.tail.endswith(" ")
        for ch in text:
            if ch == " ":
                if last_space:
                    continue
                last_space = True
            else:
                last_space = False
            out.append(ch)
        combined = self.tail + "".join(out)
        words = combined.strip().split()
        # Aakhiri shabd adhura ho sakta hai: use chhod kar jaancho,
        # finish() use seema maan kar jaanchega.
        if combined and not combined.endswith(" ") and words:
            words = words[:-1]
        if _is_oom_words(words):
            self.found = True
        if len(combined) > 256:
            cut = combined[-256:]
            sp = cut.find(" ")
            # Beech-shabd kata suffix nakli akela shabd na bane.
            self.tail = cut[sp:] if sp >= 0 else "x" + cut
        else:
            self.tail = combined

    def feed(self, chunk):
        if self.found:
            return
        text = self.pending + self.decoder.decode(chunk)
        if not text:
            return
        # Aakhiri char roko: agla char camel-seema tay karega.
        self.pending = text[-1]
        text = text[:-1]
        nxt_of_last = self.pending
        out = []
        for i, raw in enumerate(text):
            folded = _fold_char(raw)
            for ch in folded:
                if ch.isupper() and self.prev:
                    nxt = text[i + 1] if i + 1 < len(text) else nxt_of_last
                    if self.prev.islower() or self.prev.isdigit() or \
                            (self.prev.isupper() and nxt.islower()):
                        out.append(" ")
                out.append(ch.lower() if ch.isascii() and ch.isalnum()
                           else " " if not (ch.isascii() and ch.isalnum())
                           else ch)
                if ch.isalnum():
                    self.prev = ch
                else:
                    self.prev = ""
        self._emit("".join(out))

    def finish(self):
        if not self.found:
            rest = self.pending + self.decoder.decode(b"", True)
            self.pending = ""
            out = []
            for raw in rest:
                for ch in _fold_char(raw):
                    if ch.isupper() and self.prev and \
                            (self.prev.islower() or self.prev.isdigit()):
                        out.append(" ")
                    out.append(ch.lower() if ch.isascii() and ch.isalnum()
                               else " ")
                    self.prev = ch if ch.isalnum() else ""
            self._emit("".join(out) + " ")
            if _is_oom_words(self.tail.strip().split()):
                self.found = True
        return self.found


class Drain:
    """Pipe ko thread me lagatar padho; cap tak rakho, usse zyada gin kar
    phenko taaki writer kabhi pipe par atke nahi. Stderr drain OOM
    phrase poori stream me khojta hai (rakha-buf cap se aage bhi)."""

    def __init__(self, stream, cap, scan_oom=False):
        self.stream = stream
        self.cap = cap
        self.buf = bytearray()
        self.total = 0
        self.scanner = OomScanner() if scan_oom else None
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            while True:
                chunk = self.stream.read1(65536)
                if not chunk:
                    break
                with self.lock:
                    self.total += len(chunk)
                    room = self.cap - len(self.buf)
                    if room > 0:
                        self.buf += chunk[:room]
                    if self.scanner is not None:
                        self.scanner.feed(chunk)
        except Exception:
            pass

    def start(self):
        self.thread.start()

    def join(self, timeout=5):
        self.thread.join(timeout)

    def snapshot(self):
        # Join timeout ke baad bhi drain thread buf badal sakta hai;
        # lock ke andar copy lo taaki aadha-badla buf na mile.
        with self.lock:
            oom = self.scanner.finish() if self.scanner else False
            return bytes(self.buf), self.total, oom


KNOWN_STATUS = {"ok", "timeout", "hang", "killed", "error", "denied",
                "memory"}
COUNTER_FIELDS = ("callbackTimeouts", "logCapHits", "logsDropped")


class DuplicateKey(Exception):
    """JSON me duplicate key = do sach; ek hi sachha JSON chahiye."""


def _no_dup_object(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise DuplicateKey(k)
        obj[k] = v
    return obj


def _bad_constant(name):
    # NaN/Infinity JSON nahi hai; fail-closed parse error bane.
    raise ValueError(f"bad-constant {name}")


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)



def _scalar_leaves(v, depth=0):
    """Value ke andar ke scalar patte (string/number/bool), gehrai
    bandhi. Dict/list kitna bhi nested ho, asal galti patte par hai."""
    if depth > 32:
        return ["<deep>"]
    if isinstance(v, str):
        return [v] if not _is_blank(v) else []
    if isinstance(v, bool):
        return [str(v).lower()] if v else []
    if isinstance(v, (int, float)):
        return [str(v)] if v != 0 else []
    if isinstance(v, list):
        out = []
        for e in v:
            out += _scalar_leaves(e, depth + 1)
        return out
    if isinstance(v, dict):
        out = []
        for e in v.values():
            out += _scalar_leaves(e, depth + 1)
        return out
    return []


def _value_has_evidence(v):
    """Error-field ka koi bhi gair-khaali roop saboot hai: string,
    dict, nested/mixed array, number/bool/null entry (shape). Sirf
    khaali (null/false/0/blank/empty/all-blank) saboot nahi."""
    if v is None or v is False:
        return False
    if isinstance(v, str):
        return not _is_blank(v)
    if isinstance(v, bool):
        return True
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, list):
        return any(_value_has_evidence(e) or
                   not isinstance(e, (str, dict, list)) for e in v)
    if isinstance(v, dict):
        return any(_value_has_evidence(e) for e in v.values())
    return True


def _err_values(obj, field):
    """Known error-list: entry string / dict (error/message/detail/
    koi bhi patta) / nested list chalti hai; number/bool/null entry
    shape-kharab hai. Khaali entry saboot nahi."""
    if field not in obj:
        return [], True
    raw = obj[field]
    if not isinstance(raw, list):
        return [], False
    vals = []
    for e in raw:
        if isinstance(e, str):
            if not _is_blank(e):
                vals.append(e)
        elif isinstance(e, (dict, list)):
            # error/message pehle, warna koi bhi asal patta.
            chosen = None
            if isinstance(e, dict):
                for key in ("error", "message"):
                    if key in e and not isinstance(e[key], str):
                        return [], False
                    if key in e and not _is_blank(e[key]):
                        chosen = e[key]
                        break
            if chosen is not None:
                vals.append(chosen)
            else:
                vals += _scalar_leaves(e)
        else:
            return [], False
    return vals, True


def _error_verdict(err):
    """Ok ke saath error field ka label: marker/OOM niyam se."""
    t = _norm_token(err)
    if t in ("supervisor-timeout-kill",) or t.startswith("signal-"):
        return "killed"
    if t in ("rss-cap-kill", "heap-out-of-memory") or _is_oom_text(err):
        return "memory"
    marker = _marker_verdict(err)
    if marker:
        return marker[0]
    if t in ("callback-timeout", "snapshot-timeout"):
        return "hang"
    return "error"


def _classify_key(key):
    """Structural key ka parivar token-arth se (fix12): token set par
    niyam, naam-soochi nahi. timersPending/activeAsync/
    pendingCallbacks koi bhi kram/plural/glued roop ek niyam se;
    negation kahin bhi (errorFreeMode/hasNoErrors/errorsCleared)
    negated parivar; config token (errorMode/maxErrors/errorRate/
    pendingTimeoutMs) alag parivar taaki benign overblock ghate.
    Return (kind, tokens) kind: error/negated/settled/truncated/
    counter/status/config/None(unknown)."""
    raw, tokens = _key_tokens(key)
    if not tokens:
        return None, tokens
    tset = set(tokens)
    err_words = ("error", "failure", "exception", "rejection",
                 "fault", "issue", "problem", "crash", "crashed",
                 "failed", "fatal", "denied", "aborted", "hung",
                 "killed", "oom")
    errorish = bool(tset & set(err_words)) or any(
        t.startswith(x) and len(t) - len(x) <= 2
        for t in tokens for x in err_words)
    negation = bool(tset & {"no", "not", "never", "without", "non",
                            "none", "zero", "free", "less", "cleared",
                            "clean"})
    # Dohri negation (errorsNotCleared/notErrorFree) ulta arth hai:
    # not/never ke saath dusra negation token ho to negated nahi.
    double_neg = bool(tset & {"not", "never"}) and bool(
        tset & {"no", "free", "less", "cleared", "clean", "without",
                "none", "zero"})
    # Fix15: negation parivar aakaar se — no/not/without/free/clean
    # + koi bhi head (noBeacon, backlogFree, queueFree) negated hai,
    # head suchi par nahi. not+good ulta hai (notReady/notLoaded:
    # true saboot) — woh error parivar hai. Config aakaar
    # (noErrorMode) aur bound seema chhoot hai.
    config_token = bool(tset & {"mode", "policy", "config",
                                "setting", "handler", "level",
                                "rate", "ratio", "percent"})
    good_token = any(_predicate_class(t) == "good" and
                     t not in ("free", "clean", "ok", "cleared")
                     for t in tokens)
    bound_token = bool(tset & {"max", "maximum", "limit", "limits",
                               "threshold", "allowed", "budget",
                               "ceiling", "quota", "cap",
                               "allowance"})
    if negation and not double_neg and len(tokens) >= 2 and \
            not config_token and not bound_token:
        if good_token and tset & {"not", "never", "no", "without",
                                  "non", "none"}:
            return "error", tokens
        if not good_token:
            return "negated", tokens
    if errorish and negation and not double_neg:
        return "negated", tokens
    # Fix14: negation + pending-head bhi negated hai (noPending/
    # pendingFree/noActiveTimers): truthy saaf, false saboot.
    # notSettled ulta hai — settled good-head hai, pending-head
    # nahi, woh settled parivar me hi rehta hai.
    pending_head = bool(tset & {"pending", "outstanding",
                                "unresolved", "awaiting",
                                "deferred", "waiting", "queued",
                                "unfinished", "incomplete",
                                "active", "running", "busy",
                                "live", "hung", "stalled"})
    if pending_head and negation and not double_neg and \
            "settled" not in tset:
        return "negated", tokens
    # Bad-state aakaar: timedOut, memory/heap/ram+exceeded/exhausted/
    # overflow/full — value sach (_value_has_evidence) faisla karega,
    # false/0 benign barkarar.
    if any(tokens[i:i + 2] in (["timed", "out"], ["out", "timed"])
           for i in range(len(tokens) - 1)) or \
            (tset & {"memory", "heap", "ram"} and
             tset & {"exceeded", "exhausted", "overflow", "full"}):
        return "error", tokens
    # Bound-qualifier (max/limit/threshold/allowed/budget/ceiling/
    # quota) wala naam seema hai, asal haalat nahi — config parivar.
    # Par exceeded/reached/hit/remaining/left asal ghatna hai, use
    # chhoot nahi (maxPendingExceeded saboot hi rahega).
    # Fix14: bound varg me cap/allowance bhi (pendingCap/
    # pendingAllowance seema hai, overblock nahi).
    bound = bool(tset & {"max", "maximum", "limit", "limits",
                         "threshold", "allowed", "budget",
                         "ceiling", "quota", "cap", "allowance"})
    # Asal-ghatna aakaar se: event-noun ya -ed participle token
    # (exhausted/depleted/breached/drained/saturated/trimmed...)
    # config chhoot kaat deta hai. allowed/enabled/configured
    # jaise config-shabd chhoot me hain. Good-completion -ed
    # (loaded/resolved) ghatna-bad nahi, goodstate hai (neeche).
    _ed_exempt = {"allowed", "enabled", "disabled", "configured",
                  "defined", "specified", "seeded"}
    event = bool(tset & {"exceeded", "reached", "hit", "occurred",
                         "remaining", "left", "overflow", "breach",
                         "exhaustion", "depletion", "saturation",
                         "full", "missed", "dropped", "expired"}) or \
        any(len(t) >= 5 and t.endswith("ed") and
            not t.endswith("eed") and t not in _ed_exempt and
            _predicate_class(t) in ("bad", "unknown")
            for t in tokens)
    actual = event
    if "truncated" in tset or "truncation" in tset:
        # Config roop sirf seema-aakaar: truncationLimit/
        # maxTruncation/truncatedLength. resultTruncatedForOutputCap
        # jaisa ghatna-naam config nahi, kata saboot hai.
        config_shape = tset <= {"truncated", "truncation", "length",
                                "size", "byte", "bytes", "limit",
                                "max", "maximum", "threshold",
                                "allowance", "quota", "budget",
                                "ceiling", "allowed", "cap"}
        if config_shape and (tset & {"length", "size"} or bound):
            return "config", tokens
        return "truncated", tokens
    if "timeouts" in raw or ("cap" in tset and "hit" in tset) or \
            ("timeout" in tset and
             tset & {"count", "total", "hit", "occurred"}):
        return "counter", tokens
    # Bound + asal ghatna = saboot parivar, value faisla karega
    # (pendingQuotaExhausted:true saboot, :false saaf).
    if bound and event:
        return "error", tokens
    subject = bool(tset & {"timer", "async", "callback", "task",
                           "job", "promise", "work", "operation",
                           "listener", "request"})
    settled_kind = "settled" in tset or "unsettled" in tset or \
        bool(tset & {"pending", "outstanding", "unresolved",
                     "awaiting", "deferred"}) or \
        any(tokens[i:i + 2] in (["in", "flight"], ["in", "progress"])
            for i in range(len(tokens) - 1)) or \
        (bool(tset & {"waiting", "queued", "unfinished",
                      "incomplete", "active", "remaining", "left",
                      "running", "open", "scheduled", "live",
                      "busy"}) and subject)
    if settled_kind:
        # Fix13: maxPending/pendingLimit/maxActiveTimers seema hai,
        # asal pending nahi — config. Samay-seema (pendingTimeoutMs)
        # bhi config. Asal nishan (exceeded/remaining/left/count ke
        # saath samay) chhoot nahi paata.
        if bound and not actual:
            return "config", tokens
        if tset & {"ms", "delay", "duration", "interval", "timeout",
                   "deadline"} and not tset & {"count", "total",
                                               "remaining", "left"}:
            return "config", tokens
        return "settled", tokens
    # Vishay + ghatna-predicate naam (workerVanished/entriesDropped)
    # saboot parivar; vishay + good-completion (pageLoaded/
    # promiseResolved) goodstate: true saaf, false saboot. Akela
    # skipped/seeded vishay bina hai, unknown hi rehta hai.
    # Fix15: vishay suchi hata — anjaan vishay + ghatna-predicate
    # (rasterizerShattered) saboot parivar, anjaan vishay +
    # good-completion (uplinkEstablished, bannerDisplayed)
    # goodstate hai. Benign-event predicate (photoCropped,
    # itemsSkipped, panelHidden) aur config/bound aakaar chhoot.
    # Akela bad/anjaan predicate naam (shattered:true) bhi saboot
    # parivar hai, value faisla karta hai.
    event_pred = any(
        _predicate_class(t) in ("bad", "unknown") and
        t not in _BENIGN_EVENT and
        t not in ("allowed", "enabled", "disabled", "configured",
                  "defined", "specified", "seeded")
        for t in tokens)
    if event_pred and not errorish and not config_token and \
            not bound_token:
        return "error", tokens
    if len(tokens) >= 2 and good_token and \
            not (tset & {"status", "state"}) and not bound_token \
            and not config_token:
        return "goodstate", tokens
    if errorish and tset & {"status", "state"}:
        return "error", tokens
    if tset & {"status", "state"} and len(tokens) <= 3:
        return "status", tokens
    if errorish:
        if tset & {"exceeded", "reached", "hit"}:
            return "error", tokens
        if tset & {"handler", "handling", "boundary", "reporting",
                   "tracking", "level", "policy", "config",
                   "setting", "enabled", "disabled", "mode", "max",
                   "maximum", "limit", "allowed", "threshold",
                   "rate", "ratio", "percent", "budget", "ceiling",
                   "quota", "cap", "allowance"}:
            return "config", tokens
        return "error", tokens
    return None, tokens


def _settled_evidence(tokens, v):
    """Settled/pending field ka sach token-arth se: settled sirf asal
    true par saaf, unsettled sirf asal false/0 par, pending/active/
    outstanding ginti>0 ya truthy roop saboot, 0/false/khaali saaf.
    Type-jhooth (string \"2\") bhi saboot hai."""
    if v is None:
        return False
    tset = set(tokens)
    if "unsettled" in tset or ("not" in tset and "settled" in tset):
        return not (v is False or
                    (isinstance(v, (int, float)) and
                     not isinstance(v, bool) and v == 0) or
                    (isinstance(v, str) and
                     _norm_words(v) in ("false", "no", "0", "")))
    if "settled" in tset:
        # settledCount/settledTotal ginti hai, haalat nahi.
        if tset & {"count", "total"} and \
                isinstance(v, (int, float)) and \
                not isinstance(v, bool):
            return v < 0
        return v is not True
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, (list, dict)):
        return _value_has_evidence(v) or len(v) > 0
    if isinstance(v, str):
        return _norm_words(v) not in ("false", "no", "0", "")
    return True


def _truncated_evidence(v):
    if v is None or v is False:
        return False
    if v is True:
        return True
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return _norm_words(v) not in ("false", "no", "0", "")
    if isinstance(v, (list, dict)):
        return len(v) > 0
    return True


def _negated_evidence(tokens, v):
    """Negated-naam (errorFree/hasNoErrors/errorsCleared) ka sach
    value se: truthy = saaf (benign), false/0 = saboot ulta hai
    (errorFree:false matlab error hai), khaali/null saaf."""
    if v is None:
        return False
    if v is False:
        return True
    if v is True:
        return False
    if isinstance(v, (int, float)):
        # errorsCleared:0 ginti ho sakti hai; errorFree/hasNoErrors:0
        # boolean-jhooth hai.
        if set(tokens) & {"cleared", "clean"}:
            return v < 0
        return v <= 0
    if isinstance(v, str):
        return _norm_words(v) in ("false", "no", "0")
    if isinstance(v, (list, dict)):
        return _value_has_evidence(v)
    return False


def _good_evidence(tokens, v):
    """Goodstate-naam (pageLoaded/promiseResolved) ka sach: true
    saaf, false/0 saboot (kaam hua hi nahi), string dava grammar
    se, khaali/null saaf."""
    if v is None or v is True:
        return False
    if v is False:
        return True
    if isinstance(v, (int, float)):
        return v <= 0
    if isinstance(v, str):
        if _norm_words(v) in ("false", "no", "0"):
            return True
        return _unknown_value_verdict(v, bare=False) is not None
    if isinstance(v, (list, dict)):
        return _value_has_evidence(v)
    return False


def _status_verdict(v):
    """Status/state field ka value-arth: ok/success/ready benign,
    error/failed/timeout/hang/killed/memory/denied saboot,
    pending/loading/running unsettled saboot, anjaan shabd benign
    (page status overblock nahi). Marker roop bhi pakda jata hai."""
    if isinstance(v, (list, dict)):
        for leaf in _scalar_leaves(v):
            got = _status_verdict(leaf)
            if got:
                return got
        return None
    if not isinstance(v, str) or _is_blank(v):
        return None
    marker = _marker_verdict(v)
    if marker:
        return marker
    # Status value bhi wahi unknown-value grammar: "the worker
    # was killed" / "worker died" status me bhi saboot, anjaan
    # saaf shabd (ready/complete/active) benign barkarar.
    got = _unknown_str_verdict(v)
    if got:
        return got
    words = [_singular(w) for w in _norm_words(v).split()]
    if len(words) > 3:
        return None
    wset = set(words)
    if wset <= {"ok", "success", "successful", "ready", "complete",
                "completed", "done", "idle", "settled", "clean",
                "passed", "pass", "good", "fine", "normal",
                "healthy", "online", "live", "alive", "working",
                "active", "available", "responsive"}:
        return None
    if wset & {"timeout", "timed"}:
        return ("timeout", "timeout")
    if wset & {"hang", "hung", "stalled"}:
        return ("hang", "callback-timeout")
    if "killed" in wset:
        return ("killed", "killed")
    if wset & {"memory", "oom"}:
        return ("memory", "heap-out-of-memory")
    if wset & {"error", "errored", "failed", "failing", "failure",
               "exception", "rejected", "denied", "crash", "crashed",
               "aborted", "fatal", "overflow", "broken", "unhealthy",
               "fault", "issue", "problem"}:
        return ("error", "callback-error")
    if wset & {"pending", "loading", "running", "waiting", "queued",
               "unsettled", "incomplete", "unfinished", "progress",
               "processing", "busy", "starting"}:
        return ("error", "unsettled-async")
    return None


def _unknown_value_verdict(v, depth=0, bare=True):
    """Unknown structural field me error-ish value (fix12 jad,
    fix13 gehrai): naam anjaan ho par value kahin bhi — nested
    dict/list kitna bhi gehra — chhota marker/OOM/subject+bad-
    state/bare-bad phrase ho to saboot, ok nahi bachta. Lambi
    ordinary sentence, negation roop (no errors / worker not
    killed / error free), page label benign. Sirf structural
    field par lagta hai, body attrs/text/title/logs/result par
    nahi (woh scan context alag rakhta hai).
    bare=False config value ke liye: akela bad-shabd (errorMode:
    "error") chhoot, par subject+bad-state/marker bhes nahi."""
    # Iterative scan: gehrai recursion-seema se na ruke; node
    # budget paar ho to fail-closed evidence-shape, chup nahi.
    stack = [(v, depth, bare)]
    seen = 0
    while stack:
        cur, d, cur_bare = stack.pop()
        seen += 1
        if seen > 200_000 or d > 2000:
            return ("error", "evidence-shape")
        if isinstance(cur, list):
            stack.extend((e, d + 1, cur_bare) for e in cur)
            continue
        if isinstance(cur, dict):
            # Nested key ka parivar gehrai par bhi barkarar: unknown
            # parent (meta) ke andar config/negated/goodstate/status
            # key ka akela enum-shabd (errorMode:"error") overblock
            # nahi, par subject+bad-state bhes bare=False se bhi
            # pakda jata hai. Anjaan key par bare jaari.
            for k, e in cur.items():
                kind, _ = _classify_key(k)
                child_bare = False if kind in (
                    "config", "negated", "goodstate", "status") \
                    else cur_bare
                stack.append((e, d + 1, child_bare))
            continue
        if not isinstance(cur, str) or _is_blank(cur):
            continue
        got = _unknown_str_verdict(cur, cur_bare)
        if got:
            return got
    return None


def _unknown_str_verdict(v, bare=True):
    marker = _marker_verdict(v)
    if marker:
        return marker
    if _is_oom_text(v):
        return ("memory", "heap-out-of-memory")
    words = [_singular(w) for w in
             _expand_words(_norm_words(v).split())]
    return _assertion_verdict(words, bare)


def _scan_evidence(obj):
    """Dom/top structural saboot ek jad se: iterative scan, context
    ke saath. Page content (dom.title, body attrs/text/tag, logs,
    result) kabhi saboot nahi; structural field kahin bhi ho —
    token-arth parivar, dom.error/dom.status value, unknown field
    me error-ish value — pakda jata hai. Priority hang/timeout/
    memory pehle, phir error."""
    candidates = []  # (priority, status, error)
    stack = [(obj, "root", 0)]
    seen = 0
    while stack:
        value, ctx, depth = stack.pop()
        seen += 1
        if seen > 200_000 or depth > 2000:
            candidates.append((50, "error", "evidence-shape"))
            break
        if isinstance(value, list):
            for e in value:
                stack.append((e, "body" if ctx == "body-children"
                              else "generic", depth + 1))
            continue
        if not isinstance(value, dict):
            continue
        for key, v in value.items():
            compact = _compact(key)
            if ctx == "root":
                if compact in ("status", "result", "logs", "exit",
                               "elapsedms", "peakrssmb", "netns",
                               "outputbytes", "snapshotattempts",
                               "scriptsrun", "scripterrors",
                               "callbackerrors", "error", "hangreason",
                               "snapshoterror", "callbacktimeouts",
                               "logcaphits", "logsdropped",
                               "statuscorrectedfrom", "statusraw"):
                    continue
                if compact == "dom":
                    if isinstance(v, dict):
                        stack.append((v, "dom", depth + 1))
                    continue
                if compact == "seed":
                    stack.append((v, "generic", depth + 1))
                    continue
            elif ctx == "dom":
                if compact in ("title", "nodecount"):
                    continue
                if compact == "body":
                    if isinstance(v, dict):
                        stack.append((v, "body", depth + 1))
                    continue
            elif ctx == "body":
                if compact in ("tag", "text", "attrs"):
                    continue  # page content, saboot nahi
                if compact == "children":
                    if isinstance(v, list):
                        stack.append((v, "body-children", depth + 1))
                    elif _value_has_evidence(v):
                        candidates.append((50, "error", "evidence-shape"))
                    continue
            kind, tokens = _classify_key(key)
            if kind == "error":
                if _value_has_evidence(v):
                    marker = None
                    for leaf in _scalar_leaves(v):
                        marker = _marker_verdict(leaf)
                        if marker:
                            break
                    if marker and marker[0] in ("hang", "timeout",
                                                "memory", "killed"):
                        pri = {"hang": 20, "timeout": 10,
                               "memory": 15, "killed": 12}[marker[0]]
                        candidates.append((pri, marker[0], marker[1]))
                    elif marker:
                        candidates.append((45, marker[0], marker[1]))
                    else:
                        candidates.append((40, "error", "callback-error"))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
            elif kind == "negated":
                if _negated_evidence(tokens, v):
                    candidates.append((40, "error", "callback-error"))
                else:
                    # Negation naam ke bhes me error-ish value
                    # (errorFreeMode:"worker killed") saboot hai.
                    verdict = _unknown_value_verdict(v, bare=False)
                    if verdict:
                        pri = {"timeout": 10, "killed": 12,
                               "memory": 15, "hang": 20}.get(
                                   verdict[0], 41)
                        candidates.append((pri, verdict[0],
                                           verdict[1]))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
            elif kind == "goodstate":
                if _good_evidence(tokens, v):
                    candidates.append((40, "error", "callback-error"))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
            elif kind == "status":
                verdict = _status_verdict(v)
                if verdict:
                    pri = {"timeout": 10, "killed": 12, "memory": 15,
                           "hang": 20}.get(verdict[0], 41)
                    candidates.append((pri, verdict[0], verdict[1]))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
            elif kind == "config":
                # Config naam (maxPending aadi seema) benign hai,
                # par value marker/subject-bad-state ya list/dict
                # saboot ho to config ka bhes nahi chalega. Akela
                # bad-shabd enum (errorMode:"error") chhoot hai.
                verdict = _unknown_value_verdict(v, bare=False)
                if verdict:
                    pri = {"timeout": 10, "killed": 12,
                           "memory": 15, "hang": 20}.get(
                               verdict[0], 45)
                    candidates.append((pri, verdict[0], verdict[1]))
                elif isinstance(v, (dict, list)) and \
                        _value_has_evidence(v):
                    candidates.append((40, "error", "callback-error"))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
            elif kind == "settled":
                if _settled_evidence(tokens, v):
                    label = "unsettled-async" if "async" in tokens \
                        or "promise" in tokens else "unsettled-timers"
                    candidates.append((42, "error", label))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
            elif kind == "truncated":
                if _truncated_evidence(v):
                    candidates.append((44, "error", "snapshot-truncated"))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
            elif kind == "counter":
                if isinstance(v, bool) or not isinstance(v, (int, float)) \
                        or v < 0:
                    if v is not None:
                        candidates.append((41, "error",
                                           f"counter-type:{key}"))
                elif v > 0:
                    if "timeout" in tokens:
                        candidates.append((20, "hang", "callback-timeout"))
                    else:
                        candidates.append((43, "error", "log-cap"))
            else:
                # Fix13: unknown field kahin bhi ho (dom.meta.note,
                # body ke extra field, nested list/dict) value
                # recursively scan hota hai. Page content field
                # (title/tag/text/attrs) upar context me hi chhoote
                # hain, yahan tak aate hi nahi.
                verdict = _unknown_value_verdict(v)
                if verdict:
                    pri = {"timeout": 10, "killed": 12,
                           "memory": 15, "hang": 20}.get(
                               verdict[0], 41)
                    candidates.append((pri, verdict[0], verdict[1]))
                if isinstance(v, (dict, list)):
                    stack.append((v, "generic", depth + 1))
    if not candidates:
        return None
    candidates.sort(key=lambda c: c[0])
    return candidates[0][1], candidates[0][2]



def _downgrade(obj, status, error):
    old = obj.get("status")
    obj["status"] = status
    obj["error"] = error
    if status == "hang":
        hr = obj.get("hangReason")
        if not (isinstance(hr, str) and not _is_blank(hr)):
            obj["hangReason"] = error
    if old != status:
        obj["statusCorrectedFrom"] = old if isinstance(old, str) else None
    return obj


def correct_status(obj, returncode=0, stderr="", stderr_oom=False):
    """'ok' sirf saaf completion par (fix11 jad): process saaf,
    stderr OOM nahi, error/hang/snapshot khaali, counter sakht,
    script marker nahi, dom/top structural saboot kahin nahi
    (async/timer/listener/worker/singular/nested har roop),
    settled sach, kata snapshot nahi, saari script fail nahi.
    Sirf downgrade; dom/logs bache rehte hain."""
    st = obj.get("status")
    if st not in KNOWN_STATUS:
        obj["statusRaw"] = st if isinstance(st, str) else None
        return _downgrade(obj, "error", "unknown-status")
    if returncode is not None and returncode < 0 and st != "memory":
        return _downgrade(obj, "killed", f"signal-{-returncode}")
    if st != "ok":
        return obj
    if returncode:
        return _downgrade(obj, "error", f"exit-{returncode}")
    if stderr_oom or _is_oom_text(stderr):
        return _downgrade(obj, "memory", "heap-out-of-memory")
    if "exit" in obj and obj["exit"] is not None:
        e = obj["exit"]
        if not _is_int(e):
            return _downgrade(obj, "error", "exit-type")
        if e < 0:
            return _downgrade(obj, "killed", f"signal-{-e}")
        if e > 0:
            return _downgrade(obj, "error", f"exit-{e}")
    if "error" in obj and obj["error"] is not None:
        e = obj["error"]
        if not isinstance(e, str):
            return _downgrade(obj, "error", "error-type")
        if not _is_blank(e):
            return _downgrade(obj, _error_verdict(e), e)
    for f in COUNTER_FIELDS + ("activeTimersAtEnd", "pendingAsyncAtEnd",
                               "unhandledRejections", "scriptsRun"):
        if f in obj and obj[f] is not None and \
                (not _is_int(obj[f]) or obj[f] < 0):
            return _downgrade(obj, "error", f"counter-type:{f}")
    if "settled" in obj and obj["settled"] is not None and \
            not isinstance(obj["settled"], bool):
        return _downgrade(obj, "error", "field-type:settled")
    for f in ("hangReason", "snapshotError"):
        if f in obj and obj[f] is not None and not isinstance(obj[f], str):
            return _downgrade(obj, "error", f"field-type:{f}")
    script_errs, shape_ok = _err_values(obj, "scriptErrors")
    if not shape_ok:
        return _downgrade(obj, "error", "error-list-type:scriptErrors")
    cb_errs, shape_ok = _err_values(obj, "callbackErrors")
    if not shape_ok:
        return _downgrade(obj, "error", "error-list-type:callbackErrors")
    if "logs" in obj and (not isinstance(obj["logs"], list) or
                           any(not isinstance(x, str)
                               for x in obj["logs"])):
        return _downgrade(obj, "error", "logs-type")
    hang_reason = obj.get("hangReason")
    hang_reason = hang_reason if isinstance(hang_reason, str) and \
        not _is_blank(hang_reason) else None
    snap_err = obj.get("snapshotError")
    snap_err = snap_err if isinstance(snap_err, str) and \
        not _is_blank(snap_err) else None
    candidates = []  # (priority, status, error)
    for e in script_errs:
        marker = _marker_verdict(e)
        if marker:
            pri = {"timeout": 10, "hang": 20, "memory": 15,
                   "killed": 12}.get(marker[0], 46)
            candidates.append((pri, marker[0], marker[1]))
    if obj.get("callbackTimeouts", 0) > 0 or hang_reason:
        candidates.append((20, "hang", hang_reason or "callback-timeout"))
    if snap_err:
        marker = _marker_verdict(snap_err)
        if marker and marker[0] == "hang":
            candidates.append((21, "hang", "snapshot-timeout"))
        else:
            candidates.append((35, "error", snap_err))
    for e in cb_errs:
        if _norm_words(e) == "guest threw message timeout" or \
                " timed out " in f" {_norm_words(e)} ":
            candidates.append((22, "hang", "callback-timeout"))
            continue
        marker = _marker_verdict(e)
        if marker and marker[0] in ("hang", "timeout", "memory", "killed"):
            pri = {"hang": 22, "timeout": 10, "memory": 15,
                   "killed": 12}[marker[0]]
            candidates.append((pri, marker[0], marker[1]))
    if cb_errs:
        candidates.append((40, "error", "callback-error"))
    if obj.get("logCapHits", 0) > 0 or obj.get("logsDropped", 0) > 0:
        candidates.append((43, "error", "log-cap"))
    scan = _scan_evidence(obj)
    if scan:
        pri = {"timeout": 10, "killed": 12, "memory": 15,
               "hang": 23}.get(scan[0], 41)
        # Scan ka apna label priority bachao: callback-error 40,
        # unsettled 42, truncated 44, log-cap 43 — saral kram ke
        # liye scan error ko 41 rakha hai, hang/timeout upar hai.
        candidates.append((pri, scan[0], scan[1]))
    if script_errs and obj.get("scriptsRun") == 0:
        candidates.append((47, "error", "script-error"))
    if not isinstance(obj.get("dom"), dict):
        candidates.append((60, "error", "dom-missing"))
    if candidates:
        candidates.sort(key=lambda c: c[0])
        return _downgrade(obj, candidates[0][1], candidates[0][2])
    for f in ("error", "hangReason", "snapshotError"):
        if isinstance(obj.get(f), str) and _is_blank(obj[f]):
            del obj[f]
    return obj


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--code", default="")
    ap.add_argument("--timeout-ms", type=int, default=2000)
    ap.add_argument("--snapshot-timeout-ms", type=int, default=1500)
    ap.add_argument("--heap-mb", type=int, default=64)
    ap.add_argument("--rss-mb", type=int, default=256)
    ap.add_argument("--allow-no-netns", action="store_true")
    ap.add_argument("--in-own-process-group", action="store_true",
                    help="caller ne supervisor ko apne process group me "
                         "chalaya hai; node usi group me rahega taaki "
                         "caller ka group-kill dono ko mare")
    ap.add_argument("--unshare-bin", default="/usr/bin/unshare")
    ap.add_argument("--node-bin", default="/usr/bin/node")
    a = ap.parse_args()

    raw = a.code or sys.stdin.read()
    if len(raw.encode("utf-8", "replace")) > 1_048_576:
        print(json.dumps({"status": "error", "error": "code-too-large"})); return 2
    timeout_ms = min(max(a.timeout_ms, 50), 30_000)
    snapshot_ms = min(max(a.snapshot_timeout_ms, 100), 5_000)
    # Structured payload pehchan: JSON object jisme scripts/seed/code
    # me se koi key ho. Raw JS code "{" se shuru ho sakta hai, isliye
    # parse fail ya key na mile to purana raw raasta hi hai.
    structured = None
    if not a.code and raw.lstrip().startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict) and any(
                    k in obj for k in ("scripts", "seed", "code")):
                structured = obj
        except Exception:
            structured = None
    if structured is not None:
        scripts = structured.get("scripts")
        if scripts is not None:
            if (not isinstance(scripts, list) or len(scripts) > 32 or
                    any(not isinstance(s, str) or len(s) > 262_144
                        for s in scripts) or
                    sum(len(s) for s in scripts) > 524_288):
                print(json.dumps({"status": "error",
                                  "error": "scripts-cap"})); return 2
        seed = structured.get("seed")
        if seed is not None and len(json.dumps(seed)) > 262_144:
            print(json.dumps({"status": "error",
                              "error": "seed-too-large"})); return 2
        url = structured.get("url")
        if url is not None and (not isinstance(url, str) or len(url) > 2048):
            print(json.dumps({"status": "error",
                              "error": "url-cap"})); return 2
        # CLI timeout/snapshot hi adhikaar hai; payload ke number
        # caller ko seema badhane nahi dete.
        structured["timeoutMs"] = timeout_ms
        structured["snapshotTimeoutMs"] = snapshot_ms
        payload = json.dumps(structured).encode()
        if len(payload) > 1_048_576:
            print(json.dumps({"status": "error",
                              "error": "payload-too-large"})); return 2
    else:
        payload = json.dumps({"code": raw, "timeoutMs": timeout_ms,
                              "snapshotTimeoutMs": snapshot_ms}).encode()
    heap_mb = min(max(a.heap_mb, 8), 1024)
    rss_cap = min(max(a.rss_mb, 32), 4096)

    node_cmd = [a.node_bin, "--permission", f"--max-old-space-size={heap_mb}",
                os.path.join(HERE, "runner.js")]
    use_netns = os.path.exists(a.unshare_bin)
    if not use_netns and not a.allow_no_netns:
        print(json.dumps({"status": "denied",
                          "error": "netns-unavailable-fail-closed"})); return 3
    cmd = ([a.unshare_bin, "-rn"] + node_cmd) if use_netns else node_cmd

    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="hostnavik-dom-") as cwd:
        try:
            proc = subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, cwd=cwd,
                env={"PATH": "/usr/bin:/bin"},
                # Pipeline raaste par node supervisor ke group me hi
                # rahega (caller group-kill marega); standalone par
                # alag session purana raasta hai.
                start_new_session=not a.in_own_process_group)
        except OSError as e:
            if use_netns and not a.allow_no_netns:
                print(json.dumps({"status": "denied",
                                  "error": f"netns-spawn-failed-fail-closed: {e}"}))
                return 3
            print(json.dumps({"status": "error", "error": f"spawn-failed: {e}"}))
            return 3

        def kill_node():
            try:
                if a.in_own_process_group:
                    # Group supervisor ka apna hai; killpg khud ko bhi
                    # marega. Node ek hi process hai (guest spawn band
                    # hai), pid kill kaafi hai.
                    proc.kill()
                else:
                    os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

        def on_term(signum, frame):
            # SIGTERM (caller death par PDEATHSIG) / SIGINT (standalone
            # Ctrl-C): node ko maar kar niklo, orphan mat chhodo.
            # SIGKILL par handler chal hi nahi sakta; wahan caller ka
            # group-kill node ko saath maarta hai.
            kill_node()
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGTERM, on_term)
        signal.signal(signal.SIGINT, on_term)

        # Teeno pipe saath-saath: stdout/stderr drain thread, stdin writer
        # thread. Poll loop sirf deadline/RSS/output-cap dekhta hai.
        out_drain = Drain(proc.stdout, MAX_OUT)
        err_drain = Drain(proc.stderr, MAX_ERR, scan_oom=True)
        out_drain.start()
        err_drain.start()

        def write_stdin():
            try:
                proc.stdin.write(payload)
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

        writer = threading.Thread(target=write_stdin, daemon=True)
        writer.start()

        # Runner budget + seed (1s) + snapshot 2 koshish + grace.
        # Snapshot retry is deadline ke andar hai, kill se nahi katega.
        deadline = (start + timeout_ms / 1000 + 1.0 +
                    2 * snapshot_ms / 1000 + 1.5)
        kill_reason, peak = None, 0
        while proc.poll() is None:
            peak = max(peak, rss_mb(proc.pid))
            if out_drain.total > MAX_OUT:
                kill_reason = "output-cap"
            elif peak > rss_cap:
                kill_reason = "memory"
            elif time.monotonic() > deadline:
                kill_reason = "timeout"
            if kill_reason:
                kill_node()
                break
            time.sleep(0.005)
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            kill_node()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass  # D-state seam; caller ka group-kill peeche hai
        # Join kul budget bandha: pehle 2+5+5s sequential tha, jo
        # caller ke hard deadline ko kha sakta tha. Drain thread
        # daemon hain; budget ke baad snapshot lock se milta hai.
        join_deadline = time.monotonic() + 1.0
        for t in (writer, out_drain.thread, err_drain.thread):
            t.join(timeout=max(0.0, join_deadline - time.monotonic()))
    elapsed = int((time.monotonic() - start) * 1000)
    out_bytes, out_total, _out_oom = out_drain.snapshot()
    err_bytes, _err_total, err_oom = err_drain.snapshot()
    stdout = out_bytes.decode("utf-8", "replace").strip()
    stderr = err_bytes.decode("utf-8", "replace").strip()

    if kill_reason == "output-cap":
        # Supervisor ne maara hai: 'killed' bolo, wajah error me.
        print(json.dumps({"status": "killed", "error": "output-cap",
                          "outputBytes": out_total,
                          "elapsedMs": elapsed, "peakRssMb": peak,
                          "netns": use_netns, "exit": None}))
        return 0
    if kill_reason == "memory":
        print(json.dumps({"status": "memory", "error": "rss-cap-kill",
                          "elapsedMs": elapsed,
                          "peakRssMb": peak, "netns": use_netns, "exit": None,
                          "outputBytes": out_total}))
        return 0
    if kill_reason:
        # Deadline kill: guest budget wala 'timeout' nahi hai, ye
        # supervisor ka process-kill hai — alag label 'killed'.
        print(json.dumps({"status": "killed",
                          "error": "supervisor-timeout-kill",
                          "elapsedMs": elapsed,
                          "peakRssMb": peak, "netns": use_netns, "exit": None,
                          "outputBytes": out_total}))
        return 0
    if out_total > MAX_OUT:
        print(json.dumps({"status": "error", "error": "output-cap",
                          "outputBytes": out_total,
                          "elapsedMs": elapsed, "peakRssMb": peak,
                          "netns": use_netns, "exit": proc.returncode}))
        return 0
    if stdout.startswith("{"):
        # Ek hi sachha JSON: duplicate key (kahin bhi) ya NaN/Infinity
        # fail-closed; doosri line/kachra json.loads khud rokta hai.
        try:
            obj = json.loads(stdout, object_pairs_hook=_no_dup_object,
                             parse_constant=_bad_constant)
        except DuplicateKey:
            print(json.dumps({"status": "error", "error": "duplicate-key",
                              "elapsedMs": elapsed, "peakRssMb": peak,
                              "netns": use_netns, "exit": proc.returncode,
                              "outputBytes": out_total}))
            return 0
        except Exception:
            obj = None
        if isinstance(obj, dict):
            # Process sach (returncode/stderr) correction me jaata hai:
            # ok JSON ke baad kill/exit-nonzero/OOM ok nahi bachega.
            correct_status(obj, proc.returncode, stderr, stderr_oom=err_oom)
            obj.update(elapsedMs=elapsed, peakRssMb=peak,
                       netns=use_netns, exit=proc.returncode,
                       outputBytes=out_total)
            print(json.dumps(obj)); return 0
        if obj is not None:
            print(json.dumps({"status": "error",
                              "error": "non-object-json",
                              "elapsedMs": elapsed, "peakRssMb": peak,
                              "netns": use_netns, "exit": proc.returncode,
                              "outputBytes": out_total}))
            return 0
        # Parse fail: neeche wala raasta non-ok hi deta hai.
    if use_netns and proc.returncode != 0 and "unshare" in stderr:
        print(json.dumps({"status": "denied", "error": "netns-failed-fail-closed",
                          "hint": stderr[:300], "elapsedMs": elapsed,
                          "netns": False, "exit": proc.returncode}))
        return 3
    if err_oom or _is_oom_text(stderr):
        st, err = "memory", stderr[:300]
    elif proc.returncode is not None and proc.returncode < 0:
        # Signal se mara (OOM killer / bahari kill): 'error' me mat
        # ghulao, 'killed' + signal number saaf bolo.
        st, err = "killed", f"signal-{-proc.returncode}"
    else:
        st, err = "error", stderr[:300]
    print(json.dumps({"status": st, "error": err, "elapsedMs": elapsed,
                      "peakRssMb": peak, "netns": use_netns,
                      "exit": proc.returncode}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
