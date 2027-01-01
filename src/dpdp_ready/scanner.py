"""Walks a project and collects facts: personal-data fields, identifiers found
in data files, third-party SDKs, log lines with personal data, and signals
(consent, erasure, retention...) that the checks turn into findings."""
import fnmatch
import json
import os
import re
from dataclasses import dataclass, field

from . import catalog
from .validators import VALUE_FINDERS, mask

SKIP_DIRS = {"node_modules", ".git", "dist", "build", ".next", "out", "venv", ".venv", "env",
             "__pycache__", "vendor", "coverage", ".turbo", ".cache", "target", ".idea", ".vscode",
             "site-packages", ".dpdp-ready"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php",
            ".cs", ".prisma", ".sql", ".graphql", ".gql", ".vue", ".svelte", ".dart", ".swift", ".rs"}
DATA_EXT = {".json", ".csv", ".tsv", ".sql", ".yaml", ".yml", ".txt", ".log", ".ndjson", ".xml"}
DOC_EXT = {".md", ".mdx", ".html", ".htm"}
DATA_HINT = re.compile(r"(seed|fixture|mock|sample|dummy|test[-_]?data|dump|export|backup)", re.I)
MAX_BYTES = 2_000_000


def tokens(name: str):
    """'aadhaarNumber_v2' -> ['aadhaar', 'number', 'v', '2']"""
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", name.lower()) if t]


def has_seq(toks, pattern):
    n = len(pattern)
    return any(tuple(toks[i:i + n]) == pattern for i in range(len(toks) - n + 1))


@dataclass
class Field:
    name: str
    model: str
    file: str
    line: int
    raw: str
    category: str = ""
    label: str = ""
    sensitivity: str = ""
    protected: bool = False


@dataclass
class Facts:
    root: str
    files_scanned: int = 0
    fields: list = field(default_factory=list)          # personal-data Fields
    all_fields: int = 0
    password_fields: list = field(default_factory=list)
    value_hits: list = field(default_factory=list)      # dict(kind, file, line, masked)
    log_hits: list = field(default_factory=list)        # dict(file, line, what)
    track_hits: list = field(default_factory=list)      # dict(file, line, what, vendor): personal data in analytics calls
    third_parties: dict = field(default_factory=dict)   # label -> manifest file
    signals: dict = field(default_factory=dict)         # name -> (file, line)
    notice_has_indic: bool = False
    hashers: set = field(default_factory=set)
    stack: set = field(default_factory=set)


PROTECT_TOKENS = {"hash", "hashed", "digest", "encrypted", "enc", "cipher", "ciphertext", "masked",
                  "tokenized", "redacted"}
PROTECT_RAW = re.compile(r"(encrypt|EncryptedType|EncryptedField|pgp_sym|pgcrypto|@Encrypted|"
                         r"cipher|kms|vault|bcrypt|argon2|sha256|hashed)", re.I)


def classify(fld: Field):
    ftoks = tokens(fld.name)
    mtoks = set(tokens(fld.model))
    for cat, (label, sens, patterns) in catalog.CATEGORIES.items():
        for pat in patterns:
            if not has_seq(ftoks, pat):
                continue
            excl = catalog.NOT_PERSONAL.get(pat, set())
            rest = set(ftoks) - set(pat)
            meta = catalog.META_TOKENS - ({"url", "key", "path"} if cat in ("photo", "biometric") else set())
            if set(ftoks) & excl or rest & meta:
                continue
            if cat in catalog.ID_LINKED and ftoks[-1] in ("id", "ids") and ftoks != ["id"]:
                continue
            if cat == "name":
                if pat == ("name",) and not (rest & catalog.NAME_QUALIFIERS):
                    if rest or not (mtoks & catalog.PERSON_MODELS):
                        continue
            if pat in (("ip",), ("lat",), ("lng",), ("geo",), ("pan",), ("upi",), ("age",), ("zip",), ("sex",)) and len(ftoks) > 3:
                continue
            fld.category, fld.label, fld.sensitivity = cat, label, sens
            fld.protected = (bool(set(ftoks) & PROTECT_TOKENS) or has_seq(ftoks, ("last", "4"))
                             or bool(PROTECT_RAW.search(fld.raw)))
            return True
    return False


# ---------------------------------------------------------------- schema parsers
SQL_TABLE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s*\(", re.I)
SQL_COL = re.compile(r"^\s*[`\"\[]?([A-Za-z_]\w*)[`\"\]]?\s+([A-Za-z]+)")
SQL_KEYWORDS = {"primary", "foreign", "constraint", "unique", "key", "index", "check", "create", "references"}
PRISMA_MODEL = re.compile(r"^\s*model\s+(\w+)\s*\{")
PRISMA_FIELD = re.compile(r"^\s*(\w+)\s+([A-Z]\w*|String|Int|BigInt|Float|Decimal|Boolean|DateTime|Json|Bytes)(\[\])?\??")
PY_CLASS = re.compile(r"^class\s+(\w+)\s*(?:\((.*))?")
DJANGO_FIELD = re.compile(r"^\s+(\w+)\s*=\s*models\.(\w+)")
SQLMODEL_FIELD = re.compile(r"^\s+(\w+)\s*:\s*[\w\[\]., |]+?(?:\s*=\s*.*)?$")
SQLA_FIELD = re.compile(r"^\s+(\w+)\s*(?::\s*Mapped\[[^\]]*\]\s*)?=\s*(?:db\.)?(Column|mapped_column)\(")
MONGOOSE_START = re.compile(r"(?:new\s+(?:mongoose\.)?Schema|mongoose\.Schema)\s*\(\s*(\{|$)")
MONGOOSE_FIELD = re.compile(r"^\s*['\"]?(\w+)['\"]?\s*:\s*(\{|\[|String|Number|Date|Boolean|Buffer|Schema|mongoose|Object)")
MONGOOSE_MODEL = re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:new\s+)?(?:mongoose\.)?Schema")
TYPEORM_COL = re.compile(r"@(Column|PrimaryColumn|PrimaryGeneratedColumn)\b")
TS_PROP = re.compile(r"^\s*(?:public\s+|private\s+|readonly\s+)*(\w+)[!?]?\s*:\s*\w+")
TS_ENTITY = re.compile(r"class\s+(\w+)")


RAILS_TABLE = re.compile(r"create_table\s+[\"':]?(\w+)")
RAILS_COL = re.compile(r"^\s*t\.(\w+)\s+[\"':](\w+)")
LARAVEL_TABLE = re.compile(r"Schema::(?:create|table)\(\s*['\"](\w+)")
LARAVEL_COL = re.compile(r"^\s*\$table->(\w+)\(\s*['\"](\w+)")
JAVA_CLASS = re.compile(r"\bclass\s+(\w+)")
JAVA_FIELD = re.compile(r"^\s*(?:private|protected|public)\s+(?:final\s+)?[\w<>\[\], ?]+\s+(\w+)\s*(?:=|;)")
KOTLIN_FIELD = re.compile(r"^\s*(?:val|var)\s+(\w+)\s*:")
GO_STRUCT = re.compile(r"^type\s+(\w+)\s+struct\s*\{")
GO_FIELD = re.compile(r"^\s+(\w+)\s+[\w.*\[\]]+(\s+`.*`)?")
DRIZZLE_TABLE = re.compile(r"(?:pgTable|mysqlTable|sqliteTable)\(\s*['\"](\w+)")
DRIZZLE_COL = re.compile(r"^\s*(\w+)\s*:\s*(?:text|varchar|char|integer|int|bigint|serial|timestamp|date|boolean|json|jsonb|uuid|numeric|real|doublePrecision|smallint|decimal)\(")
SEQ_DEFINE = re.compile(r"(?:sequelize\.define|\.define)\(\s*['\"](\w+)|(\w+)\.init\(\s*\{")
SEQ_COL = re.compile(r"^\s*(\w+)\s*:\s*(?:\{|DataTypes\.|Sequelize\.)")


def _block_parser(lines, rel, start_rx, col_rx, name_group=1, col_group=1, ruby=False):
    out, model, depth = [], None, 0
    for i, ln in enumerate(lines, 1):
        m = start_rx.search(ln)
        if m:
            model = next((g for g in m.groups() if g), "Model")
            depth = ln.count("{") - ln.count("}") + ln.count("(") - ln.count(")")
            continue
        if model:
            c = col_rx.match(ln)
            if c:
                out.append(Field(c.group(col_group), model, rel, i, ln.strip()))
            if ruby:
                if re.match(r"^\s*end\b", ln):
                    model = None
                continue
            depth += ln.count("{") - ln.count("}") + ln.count("(") - ln.count(")")
            if depth <= 0:
                model = None
    return out


def parse_fields(path, rel, text):
    out = []
    lines = text.splitlines()
    ext = os.path.splitext(path)[1].lower()
    if ext == ".sql":
        table, depth = None, 0
        for i, ln in enumerate(lines, 1):
            m = SQL_TABLE.search(ln)
            if m:
                table, depth = m.group(1), 1
                continue
            if table:
                c = SQL_COL.match(ln)
                if c and c.group(1).lower() not in SQL_KEYWORDS:
                    out.append(Field(c.group(1), table, rel, i, ln.strip()))
                depth += ln.count("(") - ln.count(")")
                if depth <= 0 or ln.strip().startswith(");"):
                    table = None
    elif ext == ".prisma":
        model = None
        for i, ln in enumerate(lines, 1):
            m = PRISMA_MODEL.match(ln)
            if m:
                model = m.group(1)
                continue
            if model and ln.strip().startswith("}"):
                model = None
                continue
            if model:
                f = PRISMA_FIELD.match(ln)
                if f and not ln.strip().startswith("@@"):
                    out.append(Field(f.group(1), model, rel, i, ln.strip()))
    elif ext == ".py":
        cls, sqlmodel = None, False
        for i, ln in enumerate(lines, 1):
            m = PY_CLASS.match(ln)
            if m:
                cls = m.group(1)
                bases = m.group(2) or ""
                sqlmodel = "table=True" in bases or "SQLModel" in bases
                continue
            if cls and ln and not ln[0].isspace() and not ln.startswith(("#", ")", "@")):
                cls = None
            if not cls:
                continue
            for rx in (DJANGO_FIELD, SQLA_FIELD):
                f = rx.match(ln)
                if f:
                    out.append(Field(f.group(1), cls, rel, i, ln.strip()))
                    break
            else:
                if sqlmodel:
                    f = SQLMODEL_FIELD.match(ln)
                    if f and not ln.strip().startswith(("def ", "return", "#", "model_config", "class ")) and f.group(1) != "self":
                        out.append(Field(f.group(1), cls, rel, i, ln.strip()))
    elif ext == ".rb" and "create_table" in text:
        out += _block_parser(lines, rel, RAILS_TABLE, RAILS_COL, col_group=2, ruby=True)
    elif ext == ".php" and "Schema::" in text:
        out += _block_parser(lines, rel, LARAVEL_TABLE, LARAVEL_COL, col_group=2)
    elif ext in (".java", ".kt") and ("@Entity" in text or "@Table" in text or "@Document" in text):
        cls = None
        rx = JAVA_FIELD if ext == ".java" else KOTLIN_FIELD
        for i, ln in enumerate(lines, 1):
            c = JAVA_CLASS.search(ln)
            if c and not ln.strip().startswith(("//", "*")):
                cls = c.group(1)
            f = rx.match(ln)
            if f and cls and "static" not in ln:
                out.append(Field(f.group(1), cls, rel, i, ln.strip()))
    elif ext == ".go" and ("gorm" in text or "bson:" in text or "db:\"" in text):
        st = None
        for i, ln in enumerate(lines, 1):
            m = GO_STRUCT.match(ln)
            if m:
                st = m.group(1)
                continue
            if st and ln.startswith("}"):
                st = None
                continue
            if st:
                f = GO_FIELD.match(ln)
                if f and f.group(1)[0].isupper() and f.group(1) not in ("Model",):
                    out.append(Field(f.group(1), st, rel, i, ln.strip()))
    elif ext in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
        if DRIZZLE_TABLE.search(text):
            out += _block_parser(lines, rel, DRIZZLE_TABLE, DRIZZLE_COL)
        if SEQ_DEFINE.search(text) and ("DataTypes" in text or "Sequelize" in text):
            out += _block_parser(lines, rel, SEQ_DEFINE, SEQ_COL)
        if MONGOOSE_START.search(text):
            model, depth, inside = "Schema", 0, False
            for i, ln in enumerate(lines, 1):
                mm = MONGOOSE_MODEL.search(ln)
                if mm:
                    model = mm.group(1).replace("Schema", "") or "Schema"
                if MONGOOSE_START.search(ln):
                    inside, depth = True, 0
                    if "{" not in ln:
                        continue
                if inside:
                    if depth == 1 or (MONGOOSE_START.search(ln) is None and depth >= 1):
                        f = MONGOOSE_FIELD.match(ln)
                        if f and depth == 1 and f.group(1) not in ("type", "required", "default", "ref", "enum"):
                            out.append(Field(f.group(1), model, rel, i, ln.strip()))
                    depth += ln.count("{") - ln.count("}")
                    if depth <= 0 and "}" in ln:
                        inside = False
        if "@Entity" in text and TYPEORM_COL.search(text):
            ent = None
            pending = False
            for i, ln in enumerate(lines, 1):
                e = TS_ENTITY.search(ln)
                if e and "class" in ln:
                    ent = e.group(1)
                if TYPEORM_COL.search(ln):
                    pending = ln.strip()
                    continue
                if pending:
                    p = TS_PROP.match(ln)
                    if p:
                        out.append(Field(p.group(1), ent or "Entity", rel, i, pending + " " + ln.strip()))
                        pending = False
    return out


# ---------------------------------------------------------------- other collectors
LOG_CALL = re.compile(r"(console\.(log|info|debug|warn|error)|\blogger\.\w+|\blogging\.\w+|\blog\.(info|debug|warn|error)|\bprint\()")
LOG_PII = {"phone": "phone", "mobile": "phone", "email": "email", "aadhaar": "Aadhaar", "aadhar": "Aadhaar",
           "pan": "PAN", "address": "address", "dob": "date of birth", "otp": "OTP", "password": "password"}


_INTERP = re.compile(r"\$\{([^}]*)\}|(?<!\$)\{([^{}]*)\}")
_STR = re.compile(r"`(?:\\.|[^`\\])*`|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")


def strip_literals(code):
    """Drop words inside string literals but keep interpolated expressions:
    `Sent to ${user.email}` -> 'user.email'; "Connected to email server" -> ''."""
    def keep(m):
        lit = m.group(0)
        parts = [a or b for a, b in _INTERP.findall(lit)]
        return " " + " ".join(parts) + " "
    return _STR.sub(keep, code)


def pii_in(code):
    """Kinds of personal data named by identifiers in a piece of code (string contents ignored)."""
    found = set()
    for ident in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", strip_literals(code)):
        it = tokens(ident)
        if not it:
            continue
        last = it[-1]
        if last in ("number", "address", "no", "id") and len(it) >= 2:
            last = it[-2] if it[-2] in LOG_PII else last
        if last in LOG_PII and not (last == "address" and len(it) >= 2 and it[-2] in ("ip", "mac", "email")):
            found.add(LOG_PII[last])
    return found


def scan_logs(rel, lines, facts):
    for i, ln in enumerate(lines, 1):
        if not LOG_CALL.search(ln):
            continue
        call = ln[LOG_CALL.search(ln).start():]
        toks = set(tokens(strip_literals(call)))
        hits = sorted(pii_in(call))
        if hits and "mask" not in toks and "redact" not in toks and "masked" not in toks:
            facts.log_hits.append({"file": rel, "line": i, "what": ", ".join(hits), "code": ln.strip()[:140]})


# Calls that hand data to analytics, ads or attribution SDKs. Vendor-named calls are certain;
# the generic ones (.track, .identify, logEvent...) only count when an analytics SDK is a dependency.
TRACK_VENDOR = re.compile(
    r"\b(mixpanel(\.people)?\.(track|identify|register|set|set_once)|posthog\.(capture|identify|people\.set)|"
    r"amplitude\.(track|logEvent|setUserProperties|identify)|clevertap\.(event|onUserLogin|profile)\.push|"
    r"moengage\.\w+|gtag|fbq|ttq\.(track|identify)|dataLayer\.push|Sentry\.setUser|"
    r"analytics\(\)\.(logEvent|setUserProperties?)|setUserProperties?)\s*\(")
TRACK_GENERIC = re.compile(r"\b\w+\.(track|identify|capture|logEvent|people\.set|alias)\s*\(")
HASHED = {"hash", "hashed", "sha256", "sha", "md5", "mask", "masked", "redact", "redacted", "encrypt", "encrypted"}


def _call_text(lines, i, start, limit=12):
    """The call starting at lines[i][start], joined across lines until its parentheses close."""
    depth, out = 0, []
    for j in range(i, min(i + limit, len(lines))):
        seg = lines[j][start:] if j == i else lines[j]
        seg_code = _STR.sub(lambda m: '""', seg)  # parentheses inside strings don't count
        for ch in seg_code:
            depth += ch == "("
            depth -= ch == ")"
        out.append(seg)
        if depth <= 0 and "(" in "".join(out):
            break
    return " ".join(out)


def scan_tracking(rel, lines, facts):
    for i, ln in enumerate(lines):
        m = TRACK_VENDOR.search(ln) or TRACK_GENERIC.search(ln)
        if not m or ln.lstrip().startswith(("//", "#", "*", "import ", "from ")):
            continue
        call = _call_text(lines, i, m.start())
        if set(tokens(strip_literals(call))) & HASHED:
            continue
        hits = sorted(pii_in(call))
        if hits:
            facts.track_hits.append({"file": rel, "line": i + 1, "what": ", ".join(hits),
                                     "generic": not TRACK_VENDOR.search(ln), "code": ln.strip()[:140]})


HARD_DELETE = re.compile(r"(prisma\.\w+\.delete(Many)?\(|\.destroy\(|DELETE\s+FROM|\.deleteOne\(|\.deleteMany\(|"
                         r"findByIdAndDelete|findOneAndDelete|\.remove\(\)|session\.delete\(|db\.delete\(|\bdelete\(\s*\w+\s*\)\.where|"
                         r"\.objects\.filter\([^)]*\)\.delete\(|\.delete\(\)|anonymi[sz]e)", re.I)
STRONG_ERASURE = [("erase",), ("erasure",), ("anonymize",), ("anonymise",), ("forget", "me"),
                  ("right", "to", "be", "forgotten")]


TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|cypress|playwright|seeds?|fixtures?)/|\.(test|spec)\.[jt]sx?$|(^|/)test_[^/]+\.py$")
DOC_SIGNALS = {"notice", "grievance", "breach", "retention", "access"}
HASHER_CODE = re.compile(r"\b(bcrypt|argon2|scrypt|pbkdf2|hashPassword|make_password|password_hash\(|hashSync|passlib)\b")


def scan_signals(rel, lines, facts, signals):
    path_toks = tokens(rel)
    text = None
    for name, patterns in signals.items():
        if name in facts.signals:
            continue
        hit = None
        if any(has_seq(path_toks, p) for p in patterns):
            hit = (rel, 1)
        else:
            for i, ln in enumerate(lines, 1):
                lt = tokens(ln)
                if any(has_seq(lt, p) for p in patterns):
                    hit = (rel, i)
                    break
        if hit and name == "erasure":
            # "delete account" only counts if the file really deletes or anonymises data.
            strong = any(has_seq(tokens(ln), p) for ln in lines for p in STRONG_ERASURE)
            if text is None:
                text = "\n".join(lines)
            if not strong and not HARD_DELETE.search(text):
                facts.signals.setdefault("delete_route_soft", hit)
                continue
        if hit:
            facts.signals[name] = hit


CONSUMER_MAIL = re.compile(r"@(gmail|yahoo|hotmail|outlook|rediffmail|icloud|live|protonmail|ymail)\.", re.I)
PHONE_CTX = re.compile(r"(phone|mobile|contact|whatsapp|msisdn|tel)[\"'_ ]*[:=]|\+91", re.I)


def scan_values(rel, lines, facts):
    for i, ln in enumerate(lines, 1):
        for kind, finder in VALUE_FINDERS.items():
            for _, val in finder(ln):
                if kind == "email" and not CONSUMER_MAIL.search(val):
                    continue
                if kind == "mobile" and not PHONE_CTX.search(ln):
                    continue
                facts.value_hits.append({"kind": kind, "file": rel, "line": i, "masked": mask(kind, val)})


def scan_manifest(path, rel, text, facts):
    base = os.path.basename(path)
    names = []
    if base == "package.json":
        try:
            pj = json.loads(text)
        except ValueError:
            return
        names = list((pj.get("dependencies") or {}).keys())
        facts.stack.add("node")
        for fw in ("next", "express", "react", "@nestjs/core", "fastify", "prisma", "mongoose", "typeorm"):
            if fw in names or fw in (pj.get("devDependencies") or {}):
                facts.stack.add(fw)
    elif base.startswith("requirements") and base.endswith(".txt"):
        names = [re.split(r"[<>=\[;~! ]", l.strip())[0].lower() for l in text.splitlines()
                 if l.strip() and not l.startswith("#")]
        facts.stack.add("python")
    elif base == "composer.json":
        try:
            names = list((json.loads(text).get("require") or {}).keys())
        except ValueError:
            return
        facts.stack.add("php")
        if "laravel/framework" in names:
            facts.stack.add("laravel")
    elif base == "Gemfile":
        names = re.findall(r"^\s*gem\s+['\"]([\w-]+)", text, re.M)
        facts.stack.add("ruby")
        if "rails" in names:
            facts.stack.add("rails")
    elif base in ("pom.xml", "build.gradle", "build.gradle.kts"):
        names = re.findall(r"<artifactId>([\w.-]+)</artifactId>", text) + re.findall(r"['\"][\w.-]+:([\w.-]+)(?::[\w.-]+)?['\"]", text)
        facts.stack.add("java")
        if any("spring-boot" in n for n in names):
            facts.stack.add("spring")
    elif base == "go.mod":
        names = re.findall(r"^\s*([\w./-]+)\s+v", text, re.M)
        facts.stack.add("go")
    elif base == "pyproject.toml":
        names = [m.lower() for m in re.findall(r"^\s*\"([A-Za-z0-9_.-]+)", text, re.M)]
        facts.stack.add("python")
    for n in names:
        if n in catalog.PASSWORD_HASHERS:
            facts.hashers.add(n)
        if n in ("django", "fastapi", "flask", "sqlalchemy"):
            facts.stack.add(n)
        label = catalog.THIRD_PARTIES.get(n)
        if label and label not in facts.third_parties:
            facts.third_parties[label] = rel


MANIFESTS = {"package.json", "pyproject.toml", "composer.json", "Gemfile", "pom.xml", "build.gradle",
             "build.gradle.kts", "go.mod"}


def _excluded(rel, patterns):
    """True if a '/'-separated relative path matches one of the --exclude glob patterns.
    A pattern matches the whole path, any parent folder, or the file name."""
    if not patterns:
        return False
    parts = rel.split("/")
    candidates = {rel, parts[-1]} | {"/".join(parts[:i]) for i in range(1, len(parts))} | set(parts[:-1])
    return any(fnmatch.fnmatch(c, p.strip("/")) for p in patterns for c in candidates)


def scan(root: str, exclude=()) -> Facts:
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise NotADirectoryError(f"not a folder: {root}")
    facts = Facts(root=root)
    exclude = [p.replace("\\", "/") for p in exclude or ()]
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")
                       and not _excluded(d if rel_dir == "." else f"{rel_dir}/{d}", exclude)]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            # Always use '/' so path rules (tests/, /locales/) and reports work the same on Windows.
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if _excluded(rel, exclude):
                continue
            ext = os.path.splitext(fn)[1].lower()
            is_manifest = fn in MANIFESTS or (fn.startswith("requirements") and ext == ".txt")
            if ext not in CODE_EXT | DATA_EXT | DOC_EXT and not is_manifest:
                continue
            if fn in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"):
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            facts.files_scanned += 1
            lines = text.splitlines()
            if is_manifest:
                scan_manifest(path, rel, text, facts)
            if ext in CODE_EXT:
                for f in parse_fields(path, rel, text):
                    facts.all_fields += 1
                    ft = set(tokens(f.name))
                    ftl = tokens(f.name)
                    if ftl and ftl[-1] in ("password", "passwd", "pwd") and not ft & {"reset", "token", "expires", "expiry", "changed", "updated", "at", "set", "url", "mode", "login", "policy"}:
                        if not (ft & PROTECT_TOKENS or PROTECT_RAW.search(f.raw)):
                            facts.password_fields.append(f)
                        continue
                    if classify(f):
                        facts.fields.append(f)
                if ext != ".sql" and not TEST_PATH.search(rel.lower()):
                    scan_logs(rel, lines, facts)
                    scan_tracking(rel, lines, facts)
            low = rel.lower()
            is_test = bool(TEST_PATH.search(low))
            is_changelog = bool(re.search(r"(changelog|release[-_ ]?notes|history)\b", low))
            if ext in CODE_EXT and not is_test:
                scan_signals(rel, lines, facts, catalog.SIGNALS)
            elif ext in DOC_EXT and not is_changelog:
                scan_signals(rel, lines, facts, {k: v for k, v in catalog.SIGNALS.items() if k in DOC_SIGNALS})
            if ext in CODE_EXT and not is_test and HASHER_CODE.search(text):
                facts.hashers.add("code")
            if is_manifest:
                pass
            elif ext in DATA_EXT and (ext != ".txt" or DATA_HINT.search(rel)) or DATA_HINT.search(rel):
                if ext in DATA_EXT or ext in (".js", ".ts", ".py"):
                    scan_values(rel, lines, facts)
            if "privacy" in rel.lower() or "notice" in rel.lower() or "/locales/" in rel or "/i18n/" in rel:
                if re.search(r"[\u0900-\u097F]", text):
                    facts.notice_has_indic = True
    # The same column often appears in a schema and in old migrations: keep one, prefer the schema.
    seen, uniq = set(), []
    for f in sorted(facts.fields, key=lambda f: ("migration" in f.file.lower(), f.file, f.line)):
        k = (f.model.lower().replace("_", ""), f.name.lower().replace("_", ""))
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    facts.fields = uniq
    seenp, up = set(), []
    for f in sorted(facts.password_fields, key=lambda f: ("migration" in f.file.lower(), f.file)):
        k = (f.model.lower().replace("_", ""), f.name.lower())
        if k not in seenp:
            seenp.add(k)
            up.append(f)
    facts.password_fields = up
    return facts
