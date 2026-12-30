// dpdp-ready site: nav, reveal animations, score ring, copy button, deadline, in-browser demo.
(() => {
  const $ = (id) => document.getElementById(id);
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Nav: solid on scroll, mobile menu.
  const nav = $("nav");
  const onScroll = () => nav.classList.toggle("scrolled", window.scrollY > 8);
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });
  const menu = $("menu"), links = $("links");
  menu.addEventListener("click", () => {
    const open = links.classList.toggle("open");
    menu.setAttribute("aria-expanded", String(open));
  });
  links.addEventListener("click", (e) => {
    if (e.target.closest("a")) { links.classList.remove("open"); menu.setAttribute("aria-expanded", "false"); }
  });

  // Deadline badge. Sources put the date at 13 or 14 May 2027, so say "about".
  const days = Math.ceil((Date.UTC(2027, 4, 13) - Date.now()) / 864e5);
  if (days > 1) $("deadline").textContent = `About ${days} days until most DPDP obligations apply (mid-May 2027)`;
  else if (days <= 0) $("deadline").textContent = "Most DPDP obligations now apply";

  // Score ring: fill and count up when visible.
  const ring = $("ring"), num = $("ringnum"), score = Number(ring.dataset.score);
  const fillRing = () => {
    ring.style.setProperty("--p", score);
    if (reduce) { num.textContent = score; return; }
    const t0 = performance.now(), dur = 1200;
    const tick = (t) => {
      const k = Math.min(1, (t - t0) / dur);
      num.textContent = Math.round(score * (1 - Math.pow(1 - k, 3)));
      if (k < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };

  // Scroll reveal.
  const items = document.querySelectorAll(".rv");
  if (reduce || !("IntersectionObserver" in window)) {
    items.forEach((el) => el.classList.add("in"));
    fillRing();
  } else {
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        e.target.classList.add("in");
        io.unobserve(e.target);
      }
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    items.forEach((el) => io.observe(el));
    const ro = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) { setTimeout(fillRing, 250); ro.disconnect(); }
    }, { threshold: 0.4 });
    ro.observe(ring);
  }

  // Card glow follows the pointer.
  if (!reduce) {
    document.querySelectorAll(".c").forEach((c) => {
      c.addEventListener("pointermove", (e) => {
        const r = c.getBoundingClientRect();
        c.style.setProperty("--mx", `${e.clientX - r.left}px`);
        c.style.setProperty("--my", `${e.clientY - r.top}px`);
      });
    });
  }

  // Copy buttons.
  document.querySelectorAll("[data-copy]").forEach((b) => {
    b.addEventListener("click", async () => {
      const text = $(b.dataset.copy).textContent;
      try { await navigator.clipboard.writeText(text); }
      catch {
        const ta = Object.assign(document.createElement("textarea"), { value: text });
        document.body.append(ta); ta.select(); document.execCommand("copy"); ta.remove();
      }
      b.textContent = "copied ✓"; b.classList.add("done");
      setTimeout(() => { b.textContent = "copy"; b.classList.remove("done"); }, 1600);
    });
  });

  // ---------------------------------------------------------------- demo
  const SAMPLE = {
"schema.prisma": `model User {
  id            String   @id @default(cuid())
  fullName      String
  phone         String   @unique
  email         String?
  password      String
  aadhaarNumber String?
  panNumber     String?
  lastLatitude  Float?
  deletedAt     DateTime?
}

model Order {
  id              String @id
  userId          String
  deliveryAddress String
  phone           String
}`,
"schema.sql": `CREATE TABLE customers (
  id BIGSERIAL PRIMARY KEY,
  full_name TEXT NOT NULL,
  mobile TEXT NOT NULL,
  pan_number TEXT,
  bank_account TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);`,
"models.py": `from django.db import models

class Patient(models.Model):
    full_name = models.CharField(max_length=200)
    phone = models.CharField(max_length=15)
    date_of_birth = models.DateField()
    blood_group = models.CharField(max_length=4)
    aadhaar = models.CharField(max_length=12)`,
"user.model.js": `const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, required: true },
  upiId: String,
  password: String,
});`,
"schema.rb": `create_table "users", force: :cascade do |t|
  t.string "first_name"
  t.string "phone"
  t.string "passport_number"
end`,
"create_users_table.php": `Schema::create('users', function (Blueprint $table) {
    $table->id();
    $table->string('name');
    $table->string('email')->unique();
    $table->string('aadhaar_number')->nullable();
});`,
"User.java": `@Entity
public class User {
    @Id private Long id;
    private String fullName;
    private String mobileNumber;
    private String panNumber;
}`};
  const DEPS = {
"package.json": `{
  "dependencies": {
    "mixpanel": "^0.18.0",
    "twilio": "^5.0.0",
    "razorpay": "^2.9.0"
  }
}`,
"requirements.txt": "django\nsentry-sdk\nopenai\n"};
  const EXAMPLES = {
    node: ["schema.prisma", "package.json", true], django: ["models.py", "requirements.txt", true],
    rails: ["schema.rb", "package.json", false], sql: ["schema.sql", "requirements.txt", false],
    mongo: ["user.model.js", "package.json", true], java: ["User.java", "package.json", false],
  };
  const kind = $("kind"), code = $("code"), depkind = $("depkind"), deps = $("deps"), status = $("status"), out = $("out");
  const chips = document.querySelectorAll(".chip");
  const pick = (name) => {
    const [k, d, withDeps] = EXAMPLES[name];
    kind.value = k; code.value = SAMPLE[k]; depkind.value = d; deps.value = withDeps ? DEPS[d] : "";
    chips.forEach((c) => c.setAttribute("aria-pressed", String(c.dataset.ex === name)));
  };
  chips.forEach((c) => c.addEventListener("click", () => pick(c.dataset.ex)));
  kind.addEventListener("change", () => { code.value = SAMPLE[kind.value]; chips.forEach((c) => c.setAttribute("aria-pressed", "false")); });
  depkind.addEventListener("change", () => { deps.value = DEPS[depkind.value]; });
  pick("node");

  const setStatus = (text, busy) => { status.textContent = text; status.classList.toggle("busy", !!busy); };
  // Pyodide comes from a CDN: pin the version and check the file's hash (Subresource Integrity),
  // so a changed or tampered copy is refused instead of run.
  const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.29.5/full/pyodide.js";
  const PYODIDE_SRI = "sha384-VR47TfKeAmT7vMej7bwOVg0tHTQLLGMSIpsXtFMCZG5OpKZSIXoSLtGY//qHcxc6";
  const loadScript = (src, integrity) => new Promise((ok, fail) => {
    const s = Object.assign(document.createElement("script"), { src, integrity, crossOrigin: "anonymous",
      onload: ok, onerror: () => fail(new Error("could not load " + src)) });
    document.head.append(s);
  });

  let py = null;
  async function boot() {
    setStatus("Loading Python in your browser (first time takes a few seconds)…", true);
    // Pyodide is loaded only when someone runs a scan, so the page stays light.
    if (!window.loadPyodide) await loadScript(PYODIDE, PYODIDE_SRI);
    py = await loadPyodide();
    const files = await (await fetch("pkg/files.json")).json();
    py.FS.mkdirTree("/pkg/dpdp_ready");
    for (const f of files) py.FS.writeFile("/pkg/dpdp_ready/" + f, await (await fetch("pkg/dpdp_ready/" + f)).text());
    py.runPython("import sys; sys.path.insert(0, '/pkg')");
  }

  $("run").addEventListener("click", async () => {
    const btn = $("run");
    btn.disabled = true;
    try {
      if (!py) await boot();
      setStatus("Scanning…", true);
      py.globals.set("SRC", code.value); py.globals.set("FN", kind.value);
      py.globals.set("DEPS", deps.value); py.globals.set("DFN", depkind.value);
      const html = py.runPython(`
import os, shutil
from dpdp_ready.scanner import scan
from dpdp_ready import checks, report
shutil.rmtree('/proj', ignore_errors=True); os.makedirs('/proj')
open('/proj/' + FN, 'w', encoding='utf-8').write(SRC)
if DEPS.strip(): open('/proj/' + DFN, 'w', encoding='utf-8').write(DEPS)
facts = scan('/proj'); facts.root = 'your-paste'
fs = checks.run(facts)
report.to_html(facts, fs, checks.score(fs))`);
      out.style.display = "block"; out.srcdoc = html;
      setStatus("Done. Nothing left your browser.");
      out.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    } catch (e) {
      setStatus("Error: " + (e && e.message ? e.message.split("\n").pop() : e));
    } finally {
      btn.disabled = false;
    }
  });
})();
