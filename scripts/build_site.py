"""Build the static site into site/: copies the package for the in-browser demo,
the demo GIF and a fresh sample report. Publish site/ with GitHub Pages."""
import json, os, shutil, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
site = os.path.join(ROOT, "site")
pkg = os.path.join(site, "pkg", "dpdp_ready")
shutil.rmtree(os.path.join(site, "pkg"), ignore_errors=True)
os.makedirs(pkg)
files = sorted(f for f in os.listdir(os.path.join(ROOT, "src", "dpdp_ready")) if f.endswith(".py"))
for f in files:
    shutil.copy(os.path.join(ROOT, "src", "dpdp_ready", f), pkg)
with open(os.path.join(site, "pkg", "files.json"), "w", encoding="utf-8") as fh:
    json.dump(files, fh)
shutil.copy(os.path.join(ROOT, "docs", "demo.gif"), site)
for img in ("report.png", "social-preview.png"):
    shutil.copy(os.path.join(ROOT, "docs", img), os.path.join(site, "assets", img))
env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
subprocess.run([sys.executable, "-m", "dpdp_ready", "scan", "examples/quickbite", "--html", "site/sample-report.html"],
               cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
p = os.path.join(site, "sample-report.html")
with open(p, encoding="utf-8") as fh:  # read fully before reopening for writing (that truncates)
    html = fh.read().replace(ROOT + "/", "")
with open(p, "w", encoding="utf-8") as fh:
    fh.write(html)
print("site built:", site)
