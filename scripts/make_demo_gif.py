"""Render docs/demo.gif: a terminal 'recording' of a scan, made from real CLI output.
Needs Playwright (Chromium) and ffmpeg. Usage: python scripts/make_demo_gif.py OUT_DIR [CHROME]"""
import html, os, re, subprocess, sys
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from dpdp_ready import checks, report  # noqa
from dpdp_ready.scanner import scan  # noqa

out_dir = sys.argv[1]
os.makedirs(out_dir, exist_ok=True)
os.chdir(os.path.join(ROOT, "examples"))
facts = scan("quickbite")
facts.root = "./quickbite"
fs = checks.run(facts)
ansi = report.terminal(facts, fs, checks.score(fs), color=True)

COL = {"1;97;41": "background:#e5484d;color:#fff;font-weight:700", "1;31": "color:#ff6b5b;font-weight:700",
       "1;33": "color:#ffb224;font-weight:700", "36": "color:#4cc2ff", "2": "color:#7c86a8",
       "1": "font-weight:700;color:#fff", "1;32": "color:#46c37b;font-weight:700"}


def to_html(line):
    out, open_ = [], False
    for part in re.split(r"(\x1b\[[0-9;]*m)", line):
        m = re.match(r"\x1b\[([0-9;]*)m", part)
        if m:
            if open_:
                out.append("</span>"); open_ = False
            if m.group(1) != "0":
                out.append(f'<span style="{COL.get(m.group(1), "")}">'); open_ = True
        else:
            out.append(html.escape(part))
    if open_:
        out.append("</span>")
    return "".join(out) or "&nbsp;"


lines = [to_html(l) for l in ansi.splitlines()]
page = """<html><body style="margin:0;background:#0b1020">
<div style="width:1100px;height:660px;margin:30px;border-radius:12px;background:#0f1526;box-shadow:0 20px 60px #0008;overflow:hidden;border:1px solid #22305a">
<div style="height:34px;background:#161e36;display:flex;align-items:center;padding-left:14px;gap:8px">
<i style="width:12px;height:12px;border-radius:50%;background:#ff5f57"></i><i style="width:12px;height:12px;border-radius:50%;background:#febc2e"></i><i style="width:12px;height:12px;border-radius:50%;background:#28c840"></i>
<span style="color:#7c86a8;font:13px system-ui;margin-left:auto;margin-right:auto">dpdp-ready</span></div>
<pre id="t" style="margin:0;padding:16px 20px;height:594px;overflow:hidden;color:#d7dcf0;font:15px/1.45 'DejaVu Sans Mono',ui-monospace,monospace;white-space:pre-wrap"></pre></div>
<script>
const t=document.getElementById('t');
function show(arr){t.innerHTML=arr.join('\\n');t.scrollTop=t.scrollHeight;}
</script></body></html>"""
chrome = sys.argv[2] if len(sys.argv) > 2 else None
frames = os.path.join(out_dir, "frames")
os.makedirs(frames, exist_ok=True)
for f in os.listdir(frames):
    os.remove(os.path.join(frames, f))
P = '<span style="color:#46c37b">$</span> '
seq = []
cmd = "dpdp-ready scan ./quickbite"
for i in range(len(cmd) + 1):                       # typing
    seq.append([P + html.escape(cmd[:i]) + "█"])
seq += [[P + cmd]] * 6
shown = [P + cmd]
for i, l in enumerate(lines):                       # output streams in
    shown = shown + [l]
    seq.append(list(shown))
    if i < 22:
        seq.append(list(shown))                     # slower at the top
seq += [list(shown)] * 45                           # hold on the score
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=chrome) if chrome else p.chromium.launch()
    pg = b.new_page(viewport={"width": 1160, "height": 720})
    pg.set_content(page)
    for n, s in enumerate(seq):
        pg.evaluate("a=>show(a)", s)
        pg.screenshot(path=os.path.join(frames, f"f{n:04d}.png"))
    b.close()
gif = os.path.join(out_dir, "demo.gif")
subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", "15", "-i", os.path.join(frames, "f%04d.png"),
                "-vf", "scale=880:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=bayer:bayer_scale=4",
                gif], check=True)
subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", "15", "-i", os.path.join(frames, "f%04d.png"),
                "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "20", os.path.join(out_dir, "demo.mp4")], check=True)
print(gif, len(seq), "frames")
