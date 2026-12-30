"""Create or update one dpdp-ready comment on a pull request (no dependencies)."""
import json
import os
import sys
import urllib.request

MARK = "<!-- dpdp-ready -->"
token, repo, pr = os.environ["GH_TOKEN"], os.environ["REPO"], os.environ["PR"]
body = MARK + "\n" + open(sys.argv[1], encoding="utf-8").read()
api = f"https://api.github.com/repos/{repo}/issues/{pr}/comments"


def call(url, method="GET", data=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(data).encode() if data else None,
                                 headers={"Authorization": f"Bearer {token}",
                                          "Accept": "application/vnd.github+json",
                                          "User-Agent": "dpdp-ready-action"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"null")


existing = next((c for c in call(api + "?per_page=100") if MARK in (c.get("body") or "")), None)
if existing:
    call(existing["url"], "PATCH", {"body": body})
else:
    call(api, "POST", {"body": body})
print("PR comment updated" if existing else "PR comment posted")
