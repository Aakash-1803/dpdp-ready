# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub:
**Security → Report a vulnerability** on this repository. Don't open a public issue.

You'll get a reply within a few days. Please include steps to reproduce and the version (`dpdp-ready --version`).

## What dpdp-ready does with your code

- The CLI reads files on your machine and writes reports where you tell it. It makes no network requests.
- Reports mask identifiers (Aadhaar, PAN, phone and others) and show only the project folder name, not your full path.
- The website demo runs the scanner in your browser with Pyodide. What you paste is not uploaded. Pyodide is loaded from jsDelivr with a pinned version and a Subresource Integrity hash, and the page sets a Content Security Policy.
- The GitHub Action needs `pull-requests: write` only to post its comment. It sends the report to the GitHub API and nowhere else.
