# Froala Editor 5.6.1 — encoded-colon iframe URL bypass

**Live side-by-side PoC:** https://serial.experiments.network/security/froala-5.6.1-encoded-colon-bypass/

**Original 3.2.0–5.6.0 advisory:** https://serial.experiments.network/security/froala-iframe-javascript-url-bypass/

**Class:** Stored and DOM-based XSS, CWE-79  
**Affected:** Froala Editor 5.6.1 follow-up  
**Credit:** Lucas Andreatta  
**CVE status:** vendor acknowledged; CVE request submitted; ID pending

## Summary

Froala 5.6.1 blocks the original payload:

```html
<iframe src="javascript://%0aparent.__poc=1"></iframe>
```

The fix checks for a literal `javascript:` scheme. It misses the equivalent pre-encoded colon:

```html
<iframe src="javascript%3A//%0atop.__poc=1">
```

The encoded value survives sanitization and is then converted back to `javascript://…` by Froala's own post-sanitization `%3A//` → `://` replacement in `html.set()`. The resulting URL is assigned through `innerHTML` and executes in the embedding page origin.

## Why the guard fails

1. `hasScriptScheme()` strips control characters and tests for a literal `javascript:` or `vbscript:`. `javascript%3A//…` returns `false`.
2. The new IFRAME/EMBED post-filter runs on the raw attribute and also looks for a literal scheme. The encoded colon survives.
3. `sanitizeURL()` preserves the pre-existing `%3A` escape.
4. DOMPurify receives the already-encoded URL with `ALLOW_UNKNOWN_PROTOCOLS: true`; it does not recognize an executable scheme.
5. `html.set()` applies `replace(/%3A\/\//g, "://")` after sanitization, reconstructing the dangerous URL, then assigns it via `innerHTML`.

This is a sanitize-then-mutate ordering flaw: the final string is never re-validated.

In the public PoC's top-level iframe context, `top` and `parent` both resolve to the ticket page. The live comparison uses `top` for the encoded payload and `parent` for the original payload only to keep their markers distinct; both forms reach the same origin.

## Verified behavior

| Case | Result |
|-|-|
| Original literal-colon payload on 5.6.1 | **Blocked**; iframe `src` removed |
| `javascript%3A//%0atop.__poc=1` | **Executes**; marker = 1 |
| Packaged build (`froala_editor.pkgd.min.js`) | Bypass |
| Core build (`froala_editor.min.js`) | Bypass |
| DOMPurify 3.5.0 off / global / explicit | Bypass |
| `htmlExecuteScripts: false` | Bypass |
| Offline run with non-local requests aborted | Bypass |
| Code View using real `textarea.fr-code` | Bypass |
| Textarea initialization | Bypass |
| `html.insert()` | Does not execute |
| Lowercase `%3a` | Does not execute; HTML restoration is case-sensitive |
| Double encoding (`%253A`, `%3A%2F%2F`) | Does not execute |
| Form action encoded-colon | Executes in tested set flow |
| `iframe[srcdoc]` nested encoded iframe | Executes only without DOMPurify |

Equivalent line terminators confirmed: `%0d`, `%E2%80%A8`, `%E2%80%A9`. Mixed-case schemes and a leading tab also work.

The evidence matrix contains **123 records**: 61 bypass, 58 blocked, 4 informational. Full records are in [`evidence/matrix-5.6.1.json`](evidence/matrix-5.6.1.json); offline evidence is in [`evidence/results-offline.json`](evidence/results-offline.json).

## Quick start

Requirements: Node.js 18+ and a browser. No npm dependencies.

```bash
git clone https://github.com/Andoreatta/froala-5.6.1-encoded-colon-bypass.git
cd froala-5.6.1-encoded-colon-bypass
npm start
```

Open **http://127.0.0.1:4192/**.

The page loads pinned Froala 5.6.1 and DOMPurify 3.5.0 from jsDelivr. Froala is not redistributed in this repository.

- `?dp=on` — DOMPurify 3.5.0 supplied through `editor.opts.DOMPurify`
- `?dp=off` — no DOMPurify

The comparison auto-runs and includes **Run both again** and **Reset** controls for repeated demonstrations.

### License note

No Froala license key is configured. The licensing notice does not disable editor initialization or `html.set()`. Both test cases run with `htmlExecuteScripts: false`.

## Repository contents

| Path | Purpose |
|-|-|
| `poc.html` | Side-by-side live test: original blocked, encoded-colon executed |
| `server.mjs` | No-dependency local static server |
| `TECHNICAL-NOTES.md` | Detailed matrix, source excerpts, negative cases, methodology |
| `evidence/matrix-5.6.1.json` | 123-record per-case evidence |
| `evidence/results-offline.json` | Non-local network blocked reproduction |
| `evidence/source-excerpt.txt` | Relevant 5.6.1 source excerpts and offsets |

## Remediation direction

1. Decode and validate URL attributes before scheme checks, and re-validate the exact string after every normalization step.
2. Reject `%3A`, encoded control characters, and equivalent encodings before the post-sanitization `%3A//` replacement.
3. Remove or constrain the `%3A//` → `://` replacement; do not mutate sanitized HTML afterward.
4. Apply a final strict `http:`/`https:` allowlist to all URL-bearing attributes.
5. Add regression tests for uppercase and lowercase `%3A`, mixed-case schemes, encoded line terminators, form actions, and Code View input.
6. Do not rely on DOMPurify when Froala supplies it an already-encoded URL.

## Relationship to the original CVE

The original CVE covers Froala `3.2.0`–`5.6.0` and the literal `javascript:` normalization bypass. This repository covers the **separate, follow-up issue in 5.6.1**, where the attempted fix misses the encoded-colon equivalent.

## Safety

All execution evidence uses benign local markers (`window.__poc`, `window.__poc_old`, `window.__poc_new`). No cookies, storage, tokens, personal data, network callbacks, or exfiltration are used. Use only against systems you own or are explicitly authorized to test.
