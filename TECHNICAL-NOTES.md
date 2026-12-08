# Technical notes — Froala 5.6.1 encoded-colon bypass

This document is a self-contained summary of the 5.6.1 follow-up research. The normalized evidence is included under [`evidence/`](evidence/).

## Verdict

Froala 5.6.1 blocks the original literal-colon payload, but the equivalent pre-encoded colon survives sanitization and is restored by `html.set()`:

```html
<iframe src="javascript%3A//%0atop.__poc=1">
```

Actual execution was confirmed with a benign marker: `window.__poc === 1` in the page origin. This is not only string preservation.

## Primary payload variants

```html
<iframe src="javascript%3A//%0atop.__poc=1">
<iframe src="javascript%3A//%0dtop.__poc=1">
<iframe src="javascript%3A//%E2%80%A8top.__poc=1">
<iframe src="javascript%3A//%E2%80%A9top.__poc=1">
<iframe src="javascript%3A///%0atop.__poc=1">
```

Also confirmed:

- Mixed-case schemes, such as `JaVaScRiPt%3A//…`
- A leading tab before the scheme
- Code View input through the real `textarea.fr-code` element
- Froala initialization from a prefilled `<textarea>`
- Form action: `<form action="javascript%3A//%0atop.__poc=1">`
- `iframe[srcdoc]` with a nested encoded-colon iframe, only without DOMPurify

The uppercase `%3A` is required because the restoration replacement is case-sensitive. Lowercase `%3a` is not restored.

## Evidence matrix

[`evidence/matrix-5.6.1.json`](evidence/matrix-5.6.1.json) contains 123 normalized records:

- 61 bypass
- 58 blocked
- 4 informational

Each record includes the exact payload, entry path, build, DOMPurify state, marker before/after, resulting iframe `src`, link `href`, `editor.html.get()`, and blocked requests where applicable.

[`evidence/results-offline.json`](evidence/results-offline.json) reproduces the key bypasses with every non-local request aborted. The payload itself makes no network request.

## Confirmed configurations

| Configuration | Result |
|-|-|
| Packaged build (`froala_editor.pkgd.min.js`) | Bypass |
| Core build (`froala_editor.min.js`) | Bypass |
| DOMPurify 3.5.0 absent | Bypass |
| DOMPurify 3.5.0 global | Bypass |
| DOMPurify 3.5.0 via `editor.opts.DOMPurify` | Bypass |
| `htmlExecuteScripts: false` | Bypass |
| Original literal-colon payload | Blocked on 5.6.1; `src` removed |

## Why the guard fails

The 5.6.1 changes add a literal-scheme check and an IFRAME/EMBED post-filter, but both run before the final URL is reconstructed.

### 1. `hasScriptScheme()` only recognizes a literal colon

```js
function hasScriptScheme(value) {
  return typeof value === 'string' &&
    /^(?:javascript|vbscript):/i.test(
      value.replace(/[\s\u0000-\u001f\u007f-\u009f]/g, '')
    );
}
```

`javascript%3A//…` does not match because the colon is still encoded.

### 2. The IFRAME/EMBED post-filter also checks the raw value

The new cleanup removes `src` when it recognizes a literal `javascript:` or `vbscript:` scheme. It sees `javascript%3A//…`, so the attribute survives.

### 3. `sanitizeURL()` preserves the encoded colon

For a non-allowlisted scheme, `sanitizeURL()` percent-encodes the value while preserving pre-existing escapes through `%25` → `%`. Its final cleanup does not remove uppercase `%3A`.

The actual helper returns the encoded form unchanged:

```text
sanitizeURL("javascript%3A//%0atop.__poc=1")
=> "javascript%3A//%0atop.__poc=1"
```

### 4. DOMPurify receives an already-encoded URL

`clean.html()` calls DOMPurify with `ALLOW_UNKNOWN_PROTOCOLS: true` and the Froala allowlists. DOMPurify sees no literal `javascript:` scheme, so the iframe and `src` remain.

### 5. `html.set()` mutates the sanitized string

After `clean.html()` completes, `html.set()` performs:

```js
value = value.replace(/%3A\/\//g, "://");
```

That recreates `javascript://…` after validation, and the result is assigned through `innerHTML`. The final URL is never re-validated. This is a sanitize-then-mutate ordering flaw.

Relevant source excerpts and character offsets are in [`evidence/source-excerpt.txt`](evidence/source-excerpt.txt).

## Negative cases

- Original literal-colon payload on 5.6.1: blocked.
- `html.insert()`: does not run; it does not apply the `%3A//` replacement.
- Lowercase `%3a`: not restored.
- Double-encoded colon `%253A`: blocked.
- Encoded slashes `%3A%2F%2F`: blocked.
- Uppercase `%0A` / `%0D`: removed by `sanitizeURL()` cleanup; lowercase is required.
- Entity-encoded colon: blocked.
- `formaction`: blocked or removed.
- `object[data]` and `embed[src]`: present but did not execute in tested Chromium.
- Editor anchors: stored `href` can be restored, but contenteditable does not navigate on click. A raw anchor outside the editor does execute.
- `iframe[srcdoc]` with DOMPurify: `srcdoc` is removed.

## Test environment

- Windows 11 Enterprise 10.0.26300 x64
- Chromium 158.0.0.0
- Node.js v26.13.1
- Froala 5.6.1 from npm
- DOMPurify 3.5.0 from npm
- No production data, cookies, storage, tokens, or external callbacks

Firefox was not available in the isolated environment and was not tested.

## Scope

This repository covers the follow-up issue in **Froala 5.6.1**. The original `%3A//` normalization issue in Froala 3.2.0–5.6.0 is documented in the separate advisory:

https://serial.experiments.network/security/froala-iframe-javascript-url-bypass/
