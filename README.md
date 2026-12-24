# favicon-hash-osint

Fingerprint a website by its favicon — the little icon in the browser tab —
and get ready-to-paste pivot queries for finding other sites that serve the
exact same icon.

Organisations reuse one favicon across their main site, staging servers,
admin panels, and (unfortunately) lookalike or phishing copies of
themselves. Internet-wide scan databases such as Shodan, Censys and ZoomEye
index favicons by hash, so a single hash can pivot from one known site to
every other site using the same icon. That makes favicon hashing a classic
OSINT technique for mapping an organisation's public footprint and for
spotting impersonation sites.

## What it does

- Finds the favicon the way a browser does: the homepage's
  `<link rel="icon">` first (including inline `data:` URI icons), falling
  back to the conventional `/favicon.ico`.
- Identifies the **real** format from magic bytes (ICO, PNG, SVG, GIF,
  JPEG, WebP, BMP) plus dimensions — not from the file extension or the
  server's `Content-Type` claim.
- Computes the hashes the pivot services use:
  - **MurmurHash3 (mmh3)** of the base64-encoded file — Shodan's
    `http.favicon.hash` value. Implemented in pure Python, so no
    third-party `mmh3` package is needed.
  - **MD5** — used by Censys favicon search.
  - **SHA-1 / SHA-256** — for your own records and comparisons.
- Prints pivot queries for Shodan, Censys and ZoomEye.
- Flags oddities: a "favicon" that is really an HTML soft-404 page, an SVG
  icon carrying script, a 1×1 tracking-pixel-style icon, an icon served
  over plain HTTP, or a `Content-Type` that contradicts the actual bytes.

> A shared hash is a lead, not proof. Default framework/CMS icons are
> shared by thousands of unrelated sites — always confirm with other
> signals before concluding two sites are related.

## Usage

No installation needed — Python 3.10+ standard library only.

```bash
# Fingerprint a site's favicon
python3 favicon_hash_osint.py example.com
python3 favicon_hash_osint.py https://github.com

# Hash a local favicon file (fully offline)
python3 favicon_hash_osint.py --file samples/sample_favicon.png

# Are two favicons the same file?
python3 favicon_hash_osint.py --file my-favicon.ico --compare samples/sample_favicon.png

# Built-in offline samples (normal icon / HTML soft-404 served as icon)
python3 favicon_hash_osint.py --sample
python3 favicon_hash_osint.py --sample-soft404

# JSON output
python3 favicon_hash_osint.py github.com --json
```

Exit codes: `0` = no findings, `1` = findings (or `--compare` mismatch),
`2` = usage or fetch error — so it drops neatly into a cron job or CI check.

## Example run

`python3 favicon_hash_osint.py --sample` (exit code 0):

```
Favicon fingerprint: built-in sample PNG
  format        : PNG, 16x16
  size          : 79 bytes
  content-type  : image/png
  mmh3 (Shodan) : -1043831864
  md5           : 952ec2b13a57cd696f2764f75dd2df94
  sha1          : bb70683b583b6fc90d4a7a08a4a0c403d3b9a067
  sha256        : d60c7fed88016bb7f9f1fac1d993f2a0bca05586705e44b95830a66eba202725

Pivot queries (find other sites serving this exact icon):
  shodan   http.favicon.hash:-1043831864
  censys   services.http.response.favicons.md5_hash: 952ec2b13a57cd696f2764f75dd2df94
  zoomeye  iconhash:"-1043831864"

Why this works: organisations reuse one favicon across their main
site, staging servers, admin panels and lookalike/phishing copies.
A shared hash is a lead, not proof -- default framework icons are
shared by thousands of unrelated sites.

Findings: none -- a normal-looking favicon.
```

## How the Shodan hash works

Shodan does **not** hash the raw file. It base64-encodes the favicon
(newline every 76 characters, trailing newline — Python's
`base64.encodebytes`) and takes the MurmurHash3 x86 32-bit hash of that
text, as a signed integer. Hashing the raw bytes gives a different value
that matches nothing in Shodan. This tool implements MurmurHash3 itself
(verified against the reference test vector `mmh3(b"foo") == -156908512`),
so the value it prints is the one you can paste into
`http.favicon.hash:<value>` on Shodan.

## Authorised use only

This tool fetches only public files — a site's homepage and the favicon it
links to — and hashes them. Use it on sites you own or are authorised to
assess, or for legitimate public-data research such as brand-protection and
phishing-site investigation. Do not use favicon pivoting to harass, dox, or
gain unauthorised access to anyone's systems; a shared icon never justifies
probing a site you have no permission to test.

## License

MIT — see [LICENSE](LICENSE).
