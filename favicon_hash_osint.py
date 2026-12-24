#!/usr/bin/env python3
"""Favicon hash OSINT fingerprinting.

A site's favicon (the little icon in the browser tab) is a surprisingly
useful fingerprint. Sites that share the exact same favicon file are often
run by the same organisation, use the same software, or are staging /
lookalike copies of each other. Public search engines for internet-wide
scan data (Shodan, Censys, ZoomEye) index favicons by hash, so one hash
can pivot from a single site to every other site serving the same icon.

This tool fetches a site's favicon (or reads a local file), identifies the
real image format from its magic bytes, and computes the hashes those
services use:

  * MurmurHash3 (mmh3) of the base64-encoded file -- Shodan's
    ``http.favicon.hash`` value, implemented here in pure Python so no
    third-party ``mmh3`` package is needed
  * MD5 -- used by Censys favicon search
  * SHA-1 and SHA-256 -- for your own records and comparisons

It then prints ready-to-paste pivot queries and flags oddities worth a
second look: a "favicon" that is really an HTML error page (soft 404),
an SVG icon containing script, a 1x1 tracking-pixel-style icon, or an
icon served over plain HTTP.

Only public files are fetched: the homepage and the favicon it links to.
Use it on sites you own or are authorised to assess, or for legitimate
public-data research.

Exit codes: 0 = no findings, 1 = findings, 2 = usage / fetch error.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from html.parser import HTMLParser
from pathlib import Path

USER_AGENT = "favicon-hash-osint/1.0 (public favicon fingerprinting)"
MAX_FAVICON_BYTES = 2 * 1024 * 1024  # favicons are small; cap the download
MAX_HOMEPAGE_BYTES = 512 * 1024


# --------------------------------------------------------------------------
# MurmurHash3 x86 32-bit (pure Python; Shodan favicon hash)
# --------------------------------------------------------------------------

def _rotl32(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF


def _fmix32(h: int) -> int:
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32, returned as a signed 32-bit integer.

    This matches the value Python's ``mmh3.hash()`` returns, which is
    what Shodan stores as ``http.favicon.hash`` (computed over the
    base64-encoded favicon, see :func:`shodan_favicon_hash`).
    """
    length = len(data)
    h = seed & 0xFFFFFFFF
    c1, c2 = 0xCC9E2D51, 0x1B873593

    # Body: process 4-byte little-endian blocks.
    nblocks = length // 4
    for i in range(nblocks):
        k = struct.unpack_from("<I", data, i * 4)[0]
        k = (k * c1) & 0xFFFFFFFF
        k = _rotl32(k, 15)
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = _rotl32(h, 13)
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF

    # Tail: remaining 0-3 bytes.
    tail = data[nblocks * 4:]
    k = 0
    if len(tail) == 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = _rotl32(k, 15)
        k = (k * c2) & 0xFFFFFFFF
        h ^= k

    h ^= length
    h = _fmix32(h)
    # Convert to signed, like mmh3.hash().
    return h - 0x100000000 if h >= 0x80000000 else h


def shodan_favicon_hash(content: bytes) -> int:
    """Shodan's favicon hash: mmh3 of the base64-encoded file.

    Shodan base64-encodes with a newline every 76 characters and a
    trailing newline -- exactly what ``base64.encodebytes`` produces.
    Hashing the raw bytes instead gives a different (useless) value.
    """
    return mmh3_32(base64.encodebytes(content))


# --------------------------------------------------------------------------
# Image identification from magic bytes
# --------------------------------------------------------------------------

def identify_image(data: bytes) -> dict:
    """Identify the real format (and size, when easy) from magic bytes."""
    info: dict = {"format": "unknown", "width": None, "height": None}
    if data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 24:
        info["format"] = "PNG"
        info["width"], info["height"] = struct.unpack(">II", data[16:24])
    elif data.startswith(b"\x00\x00\x01\x00") and len(data) >= 8:
        info["format"] = "ICO"
        count = struct.unpack("<H", data[4:6])[0]
        info["images_inside"] = count
        if len(data) >= 8:
            # First directory entry: width/height bytes, 0 means 256.
            info["width"] = data[6] or 256
            info["height"] = data[7] or 256
    elif data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 10:
        info["format"] = "GIF"
        info["width"], info["height"] = struct.unpack("<HH", data[6:10])
    elif data.startswith(b"\xff\xd8\xff"):
        info["format"] = "JPEG"
    elif data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        info["format"] = "WebP"
    elif data.startswith(b"BM"):
        info["format"] = "BMP"
    else:
        text = data[:4096].decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n")
        lowered = text.lower()
        if lowered.startswith("<svg") or (
            lowered.startswith("<?xml") and "<svg" in lowered
        ):
            info["format"] = "SVG"
            m = re.search(r'viewBox\s*=\s*"[\d.\-]+\s+[\d.\-]+\s+([\d.]+)\s+([\d.]+)"', text)
            if m:
                info["width"], info["height"] = float(m.group(1)), float(m.group(2))
        elif lowered.startswith("<!doctype html") or lowered.startswith("<html"):
            info["format"] = "HTML (not an image)"
    return info


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------

class _IconLinkParser(HTMLParser):
    """Collect <link rel="...icon..."> hrefs from a homepage."""

    def __init__(self) -> None:
        super().__init__()
        self.icons: list[tuple[int, str]] = []  # (priority, href)

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag != "link":
            return
        attr = {k.lower(): (v or "") for k, v in attrs}
        rel = attr.get("rel", "").lower()
        href = attr.get("href", "").strip()
        if not href or "icon" not in rel:
            return
        # Prefer a plain icon over apple-touch-icon / mask-icon.
        priority = 2
        if rel in ("icon", "shortcut icon"):
            priority = 0
        elif "apple-touch-icon" in rel:
            priority = 1
        self.icons.append((priority, href))


def _fetch(url: str, max_bytes: int, truncate: bool = False) -> tuple[bytes, str, str, int]:
    """GET a URL. Returns (body, final_url, content_type, status).

    With ``truncate``, an over-long body is cut at ``max_bytes`` instead
    of refused -- right for homepages, where the <link rel=icon> tag sits
    in the <head> near the top of even a huge page.
    """
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=15) as response:
        body = response.read(max_bytes + 1)
        if len(body) > max_bytes:
            if not truncate:
                raise ValueError(f"response larger than {max_bytes} bytes; refusing")
            body = body[:max_bytes]
        content_type = response.headers.get_content_type()
        return body, response.geturl(), content_type, response.status


def discover_favicon(site_url: str) -> tuple[str, str]:
    """Return (favicon_url, how_found) for a site URL."""
    try:
        body, final_url, _ctype, _status = _fetch(site_url, MAX_HOMEPAGE_BYTES, truncate=True)
    except (urllib.error.URLError, ValueError, OSError):
        # Homepage unreachable/blocked: still try the conventional path.
        parsed = urllib.parse.urlparse(site_url)
        return f"{parsed.scheme}://{parsed.netloc}/favicon.ico", "default path (homepage fetch failed)"
    parser = _IconLinkParser()
    parser.feed(body.decode("utf-8", errors="ignore"))
    if parser.icons:
        parser.icons.sort(key=lambda item: item[0])
        href = parser.icons[0][1]
        return urllib.parse.urljoin(final_url, href), "linked from homepage <link rel=icon>"
    parsed = urllib.parse.urlparse(final_url)
    return f"{parsed.scheme}://{parsed.netloc}/favicon.ico", "default /favicon.ico path (no <link rel=icon> found)"


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

def analyse(content: bytes, source: str, final_url: str | None,
            content_type: str | None) -> dict:
    image = identify_image(content)
    findings: list[dict] = []

    def add(severity: str, message: str) -> None:
        findings.append({"severity": severity, "message": message})

    if not content:
        add("high", "favicon is empty (0 bytes) -- the site serves no real icon")
    if image["format"] == "HTML (not an image)":
        add("high", "the 'favicon' is actually an HTML page -- usually a soft-404 "
                    "error page, so its hash fingerprints the error page, not an icon")
    elif image["format"] == "unknown" and content:
        add("medium", "file format not recognised from magic bytes -- it may not "
                      "be an image at all; check before trusting the hash")
    if image["format"] == "SVG":
        text = content.decode("utf-8", errors="ignore").lower()
        if "<script" in text or "onload" in text or "javascript:" in text:
            add("high", "SVG favicon contains script/event handlers -- SVG is XML "
                        "and can carry active content; never accept user-uploaded "
                        "SVG icons without sanitising them")
        else:
            add("info", "SVG favicon: text-based, so trivial whitespace changes "
                        "change the hash -- pivoting works best on raster icons")
    if image["width"] == 1 and image["height"] == 1:
        add("medium", "1x1 pixel icon -- a tracking-pixel-style placeholder, "
                      "shared by countless unrelated sites; pivoting on it is noise")
    if final_url and final_url.startswith("http://"):
        add("medium", "favicon served over plain HTTP -- it can be swapped in "
                      "transit, and browsers may block it as mixed content")
    if content_type and image["format"] not in ("unknown", "HTML (not an image)"):
        expected = {
            "PNG": ("image/png",), "ICO": ("image/x-icon", "image/vnd.microsoft.icon"),
            "GIF": ("image/gif",), "JPEG": ("image/jpeg",),
            "WebP": ("image/webp",), "BMP": ("image/bmp", "image/x-ms-bmp"),
            "SVG": ("image/svg+xml",),
        }.get(image["format"], ())
        if expected and content_type not in expected and content_type != "application/octet-stream":
            add("low", f"Content-Type is {content_type} but the bytes are "
                       f"{image['format']} -- sloppy server config (browsers sniff anyway)")

    hashes = {
        "mmh3_shodan": shodan_favicon_hash(content),
        "md5": hashlib.md5(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    return {
        "source": source,
        "final_url": final_url,
        "content_type": content_type,
        "size_bytes": len(content),
        "image": image,
        "hashes": hashes,
        "pivot_queries": {
            "shodan": f"http.favicon.hash:{hashes['mmh3_shodan']}",
            "censys": f"services.http.response.favicons.md5_hash: {hashes['md5']}",
            "zoomeye": f"iconhash:\"{hashes['mmh3_shodan']}\"",
        },
        "findings": findings,
    }


def print_report(report: dict) -> None:
    image, hashes = report["image"], report["hashes"]
    print(f"Favicon fingerprint: {report['source']}")
    if report["final_url"] and report["final_url"] != report["source"]:
        print(f"  final URL     : {report['final_url']}")
    if report.get("how_found"):
        print(f"  found via     : {report['how_found']}")
    dims = ""
    if image["width"] is not None:
        dims = f", {image['width']}x{image['height']}"
        if image.get("images_inside"):
            dims += f", {image['images_inside']} image(s) inside"
    print(f"  format        : {image['format']}{dims}")
    print(f"  size          : {report['size_bytes']} bytes")
    if report["content_type"]:
        print(f"  content-type  : {report['content_type']}")
    print(f"  mmh3 (Shodan) : {hashes['mmh3_shodan']}")
    print(f"  md5           : {hashes['md5']}")
    print(f"  sha1          : {hashes['sha1']}")
    print(f"  sha256        : {hashes['sha256']}")
    print()
    print("Pivot queries (find other sites serving this exact icon):")
    for service, query in report["pivot_queries"].items():
        print(f"  {service:<8} {query}")
    print()
    print("Why this works: organisations reuse one favicon across their main")
    print("site, staging servers, admin panels and lookalike/phishing copies.")
    print("A shared hash is a lead, not proof -- default framework icons are")
    print("shared by thousands of unrelated sites.")
    if report["findings"]:
        print()
        print("Findings:")
        for finding in report["findings"]:
            print(f"  [{finding['severity'].upper()}] {finding['message']}")
    else:
        print()
        print("Findings: none -- a normal-looking favicon.")


# --------------------------------------------------------------------------
# Built-in samples (offline)
# --------------------------------------------------------------------------

def _sample_png() -> bytes:
    """A tiny valid 16x16 PNG, generated deterministically."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)  # 16x16 RGB
    raw = b"".join(b"\x00" + b"\x1f\x6f\xeb" * 16 for _ in range(16))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


SAMPLE_SOFT404 = (
    b"<!DOCTYPE html>\n<html><head><title>404 Not Found</title></head>"
    b"<body><h1>Not Found</h1><p>The requested URL was not found.</p>"
    b"</body></html>\n"
)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fingerprint a site's favicon by hash (Shodan mmh3, MD5, "
                    "SHA-256) and print pivot queries for finding related sites.")
    parser.add_argument("target", nargs="?",
                        help="domain or URL, e.g. example.com or https://example.com")
    parser.add_argument("--file", help="hash a local favicon file instead of fetching")
    parser.add_argument("--compare", metavar="FILE",
                        help="also hash this local file and say whether it matches")
    parser.add_argument("--sample", action="store_true",
                        help="offline sample: a generated 16x16 PNG favicon")
    parser.add_argument("--sample-soft404", action="store_true",
                        help="offline sample: an HTML error page served as favicon")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(argv)

    modes = sum(bool(x) for x in (args.target, args.file, args.sample, args.sample_soft404))
    if modes != 1:
        parser.error("give exactly one of: a domain/URL, --file, --sample, --sample-soft404")

    how_found = None
    try:
        if args.sample:
            content, source, final_url, ctype = _sample_png(), "built-in sample PNG", None, "image/png"
        elif args.sample_soft404:
            content = SAMPLE_SOFT404
            source, final_url, ctype = "built-in sample soft-404 page", None, "text/html"
        elif args.file:
            content = Path(args.file).read_bytes()
            source, final_url, ctype = args.file, None, None
        else:
            site_url = args.target
            if "://" not in site_url:
                site_url = "https://" + site_url
            parsed = urllib.parse.urlparse(site_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                parser.error(f"not a valid domain or URL: {args.target}")
            if parsed.path.endswith((".ico", ".png", ".svg", ".gif", ".jpg", ".jpeg", ".webp")):
                favicon_url, how_found = site_url, "direct favicon URL given"
            else:
                favicon_url, how_found = discover_favicon(site_url)
            if favicon_url.startswith("data:"):
                # Inline favicon, e.g. example.com's <link rel="icon" href="data:,">
                # which deliberately declares "no icon" to stop browser requests.
                header, _, payload = favicon_url[5:].partition(",")
                ctype = header.split(";")[0] or None
                if header.endswith(";base64"):
                    content = base64.b64decode(payload, validate=False)
                else:
                    content = urllib.parse.unquote_to_bytes(payload)
                source, final_url = site_url, None
                how_found = ("inline data: URI in homepage"
                             + (" (empty -- the site deliberately declares no icon)"
                                if not content else ""))
                report = analyse(content, source, final_url, ctype)
                report["how_found"] = how_found
                if args.json:
                    print(json.dumps(report, indent=2))
                else:
                    print_report(report)
                return 1 if any(f["severity"] in ("high", "medium")
                                for f in report["findings"]) else 0
            try:
                content, final_url, ctype, status = _fetch(favicon_url, MAX_FAVICON_BYTES)
            except urllib.error.HTTPError as exc:
                print(f"error: fetching {favicon_url} returned HTTP {exc.code} -- "
                      f"this site appears to have no favicon there", file=sys.stderr)
                return 2
            source = favicon_url
            if status != 200:
                print(f"error: fetching {favicon_url} returned HTTP {status}", file=sys.stderr)
                return 2
    except FileNotFoundError:
        print(f"error: file not found: {args.file or args.compare}", file=sys.stderr)
        return 2
    except (urllib.error.URLError, ValueError, OSError) as exc:
        print(f"error: could not fetch favicon: {exc}", file=sys.stderr)
        return 2

    report = analyse(content, source, final_url, ctype)
    if how_found:
        report["how_found"] = how_found

    exit_code = 1 if any(f["severity"] in ("high", "medium") for f in report["findings"]) else 0

    if args.compare:
        try:
            other = Path(args.compare).read_bytes()
        except FileNotFoundError:
            print(f"error: file not found: {args.compare}", file=sys.stderr)
            return 2
        match = hashlib.sha256(other).hexdigest() == report["hashes"]["sha256"]
        report["compare"] = {"file": args.compare, "identical": match,
                             "sha256": hashlib.sha256(other).hexdigest()}
        if not match:
            exit_code = 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
        if args.compare:
            verdict = "IDENTICAL -- same favicon file" if report["compare"]["identical"] \
                else "DIFFERENT -- not the same favicon file"
            print(f"\nCompare with {args.compare}: {verdict}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
