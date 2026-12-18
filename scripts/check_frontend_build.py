"""Static and budget checks for the built frontend dist/ directory."""

import argparse
import gzip
import re
import sys
from pathlib import Path

_URL_RE = re.compile(r"https?://[^\s\"'<>`)]+")
_ALLOW_URL_PREFIXES = (
    "http://www.w3.org/",
    "https://www.w3.org/",
    "https://react.dev/errors",
    "https://reactjs.org/docs/error-decoder.html",
    "https://reactrouter.com/",
    "https://github.com/ungap/url-search-params",
    "http://localhost",
)
_INLINE_SCRIPT_RE = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>", re.IGNORECASE)
_INLINE_STYLE_RE = re.compile(r"<style\b", re.IGNORECASE)
_INLINE_HANDLER_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
_LOCALHOST_RE = re.compile(r"\b(?:localhost|127\.0\.0\.1)\b")


def check_dist(
    dist_dir: Path, max_js_kb: float = 450.0, max_css_kb: float = 80.0
) -> list[str]:
    """Validate built frontend assets and return a list of failure messages."""
    failures: list[str] = []
    index_path = dist_dir / "index.html"
    favicon_path = dist_dir / "favicon.svg"

    if not index_path.is_file():
        failures.append("Missing index.html in dist directory.")
    if not favicon_path.is_file():
        failures.append("Missing favicon.svg in dist directory.")

    if index_path.is_file():
        html = index_path.read_text(encoding="utf-8", errors="replace")
        if _INLINE_SCRIPT_RE.search(html):
            failures.append("index.html contains an inline <script> without src.")
        if _INLINE_STYLE_RE.search(html):
            failures.append("index.html contains an inline <style> element.")
        if _INLINE_HANDLER_RE.search(html):
            failures.append("index.html contains an inline on* event attribute.")

    js_gz_bytes = 0
    css_gz_bytes = 0

    for file_path in sorted(dist_dir.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(dist_dir).as_posix()
        suffix = file_path.suffix.lower()

        if suffix == ".map":
            failures.append(f"Source map file is not allowed: {rel}")
            continue

        if suffix in {".woff", ".woff2", ".ttf", ".otf", ".eot"}:
            if not rel.startswith("assets/"):
                failures.append(f"Font file is not under assets/: {rel}")

        if suffix in {".html", ".js", ".css"}:
            raw = file_path.read_bytes()
            text = raw.decode("utf-8", errors="replace")
            if "sourceMappingURL" in text:
                failures.append(f"sourceMappingURL found in {rel}")
            for match in _URL_RE.finditer(text):
                url = match.group(0)
                if not url.startswith(_ALLOW_URL_PREFIXES):
                    failures.append(f"Disallowed external URL in {rel}: {url}")
            if suffix == ".js":
                scrubbed = re.sub(r"['\"]http://localhost['\"]", "", text)
                if _LOCALHOST_RE.search(scrubbed):
                    failures.append(f"Localhost reference found in JS: {rel}")
                js_gz_bytes += len(gzip.compress(raw))
            elif suffix == ".css":
                css_gz_bytes += len(gzip.compress(raw))

    js_kb = js_gz_bytes / 1024.0
    css_kb = css_gz_bytes / 1024.0
    if js_kb > max_js_kb:
        failures.append(
            f"Gzipped JS size {js_kb:.1f} KB exceeds budget {max_js_kb:.1f} KB."
        )
    if css_kb > max_css_kb:
        failures.append(
            f"Gzipped CSS size {css_kb:.1f} KB exceeds budget {max_css_kb:.1f} KB."
        )

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check built frontend dist/ directory."
    )
    parser.add_argument(
        "--dist",
        default="frontend/dist",
        help="Path to the built frontend directory.",
    )
    parser.add_argument("--max-js-kb", type=float, default=450.0)
    parser.add_argument("--max-css-kb", type=float, default=80.0)
    args = parser.parse_args(argv)

    dist_dir = Path(args.dist)
    if not dist_dir.is_dir():
        print(
            f"Error: Frontend dist directory not found: {dist_dir}",
            file=sys.stderr,
        )
        return 3

    failures = check_dist(
        dist_dir, max_js_kb=args.max_js_kb, max_css_kb=args.max_css_kb
    )
    for msg in failures:
        print(f"FAIL: {msg}")
    if failures:
        return 1
    print("Frontend build check: PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
