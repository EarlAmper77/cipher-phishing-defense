"""
CIPHER Chrome Web Store Packager (build_store_package.py)
---------------------------------------------------------
Packages the `extension/` folder into a clean, Chrome Web Store-ready `.zip`
WITHOUT modifying your local `extension/` development files (so your local
127.0.0.1:8000 thesis demo keeps working undisturbed).

Usage:
  # Build a production Chrome Web Store ZIP pointing to your deployed HTTPS backend:
  python build_store_package.py --api-url https://cipher-phishing-api.onrender.com

  # Optional: include the Gmail OAuth button (omitted by default to avoid CASA audit):
  python build_store_package.py --api-url https://cipher-phishing-api.onrender.com --keep-gmail-oauth
"""

import argparse
import json
import os
import re
import zipfile
from urllib.parse import urlparse


ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
EXT_DIR = os.path.join(ROOT_DIR, "extension")
DIST_DIR = os.path.join(ROOT_DIR, "dist")

EXCLUDED_FILES = {
    "assets/cipher-robot-wave.gif",
    ".DS_Store",
    "Thumbs.db",
}


def normalize_api_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Invalid API URL: {raw_url!r}. Expected e.g. https://cipher-phishing-api.onrender.com")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def transform_manifest(raw_text: str, api_url: str, is_local: bool) -> str:
    manifest = json.loads(raw_text)
    parsed = urlparse(api_url)
    origin_pattern = f"{parsed.scheme}://{parsed.netloc}/*"

    # Remove unused legacy GIF from web_accessible_resources if present
    for entry in manifest.get("web_accessible_resources", []):
        res = entry.get("resources", [])
        entry["resources"] = [r for r in res if r != "assets/cipher-robot-wave.gif"]

    # Update host_permissions: keep Gmail + production HTTPS backend origin
    new_hosts = ["https://mail.google.com/*"]
    if origin_pattern not in new_hosts:
        new_hosts.append(origin_pattern)
    if is_local:
        for local_pat in ("http://127.0.0.1:8000/*", "http://localhost:8000/*"):
            if local_pat not in new_hosts:
                new_hosts.append(local_pat)
    manifest["host_permissions"] = new_hosts
    return json.dumps(manifest, indent=2) + "\n"


def transform_background_js(raw_text: str, api_url: str) -> str:
    return re.sub(
        r'const\s+BACKEND_BASE_URL\s*=\s*"[^"]+";',
        f'const BACKEND_BASE_URL = "{api_url}";',
        raw_text,
        count=1,
    )


def transform_popup_html(raw_text: str, api_url: str, keep_gmail_oauth: bool) -> str:
    out = raw_text.replace("http://127.0.0.1:8000/docs", f"{api_url}/docs")
    if not keep_gmail_oauth:
        # Hide optional local OAuth card in public Store build (DOM Mode needs no CASA audit)
        out = re.sub(
            r'\s*<!-- Full Unread Pre-Scan \(Official Gmail Read-Only API\) -->\s*<section class="allowlist-details gmail-api-card">.*?</section>',
            "",
            out,
            flags=re.DOTALL,
        )
    return out


def build_zip(api_url: str, keep_gmail_oauth: bool) -> str:
    os.makedirs(DIST_DIR, exist_ok=True)
    with open(os.path.join(EXT_DIR, "manifest.json"), "r", encoding="utf-8") as f:
        version = json.loads(f.read()).get("version", "2.2.0")

    is_local = api_url.startswith(("http://127.0.0.1", "http://localhost"))
    suffix = "local" if is_local else "store"
    zip_name = f"cipher-extension-v{version}-{suffix}.zip"
    zip_path = os.path.join(DIST_DIR, zip_name)

    included = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, _, filenames in os.walk(EXT_DIR):
            for fn in sorted(filenames):
                abs_path = os.path.join(dirpath, fn)
                rel_path = os.path.relpath(abs_path, EXT_DIR).replace("\\", "/")
                if (
                    rel_path in EXCLUDED_FILES
                    or fn.endswith((".map", ".bak", ".tmp"))
                    or " - copy" in fn.lower()
                ):
                    continue

                if rel_path == "manifest.json":
                    data = transform_manifest(open(abs_path, encoding="utf-8").read(), api_url, is_local).encode("utf-8")
                    zf.writestr(rel_path, data)
                elif rel_path == "background.js":
                    data = transform_background_js(open(abs_path, encoding="utf-8").read(), api_url).encode("utf-8")
                    zf.writestr(rel_path, data)
                elif rel_path == "popup.html":
                    data = transform_popup_html(open(abs_path, encoding="utf-8").read(), api_url, keep_gmail_oauth).encode("utf-8")
                    zf.writestr(rel_path, data)
                else:
                    zf.write(abs_path, rel_path)
                included.append(rel_path)

    print(f"Built Chrome Web Store package: {zip_path}")
    print(f"  Version:      {version}")
    print(f"  Backend URL:  {api_url}")
    print(f"  Gmail OAuth:  {'Included' if keep_gmail_oauth else 'Hidden (DOM Mode - no CASA audit required)'}")
    print(f"  Files ({len(included)}):   {', '.join(included)}")
    print(f"  Archive Size: {os.path.getsize(zip_path) / 1024:.1f} KB")
    return zip_path


def main():
    parser = argparse.ArgumentParser(description="Build Chrome Web Store ZIP for CIPHER")
    parser.add_argument(
        "--api-url",
        default="https://cipher-phishing-api.onrender.com",
        help="Production HTTPS URL of your deployed CIPHER FastAPI backend",
    )
    parser.add_argument(
        "--keep-gmail-oauth",
        action="store_true",
        help="Keep the optional Gmail Read-Only OAuth UI card in popup.html",
    )
    args = parser.parse_args()
    api_url = normalize_api_url(args.api_url)
    build_zip(api_url, keep_gmail_oauth=args.keep_gmail_oauth)


if __name__ == "__main__":
    main()
