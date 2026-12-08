"""
Official Gmail REST API (gmail.readonly) Full-Email Hydration Client for CIPHER.
Allows pre-open scanning of the FULL email body, real headers (From, Reply-To),
HTML structure, and all <a href> URLs WITHOUT marking unread emails as read.

Uses Python standard library only (zero extra dependencies) and works across
Chrome, Brave, Edge, and any browser via a local OAuth2 loopback callback.
"""

import base64
import email.utils
import http.server
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("cipher.gmail")
if not logger.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("[CIPHER-GMAIL] %(levelname)s: %(message)s"))
    logger.addHandler(_h)
    logger.setLevel(logging.INFO)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CREDENTIALS_FILE = os.path.join(BASE_DIR, "gmail_credentials.json")
TOKEN_FILE = os.path.join(BASE_DIR, "data", "gmail_token.json")
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"


class _HtmlBodyParser(HTMLParser):
    """Extracts plain text and <a href> links from HTML email parts."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_chunks: List[str] = []
        self.links: List[Dict[str, str]] = []
        self._skip_depth = 0
        self._current_href: Optional[str] = None
        self._current_anchor_text: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        t = tag.lower()
        if t in ("script", "style", "head"):
            self._skip_depth += 1
            return
        if t == "a":
            attr_map = dict(attrs)
            href = (attr_map.get("href") or "").strip()
            if href and not href.startswith(("mailto:", "javascript:", "tel:", "#")) and "mail.google.com/" not in href:
                self._current_href = href
                self._current_anchor_text = []

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t in ("script", "style", "head") and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if t == "a" and self._current_href:
            anchor = " ".join("".join(self._current_anchor_text).split()).strip()
            self.links.append({"href": self._current_href, "text": anchor or self._current_href})
            self._current_href = None
            self._current_anchor_text = []
        elif t in ("p", "div", "br", "tr", "li"):
            self.text_chunks.append("\n")

    def handle_data(self, data: str):
        if self._skip_depth > 0:
            return
        if data:
            self.text_chunks.append(data)
            if self._current_href is not None:
                self._current_anchor_text.append(data)


def _decode_b64url(data: str) -> str:
    if not data:
        return ""
    padded = data + "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_gmail_message(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Converts a Gmail API `messages.get(format='full')` response into the exact
    email payload schema consumed by CIPHER's sanitizer, feature_extractor, and detector.
    """
    payload = msg.get("payload", {}) or {}
    headers_raw = payload.get("headers", []) or []
    headers = {h.get("name", "").lower(): h.get("value", "") for h in headers_raw if isinstance(h, dict)}

    from_name, from_addr = email.utils.parseaddr(headers.get("from", ""))
    _, reply_addr = email.utils.parseaddr(headers.get("reply-to", ""))
    subject = (headers.get("subject") or "").strip()

    plain_parts: List[str] = []
    html_parts: List[str] = []

    def _walk(part: Dict[str, Any]):
        mime = (part.get("mimeType") or "").lower()
        body_data = (part.get("body") or {}).get("data")
        if body_data:
            decoded = _decode_b64url(body_data)
            if mime == "text/plain":
                plain_parts.append(decoded)
            elif mime == "text/html":
                html_parts.append(decoded)
        for sub in part.get("parts") or []:
            _walk(sub)

    _walk(payload)

    html_combined = "\n".join(html_parts).strip()
    plain_combined = "\n".join(plain_parts).strip()

    extracted_links: List[Dict[str, str]] = []
    seen_hrefs = set()

    if html_combined:
        parser = _HtmlBodyParser()
        try:
            parser.feed(html_combined)
        except Exception:
            pass
        for link in parser.links:
            if link["href"] not in seen_hrefs:
                seen_hrefs.add(link["href"])
                extracted_links.append(link)
        if not plain_combined:
            plain_combined = re.sub(r"\n{3,}", "\n\n", "".join(parser.text_chunks)).strip()

    if not plain_combined:
        plain_combined = (msg.get("snippet") or "").strip()

    # Also collect bare URLs from plain text if not already extracted from HTML anchors
    for raw_url in re.findall(r'https?://[^\s<>"\'\)]+', plain_combined):
        cleaned_u = raw_url.rstrip(".,;:!?")
        if cleaned_u and cleaned_u not in seen_hrefs and "mail.google.com/" not in cleaned_u:
            seen_hrefs.add(cleaned_u)
            extracted_links.append({"href": cleaned_u, "text": cleaned_u})

    return {
        "subject": subject,
        "sender": from_addr.strip(),
        "display_name": from_name.strip() or from_addr.strip(),
        "reply_to": reply_addr.strip(),
        "body": plain_combined,
        "html": html_combined,
        "urls": extracted_links,
        "gmail_message_id": msg.get("id", ""),
        "gmail_thread_id": msg.get("threadId", ""),
    }


class GmailReadOnlyClient:
    """
    Lightweight, read-only Gmail API client with OAuth2 token persistence
    and in-memory message caching.
    """

    def __init__(self, credentials_path: str = CREDENTIALS_FILE, token_path: str = TOKEN_FILE):
        self.credentials_path = credentials_path
        self.token_path = token_path
        self._lock = threading.Lock()
        self._token: Dict[str, Any] = {}
        self._account_email: str = ""
        self._oauth_in_progress = False
        self._last_error: Optional[str] = None
        self._cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._miss_cache: Dict[str, float] = {}
        self._cache_ttl_sec = 300.0
        self._miss_ttl_sec = 180.0
        self._load_token()

    def _load_client_config(self) -> Optional[Dict[str, str]]:
        if not os.path.exists(self.credentials_path):
            return None
        try:
            with open(self.credentials_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            cfg = raw.get("installed") or raw.get("web") or raw
            if cfg.get("client_id") and cfg.get("client_secret"):
                return {
                    "client_id": cfg["client_id"],
                    "client_secret": cfg["client_secret"],
                    "token_uri": cfg.get("token_uri", TOKEN_URL),
                }
        except Exception as e:
            self._last_error = f"Invalid gmail_credentials.json: {e}"
        return None

    def _load_token(self):
        if not os.path.exists(self.token_path):
            return
        try:
            with open(self.token_path, "r", encoding="utf-8") as f:
                self._token = json.load(f) or {}
            self._account_email = self._token.get("account_email", "")
        except Exception:
            self._token = {}

    def _save_token(self):
        os.makedirs(os.path.dirname(self.token_path), exist_ok=True)
        with open(self.token_path, "w", encoding="utf-8") as f:
            json.dump(self._token, f, indent=2)

    def has_credentials(self) -> bool:
        return self._load_client_config() is not None

    def is_connected(self) -> bool:
        return bool(self._token.get("access_token") or self._token.get("refresh_token"))

    def get_status(self) -> Dict[str, Any]:
        has_creds = self.has_credentials()
        connected = self.is_connected()
        return {
            "connected": connected,
            "has_credentials": has_creds,
            "account_email": self._account_email,
            "oauth_in_progress": self._oauth_in_progress,
            "last_error": self._last_error,
            "credentials_path": self.credentials_path,
            "setup_hint": (
                None if connected else (
                    "Click 'Connect Gmail' to authorize read-only full pre-scan."
                    if has_creds
                    else "Place your Google Cloud Desktop OAuth JSON at backend/gmail_credentials.json, then click 'Connect Gmail'."
                )
            ),
        }

    def disconnect(self):
        with self._lock:
            self._token = {}
            self._account_email = ""
            self._cache.clear()
            self._miss_cache.clear()
            if os.path.exists(self.token_path):
                try:
                    os.remove(self.token_path)
                except Exception:
                    pass

    def _get_valid_access_token(self) -> Optional[str]:
        with self._lock:
            access_token = self._token.get("access_token")
            expires_at = float(self._token.get("expires_at", 0))
            if access_token and time.time() < (expires_at - 60):
                return access_token

            refresh_token = self._token.get("refresh_token")
            cfg = self._load_client_config()
            if not refresh_token or not cfg:
                return access_token  # Return whatever we have if refresh isn't possible

            form = urllib.parse.urlencode({
                "client_id": cfg["client_id"],
                "client_secret": cfg["client_secret"],
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            }).encode("utf-8")
            req = urllib.request.Request(
                cfg["token_uri"],
                data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=8) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                self._token["access_token"] = data["access_token"]
                self._token["expires_at"] = time.time() + float(data.get("expires_in", 3600))
                self._save_token()
                self._last_error = None
                return self._token["access_token"]
            except Exception as e:
                self._last_error = f"Token refresh failed: {e}"
                logger.warning(self._last_error)
                return None

    def _api_get(self, path: str, params: Optional[Dict[str, str]] = None, timeout: float = 4.0) -> Optional[Dict[str, Any]]:
        token = self._get_valid_access_token()
        if not token:
            return None
        url = f"{GMAIL_API_BASE}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {token}"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self._last_error = "Gmail OAuth token expired or revoked. Please reconnect."
            else:
                self._last_error = f"Gmail API HTTP {e.code}"
            logger.warning("Gmail API GET %s failed: %s", path, self._last_error)
            return None
        except Exception as e:
            self._last_error = f"Gmail API error: {e}"
            return None

    def start_oauth_flow(self) -> Dict[str, Any]:
        """
        Starts an official Google OAuth2 desktop loopback authorization flow in a background thread.
        Opens the user's default browser to Google's consent screen (gmail.readonly).
        """
        cfg = self._load_client_config()
        if not cfg:
            return {
                "started": False,
                "error": f"Missing OAuth credentials file at {self.credentials_path}. Download a Desktop App OAuth JSON from Google Cloud Console and save it there.",
            }
        if self._oauth_in_progress:
            return {"started": True, "message": "Authorization window already open in your browser."}

        state = secrets.token_urlsafe(24)
        client_ref = self

        class _CallbackHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if qs.get("state", [""])[0] != state:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b"Invalid OAuth state.")
                    return
                if "error" in qs:
                    client_ref._last_error = f"OAuth denied: {qs['error'][0]}"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<h3>CIPHER Gmail authorization cancelled. You may close this tab.</h3>")
                    return
                code = qs.get("code", [""])[0]
                if code:
                    self.server.auth_code = code  # type: ignore[attr-defined]
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(
                        b"<html><body style='font-family:sans-serif;background:#071224;color:#f8fafc;padding:40px;'>"
                        b"<h2 style='color:#00f5a0;'>CIPHER Connected to Gmail (Read-Only)</h2>"
                        b"<p>Full-body unread pre-scanning is now active. You can close this tab and refresh Gmail.</p>"
                        b"</body></html>"
                    )

            def log_message(self, format, *args):
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _CallbackHandler)
        port = server.server_address[1]
        redirect_uri = f"http://127.0.0.1:{port}/callback"
        server.timeout = 180
        server.auth_code = None  # type: ignore[attr-defined]

        auth_params = urllib.parse.urlencode({
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": GMAIL_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        })
        consent_url = f"{AUTH_URL}?{auth_params}"
        self._oauth_in_progress = True
        self._last_error = None

        def _worker():
            try:
                webbrowser.open(consent_url)
                server.handle_request()
                code = getattr(server, "auth_code", None)
                if not code:
                    if not self._last_error:
                        self._last_error = "OAuth timed out before authorization completed."
                    return
                form = urllib.parse.urlencode({
                    "code": code,
                    "client_id": cfg["client_id"],
                    "client_secret": cfg["client_secret"],
                    "redirect_uri": redirect_uri,
                    "grant_type": "authorization_code",
                }).encode("utf-8")
                req = urllib.request.Request(
                    cfg["token_uri"],
                    data=form,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    token_data = json.loads(resp.read().decode("utf-8"))

                with self._lock:
                    self._token = {
                        "access_token": token_data.get("access_token", ""),
                        "refresh_token": token_data.get("refresh_token", self._token.get("refresh_token", "")),
                        "expires_at": time.time() + float(token_data.get("expires_in", 3600)),
                    }
                    self._save_token()

                profile = self._api_get("/profile")
                if profile and profile.get("emailAddress"):
                    with self._lock:
                        self._account_email = profile["emailAddress"]
                        self._token["account_email"] = self._account_email
                        self._save_token()
                logger.info("Connected Gmail read-only API for %s", self._account_email or "user")
            except Exception as e:
                self._last_error = f"OAuth exchange failed: {e}"
                logger.warning(self._last_error)
            finally:
                try:
                    server.server_close()
                except Exception:
                    pass
                self._oauth_in_progress = False

        threading.Thread(target=_worker, daemon=True).start()
        return {"started": True, "auth_url": consent_url}

    def fetch_full_email(
        self,
        message_id: str = "",
        thread_id: str = "",
        sender: str = "",
        subject: str = "",
        active_account: str = "",
        is_preview: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """
        Fetches the full unread/read email from the official Gmail API without altering UNREAD state.
        Tries direct message ID -> thread ID -> (from + subject) search.
        Automatically skips if the browser's active Gmail account differs from the connected OAuth account.
        """
        if not self.is_connected():
            return None

        # If the user switched Gmail accounts in the browser, do not query the previous account's API
        if active_account and self._account_email:
            if active_account.strip().lower() != self._account_email.strip().lower():
                return None

        cache_key = message_id or thread_id or f"{sender.strip().lower()}::{subject.strip().lower()}"
        now = time.time()
        if cache_key:
            cached = self._cache.get(cache_key)
            if cached and (now - cached[0]) < self._cache_ttl_sec:
                return cached[1]
            miss_ts = self._miss_cache.get(cache_key)
            if miss_ts and (now - miss_ts) < self._miss_ttl_sec:
                return None

        msg_data: Optional[Dict[str, Any]] = None
        req_timeout = 1.8 if is_preview else 3.0

        # 1. Direct message lookup (only if it looks like a Gmail hex ID)
        if message_id and re.fullmatch(r"[0-9a-fA-F]{10,24}", message_id):
            msg_data = self._api_get(f"/messages/{message_id}", {"format": "full"}, timeout=req_timeout)

        # 2. Direct thread lookup -> inspect latest message in thread
        if not msg_data and thread_id and re.fullmatch(r"[0-9a-fA-F]{10,24}", thread_id):
            thread_data = self._api_get(f"/threads/{thread_id}", {"format": "full"}, timeout=req_timeout)
            if thread_data and thread_data.get("messages"):
                msg_data = thread_data["messages"][-1]

        # 3. Search fallback by sender + exact subject (only when no hex ID was available)
        if not msg_data and not message_id and not thread_id and (subject or sender):
            q_parts = []
            if sender and "@" in sender:
                q_parts.append(f"from:{sender.strip()}")
            if subject:
                clean_s = subject.replace('"', "").strip()[:80]
                if clean_s:
                    q_parts.append(f'subject:"{clean_s}"')
            if q_parts:
                search_res = self._api_get("/messages", {"q": " ".join(q_parts), "maxResults": "1"}, timeout=req_timeout)
                msgs = (search_res or {}).get("messages") or []
                if msgs and msgs[0].get("id"):
                    msg_data = self._api_get(f"/messages/{msgs[0]['id']}", {"format": "full"}, timeout=req_timeout)

        if not msg_data:
            if cache_key:
                if len(self._miss_cache) > 400:
                    self._miss_cache.clear()
                self._miss_cache[cache_key] = now
            return None

        parsed = parse_gmail_message(msg_data)
        if cache_key:
            if len(self._cache) > 200:
                oldest_k = next(iter(self._cache))
                self._cache.pop(oldest_k, None)
            self._cache[cache_key] = (now, parsed)
        return parsed


if __name__ == "__main__":
    client = GmailReadOnlyClient()
    status = client.get_status()
    print("Gmail API Status:", json.dumps(status, indent=2))
    if not status["connected"] and status["has_credentials"]:
        print("Launching Google OAuth2 authorization in browser...")
        res = client.start_oauth_flow()
        print(res)
        while client._oauth_in_progress:
            time.sleep(0.5)
        print("Final Status:", json.dumps(client.get_status(), indent=2))
