"""Streamlink plugin for Stripchat — **self-contained** (no Node).

Everything needed is embedded in this file: the Mouflon v2 decoder (it used to
live in `mouflon_py.py`), the CDN HTTP adapter, the fresh-playlist warm-up and
the manifest rewriting. Neither `mouflon_py.py`, Node nor the player bundle
are needed. (The old Node fallback that decrypted with the real player was
removed; see "Fallback Node" in the README if it has to come back.)

Mouflon v2 scheme (`PSCH=v2`) of the MMP player:

- The master (`edge-hls.doppiocdn.<tld>/hls/<id>/master/<id>_auto.m3u8`) is
  requested without a key and publishes the rotating pool in
  `#EXT-X-MOUFLON:PSCH:v2:<pkey>`. The variants it lists without a key come with
  `playlistType=standard` and without `psch/pkey`; requesting them like that
  makes the CDN serve the ad (`cpa/v2/...`). That's why the pool is read and the
  master is requested again with
  `?playlistType=lowLatency&psch=v2&pkey=<key>` to get the signed variants. The
  decryption key (`NTK9aqcLmNFMWrpQ`) always goes first.
- Each variant publishes the real parts in `#EXT-X-MOUFLON:URI:` or in
  `#EXT-X-PART`, with the encrypted segment name:
  `<id>_<msn>_<token>_<ts>_partN.mp4`. The real name is obtained by decrypting
  the token (`base64(reversed) XOR keystream`) and the init (`#EXT-X-MAP`) is
  literal.
- The keystream depends on the `pkey` used to sign the request:
  `keystream = SHA-256(secret)`, where `secret` comes from a `pkey -> secret`
  table hidden (obfuscated) in the player; the CDN encrypts with it and the
  player only decrypts the keys present in that table. MMP v2.15.0 (the
  current one) only has `NTK9aqcLmNFMWrpQ -> tOcYOap4Ty1l9Jzb`, so that key is
  always in the pool and this plugin signs with it (`PSCH_SECRETS`).
- This plugin rewrites each manifest as a classic playlist of 0.5 s parts and
  adds `_HLS_msn/_HLS_part` to always request the block after the last one seen
  (a fresh URL each time, so the CDN can't answer from cache); the CDN holds
  that request until the block starts, which is what paces the reloads. The
  newest blocks are held back so streamlink only downloads files that already
  exist. The one-time "warm-up" at startup only re-fetches the current playlist
  through a unique URL (cache bypass); it does not jump past the live edge.
- Transport: plain HTTP/1.1 through `requests` (a Streamlink dependency).
  HTTP/2 was removed on purpose: it was more failure-prone in this setup and
  the CDN serves playlists and parts over HTTP/1.1 too, so only the low latency
  of LL-HLS is given up. Nothing outside Streamlink's own dependencies is
  required (no `h2`/`hpack`/`hyperframe`, no `httpx`).

File layout:

- PART 1 -- the plugin (this is the code to read and edit).
- PART 2 -- removed: it used to hold vendored `hyperframe`/`hpack`/`h2` for the
  built-in HTTP/2 client. Regenerate it from git history if it is ever needed.
"""

from __future__ import annotations

# ===========================================================================
# PART 1 -- STRIPCHAT PLUGIN
# ===========================================================================

import base64
import hashlib
import json
import logging
import os
import re

import requests
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from requests.adapters import HTTPAdapter

from streamlink.plugin import Plugin, pluginmatcher
from streamlink.plugin.api import validate
from streamlink.stream.hls import HLSStream


log = logging.getLogger(__name__)

# Chrome stable for Windows at the time of writing (160.0.8195.19, 2026-12-09).
# Windows is announced on purpose, also on the Linux server: it is the
# fingerprint of most real viewers, the UA and `sec-ch-ua*` must agree on it and
# the CDN doesn't see the OS of a plain HTTP/1.1 client anyway.
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36")

# Client Hints of that same Chrome/160 on Windows. The GREASE brand, its
# version and its position in the list are fixed per major version (Chromium's
# `GetGreasedUserAgentBrandVersion`), so all three must be bumped together with
# `UA`: brand = "Not" + ")A;Brand"[seed % 11 ...], version = ("8","99","24")
# [160 % 3], order = permutation[160 % 6] -> Chromium, Google Chrome, GREASE.
CH_HEADERS = {
    "sec-ch-ua": '"Chromium";v="160", "Google Chrome";v="160", "Not)A;Brand";v="99"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
}
LANG = "es-ES,es;q=0.9,en;q=0.8"   # the site answers in Spanish (it redirects `www.` to `es.`)

# What Chrome sends for a top-level navigation (room page) and for an XHR
# (API), and what it sends for a cross-site fetch of a CDN playlist/segment.
# `Accept-Encoding` is left to urllib3 (`gzip,deflate,br`): it only advertises
# the codings this Python can decode (no `zstandard` here, so no `zstd`).
_NAV_HEADERS = {
    "Accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
               "image/avif,image/webp,image/apng,*/*;q=0.8,"
               "application/signed-exchange;v=b3;q=0.7"),
    "Accept-Language": LANG,
    "Upgrade-Insecure-Requests": "1",
    "sec-fetch-dest": "document",
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "none",
    "sec-fetch-user": "?1",
    "Priority": "u=0, i",
    **CH_HEADERS,
}
_XHR_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": LANG,
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "same-origin",
    "Priority": "u=1, i",
    **CH_HEADERS,
}
_CDN_HEADERS = {
    "Accept": "*/*",
    "Accept-Language": LANG,
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "cross-site",
    "Priority": "u=1, i",
    **CH_HEADERS,
}

DEFAULT_PKEY = "B0p93vi8Uj6AYyZb"   # hardcoded in the MMP player; last resort
PKEY_DECODE = "NTK9aqcLmNFMWrpQ"    # pool key with which the player derives correctly
MOUFLON_PREFIX = "#EXT-X-MOUFLON:"
HOST_PREFIXES = tuple(
    f"https://{kind}.doppiocdn{tld}/"
    for kind in ("edge-hls", "media-hls")
    for tld in (".com", ".org", ".net", ".media", ".live", ".dev", "1.com")
)

# ---------------------------------------------------------------------------
# Supported sites. Stripchat is served from several domains that share the
# same API, the same room pages and the same CDN (`*.doppiocdn.*`): the site
# itself (`stripchat.com`) and its mirrors (`topcams.tv`, `superchat.live`,
# `strip.chat`, `girls.chat`). Every subdomain is accepted (`www.`, `es.`, and
# any depth such as `a.b.stripchat.com`) and normalized internally to the
# canonical `www.<domain>` host:
#
# - The site 301-redirects `www.<domain>/<path>` to `stripchat.com` and then
#   302-redirects to `es.<domain>` (the language subdomain of the
#   `Accept-Language` header). The API answers on both `www.` and the apex.
#   `www.` is kept as the canonical name on purpose (it is the one that
#   always exists for every supported domain); the redirects cost one hop and
#   change nothing (verified: page, `/api/front/users/user-ids/<user>` and
#   `/api/front/v2/models/<id>/cam` return the same payload on every domain).
# - The mirrors serve their own API, so their own host is used for it.
# ---------------------------------------------------------------------------
SITE_DOMAIN = "www.stripchat.com"
MIRROR_DOMAINS = ("topcams.tv", "superchat.live", "strip.chat", "girls.chat")
SUPPORTED_DOMAINS = ("stripchat.com",) + MIRROR_DOMAINS
# Room routes: `/<user>` and `/model/<user>` (which redirects to
# `/<user>/profile`). `/profile/<user>` does not exist (404) and the other
# site sections are not rooms, so they are excluded from the matcher.
_RESERVED_PATHS = (
    "profile", "model", "api", "login", "register", "signup", "models", "tags",
    "search", "blog", "support", "terms", "privacy", "about", "dmca", "pricing",
)
# Wildcard host: any number of leading labels before the base domain, so
# `stripchat.com`, `www.stripchat.com`, `es.stripchat.com`, `m.stripchat.com`,
# `de.topcams.tv` and multi-level hosts such as `a.b.stripchat.com` or
# `a.b.c.girls.chat` all match. The matcher does not require the host to
# resolve: Streamlink never connects to it, `Stripchat.site` maps it to the
# canonical `https://www.<domain>` (and `_domain_of` returns `None` for any
# other host, so foreign domains are not accepted).
_SITE_RE = r"(?:[a-z0-9-]+\.)*(?:" + "|".join(
    re.escape(d) for d in SUPPORTED_DOMAINS) + r")"


def _domain_of(host):
    """Supported base domain of `host` (`es.topcams.tv` -> `topcams.tv`), or `None`."""
    host = (host or "").lower().split(":", 1)[0]
    for domain in SUPPORTED_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return domain
    return None

# ===========================================================================
# Embedded Mouflon v2 decoder (formerly `mouflon_py.py`)
#
#   keystream = SHA-256(PSCH_SECRETS[pkey])
#   real_name = base64(reversed token) XOR keystream
#
# The token is reversed inside the segment URI. `pkey` is the key the request
# is signed with (it is also echoed in the variant's `#EXT-X-MOUFLON:PSCH`
# tag). The player keeps the `pkey -> secret` table as an obfuscated
# "pkey:secret;pkey:secret" string that it splits at runtime; it was read out
# by running the player under Node and watching its SHA-256 input
# (`tools/player/secret_probe.js`). The init (`EXT-X-MAP`) is NOT encrypted.
# ===========================================================================

# pkey -> secret, as in the MMP player's table (v2.15.0 has only this entry).
# If Stripchat ships a player with new keys, add the pairs here (run
# `node tools/player/secret_probe.js <variant.m3u8>` on the new player).
PSCH_SECRETS = {
    PKEY_DECODE: "tOcYOap4Ty1l9Jzb",
}


def keystream_for(pkey):
    """Keystream for a signing key, or `None` if its secret is unknown."""
    secret = PSCH_SECRETS.get(pkey)
    return hashlib.sha256(secret.encode()).digest() if secret else None


# known keystreams per signing key (the first one is the default)
KEYSTREAMS = {pkey: keystream_for(pkey) for pkey in PSCH_SECRETS}

KS_DEFAULT = KEYSTREAMS[PKEY_DECODE]

# token = 22 base64 chars before _<ts>[_partN].mp4; the URI may end the line
# (`#EXT-X-MOUFLON:URI:`) or be quoted inside an attribute list (`URI="..."`)
_TOKEN_RE = re.compile(r"_(\d+)_([A-Za-z0-9+/]{15,26})_(\d+)((?:_part\d+)?\.mp4)(?=[?#\",\s]|$)", re.MULTILINE)
_PSCH_TAG_RE = re.compile(r"#EXT-X-MOUFLON:PSCH:[^:\s]+:([A-Za-z0-9]+)")
_PLAUSIBLE_RE = re.compile(r"^[A-Za-z0-9]{15,17}$")

# optional manual keystream override: {"ks": "<32 hex chars>"} next to the plugin
KEYS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ks.json")


def _b64(s):
    return base64.b64decode(s + "=" * ((4 - len(s) % 4) % 4))


def _xor(data, ks):
    return bytes(b ^ ks[i % len(ks)] for i, b in enumerate(data))


def decode_token(tok, ks=KS_DEFAULT):
    """Decrypts the token (reversed + base64 + XOR). `None` if it doesn't fit."""
    raw = _b64(tok[::-1])
    if not raw:
        return None
    return _xor(raw, ks).decode("latin-1")


def decode_uri(uri, ks=KS_DEFAULT):
    """Rewrites the URI with the real name (if the token fits)."""
    m = _TOKEN_RE.search(uri)
    if not m:
        return uri
    real = decode_token(m.group(2), ks)
    if not real or not _PLAUSIBLE_RE.match(real):
        return uri
    return f"{uri[:m.start(2)]}{real}{uri[m.end(2):]}"


def looks_decoded(text, ks=KS_DEFAULT):
    """True if ALL tokens in the manifest decrypt to something plausible."""
    tokens = [m.group(2) for m in _TOKEN_RE.finditer(text)]
    if not tokens:
        return False
    for t in tokens:
        r = decode_token(t, ks)
        if not (r and _PLAUSIBLE_RE.match(r)):
            return False
    return True


def load_cache():
    """Manual keystream override (`ks.json` next to the plugin). `None` if absent."""
    try:
        with open(KEYS_PATH, encoding="utf-8") as fh:
            return bytes.fromhex(json.load(fh)["ks"])
    except Exception:  # noqa: BLE001
        return None


def current_keystream(text):
    """Keystream that decrypts `text`, chosen like the player does.

    `ks.json` override → keystream of the key in the manifest's PSCH tag →
    any other known keystream. If none fits, it returns the default keystream
    and `decode_manifest` serves the manifest as is.
    """
    cache = load_cache()
    if cache and looks_decoded(text, cache):
        return cache
    m = _PSCH_TAG_RE.search(text)
    tagged = keystream_for(m.group(1)) if m else None
    if tagged and looks_decoded(text, tagged):
        return tagged
    for ks in KEYSTREAMS.values():
        if looks_decoded(text, ks):
            return ks
    # NOTE -- there is no Node fallback any more: the keystream derivation is
    # known (SHA-256 of the key's secret), so a key we can't decrypt only means
    # its secret is missing from `PSCH_SECRETS`. Get it from the current player
    # with `node tools/player/secret_probe.js <variant.m3u8>` (research tool,
    # not needed at runtime). See "Fallback Node" in README.md.
    log.warning("unknown keystream (pkey %s): serving the manifest without decrypting",
                m.group(1) if m else "?")
    return KS_DEFAULT


def decode_manifest(text, ks=None):
    """Decrypts all URIs (`MOUFLON:URI` and `EXT-X-PART`) in the manifest.

    If no known keystream fits, returns the manifest as is.
    """
    ks = ks or current_keystream(text)
    if not looks_decoded(text, ks):
        return text
    output = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#EXT-X-MOUFLON:URI:"):
            s = "#EXT-X-MOUFLON:URI:" + decode_uri(s[len("#EXT-X-MOUFLON:URI:"):].strip(), ks)
        elif s.startswith("#EXT-X-PART:"):
            m = re.search(r'URI="([^"]+)"', s)
            if m:
                s = s[: m.start(1)] + decode_uri(m.group(1), ks) + s[m.end(1):]
        # EXT-X-MAP (init) is left literal on purpose
        output.append(s)
    return "\n".join(output) + "\n"


# ===========================================================================
# CDN adapter + plugin
# ===========================================================================

_UA_HDR = {"Referer": f"https://{SITE_DOMAIN}/", "User-Agent": UA, **CH_HEADERS}


class _CdnClient:
    """HTTP/1.1 with `requests` (always available: it's a Streamlink dependency).

    It is a separate session on purpose: `session.http` has this plugin's
    adapter mounted on the doppiocdn hosts, so using it here would recurse
    into the adapter, and its default headers include things the CDN rejects.
    """

    def __init__(self, verify=True):
        self._s = requests.Session()
        self._s.verify = verify
        self._s.headers.update(_UA_HDR)

    def get(self, url, headers=None, timeout=20.0):
        return self._s.get(url, headers=headers, timeout=timeout)


# ---------------------------------------------------------------------------
# HTTP/2 client removed on purpose: doppiocdn traffic goes through
# `_CdnClient` (plain HTTP/1.1 with `requests`). The CDN serves playlists and
# parts over HTTP/1.1 as well; only the LL-HLS low latency is given up.
# ---------------------------------------------------------------------------

_STATE_RE = re.compile(r"window\.__PRELOADED_STATE__\s*=\s*")
_STATUS_TEXT = {
    "public": "broadcasting publicly but the cam isn't available",
    "private": "in a private show",
    "virtualPrivate": "in a private show",
    "p2p": "in a private show",
    "groupShow": "in a group show",
    "idle": "online but not broadcasting",
    "off": "offline",
}


def _describe_status(status):
    return _STATUS_TEXT.get(status, f"not public (status: {status})")


_MAX_PARTS = 12        # parts (0.5 s each) listed in each rewritten playlist
_PART_RE = re.compile(r"_(\d+)_[^_/]*_(\d{10})_part(\d+)\.mp4$")

_cam_schema = validate.Schema(
    {
        # `cam` is a dict while the room is live and an empty list when it isn't
        "cam": validate.any(
            validate.Schema({"isCamAvailable": validate.any(bool, None)}),
            list,
        ),
        "user": validate.Schema({
            "user": validate.Schema({
                "status": str,
                "isLive": validate.any(bool, None),
            }),
        }),
    }
)


class _MouflonAdapter(HTTPAdapter):
    """Adapter for all doppiocdn traffic.

    - Adds `psch/pkey` to `.m3u8` requests that lack them.
    - Referer/Origin/User-Agent like the browser.
    - Blocking-reload: adds `_HLS_msn/_HLS_part` of the next part seen.
    - Rewrites the manifest as a classic playlist of parts (see plugin).
    """

    def __init__(self, plugin, psch, pkey):
        super().__init__()
        self._plugin = plugin
        self._psch = psch
        self._pkey = pkey
        self._block = None          # (msn, part) of the next expected part
        self._seq_state = {}        # per variant path: part numbering (see `_number_parts`)
        self._refused = False       # playlist refused (403/404) and already reported
        verify = True
        try:
            verify = plugin.session.options.get("http-ssl-verify")
        except Exception:  # noqa: BLE001
            pass
        self._http = _CdnClient(verify)

    def _fetch(self, url, headers):
        return self._http.get(url, headers=headers)

    def _explain_refusal(self, code):
        """The CDN refused the playlist: say why (once per streak of refusals).

        The usual cause is the room leaving public mode (private/group show,
        offline) after the stream was opened; Streamlink then stops the
        stream. With `--retry-streams <s>` Streamlink keeps checking until the
        room is public again (the plugin only offers streams while it is).
        """
        if self._refused:
            return
        self._refused = True
        username = self._plugin.match["username"]
        try:
            state = self._plugin.room_state(username)
        except Exception:  # noqa: BLE001
            state = None
        if state and not state["online"]:
            log.info("Playlist refused (HTTP %s): %s is now %s; the stream will stop",
                     code, username, _describe_status(state["status"]))
        else:
            log.warning("Playlist refused (HTTP %s) although %s looks public; "
                        "the CDN rejected the request", code, username)

    def send(self, request, **kwargs):
        url = request.url
        if "doppiocdn." not in url:
            return super().send(request, **kwargs)

        final = url
        if ".m3u8" in url:
            if "psch=" not in url and self._psch and self._pkey:
                sep = "&" if "?" in url else "?"
                final = f"{url}{sep}psch={self._psch}&pkey={self._pkey}"
            if self._block and "_HLS_msn" not in url:
                msn, part = self._block
                sep = "&" if "?" in final else "?"
                final = f"{final}{sep}_HLS_msn={msn}&_HLS_part={part}"

        # Minimal headers (streamlink's include things the CDN rejects). The
        # Referer/Origin are the canonical page of the room (whatever the
        # domain the user opened, `es.`/apex/mirror are normalized), which is
        # what the browser sends; the CDN accepts any of the supported
        # domains (verified: the master answers the same with each one).
        headers = {
            "Referer": f"{self._plugin.site}/{self._plugin.match['username']}",
            "Origin": self._plugin.site,
            "User-Agent": UA,
            **_CDN_HEADERS,
        }

        try:
            resp = self._fetch(final, headers)
        except Exception as err:  # noqa: BLE001
            raise IOError(f"doppiocdn: {err}") from err

        body = resp.content
        text = body.decode("utf-8", "replace")
        if ".m3u8" in url:
            if resp.status_code in (403, 404, 410):
                self._explain_refusal(resp.status_code)
            elif resp.status_code == 200:
                self._refused = False
        if ".m3u8" in url and "#EXT-X-MOUFLON" in text:
            if self._block is None and os.environ.get("STRIPCHAT_WARMUP", "1") != "0":
                # First manifest of the variant. The plain URL is cached by the
                # CDN (`Cache-Control: public, max-age=2`), so ask again for the
                # newest msn *already listed*: that URL is unique, so it bypasses
                # the cache and returns a fresh copy at once.
                #
                # It used to ask for `max(msns) + 1` to "block" until the next
                # block existed. The CDN does not hold that request: it answers
                # 404 in ~50 ms until the block is published (only the last ~1 s
                # before publication does it wait and answer 200), so roughly a
                # third of the starts logged "warm-up returned no manifest
                # (404)". It bought nothing: `rewrite_m3u8` holds back the two
                # newest blocks, so a 2 s fresher window changes neither the
                # playlist length nor the output (see README "Warm-up").
                msns = [int(n) for n in re.findall(r"_(\d+)_[A-Za-z0-9+/]{15,26}_\d{10}(?:_part\d+)?\.mp4", text)]
                if msns:
                    sep = "&" if "?" in final else "?"
                    try:
                        warm = self._fetch(f"{final}{sep}_HLS_msn={max(msns)}&_HLS_part=0", headers)
                        if warm.status_code == 200 and "#EXT-X-MOUFLON" in warm.text:
                            body = warm.content
                            text = warm.text
                        else:
                            log.debug("fresh playlist fetch returned %s; using the original", warm.status_code)
                    except Exception as err:  # noqa: BLE001
                        log.debug("fresh playlist fetch failed: %s", err)
            body = self._plugin.rewrite_m3u8(text, self, url).encode("utf-8")

        response = requests.Response()
        response.status_code = resp.status_code
        response.url = url
        response.request = request
        response.reason = getattr(resp, "reason", None) or getattr(resp, "reason_phrase", None) or ""
        response.encoding = "utf-8"
        response._content = body
        response._content_consumed = True   # body already in memory (also for stream=True)
        for k, v in resp.headers.items():
            response.headers[k] = v
        response.headers["Content-Length"] = str(len(body))
        return response


@pluginmatcher(re.compile(
    rf"https?://{_SITE_RE}/(?:model/)?"
    rf"(?!(?:{'|'.join(_RESERVED_PATHS)})(?:[/?#]|$))"
    rf"(?P<username>[a-zA-Z0-9_-]+)",
    re.IGNORECASE,
))
class Stripchat(Plugin):

    @property
    def site(self):
        """Canonical origin of the domain in the URL (`https://www.<domain>`).

        `es.` (the language subdomain the site redirects to), the bare apex and
        any other subdomain are normalized to `www.`; a mirror keeps its own
        domain, since its API answers there too.
        """
        domain = _domain_of(urlsplit(self.url).netloc) or _domain_of(SITE_DOMAIN)
        return f"https://www.{domain}"

    def rewrite_m3u8(self, text, adapter=None, base=None):
        """Decrypts the names and converts the LL-HLS manifest into a playlist of parts.

        - Decrypts each token (`decode_uri`) before reading it.
        - Keeps EXTM3U / MEDIA-SEQUENCE / MAP (init).
        - Collects the part URIs from `MOUFLON:URI:` (dialect A) and from
          `#EXT-X-PART` (dialect B), in order and without duplicates, making them
          absolute against `base` (some come relative).
        - Each part is emitted as a 0.5 s segment (parts are the only files
          guaranteed to exist; full segments sometimes return 404).
        - Lists every part of the complete blocks outside the propagation
          margin (contiguous, up to `_MAX_PARTS`).
        - Numbers the parts in order of appearance (the number of parts per
          block varies: 4 at 0.5 s, 5 at ~0.53 s...), keeping the numbering
          across reloads in the adapter.
        - Points the adapter's blocking-reload at the next block.
        """
        text = decode_manifest(text)
        media_seq = None
        init_line = None
        parts = []          # [((msn, part), url)]
        seen = set()

        def add(u):
            if base:
                u = urljoin(base, u)
            m = _PART_RE.search(u)
            if not m or u in seen:
                return
            seen.add(u)
            msn, part = int(m.group(1)), int(m.group(3))
            parts.append(((msn, part), u))
            return (msn, part)

        for line in text.splitlines():
            s = line.strip()
            if s.startswith("#EXT-X-MEDIA-SEQUENCE:"):
                media_seq = s.split(":", 1)[1]
            elif s.startswith("#EXT-X-MAP:"):
                init_line = s
            elif s.startswith(MOUFLON_PREFIX):
                tag = s[len(MOUFLON_PREFIX):]
                if tag.startswith("URI:"):
                    add(tag[4:].strip())
            elif s.startswith("#EXT-X-PART:"):
                m = re.search(r'URI="([^"]+)"', s)
                if m:
                    add(m.group(1))

        if not parts:
            return text    # no parts: return the manifest as is

        parts.sort(key=lambda p: p[0])
        # The block in progress and the one before it are left out: their parts
        # may still be propagating through the CDN and requesting them right
        # away gives 404. Everything older that is still in the window is
        # listed (not just the last block), so consecutive playlists overlap
        # and Streamlink never has to skip segments when a reload is late.
        last_block = parts[-1][0][0]
        complete = [p for p in parts if p[0][0] < last_block - 1] or parts
        # Streamlink numbers segments as MEDIA-SEQUENCE + position, so the list
        # must be contiguous: keep the unbroken run that ends with the newest
        # (the next part is `part + 1` in the same block, or part 0 of the
        # next block).
        run = [complete[-1]]
        for p in reversed(complete[:-1]):
            (msn, part), (nmsn, npart) = p[0], run[0][0]
            if not ((msn == nmsn and part == npart - 1) or (msn == nmsn - 1 and npart == 0)):
                break
            run.insert(0, p)
        parts = run[-_MAX_PARTS:]
        parts, first = Stripchat._number_parts(parts, adapter, base)

        out = ["#EXTM3U", "#EXT-X-VERSION:6"]
        if media_seq is not None:
            out.append(f"#EXT-X-MEDIA-SEQUENCE:{first}")
        out.append("#EXT-X-TARGETDURATION:2")
        if init_line:
            out.append(init_line)
        for _idx, url in parts:
            out.append("#EXTINF:0.500,")
            out.append(url)
        playlist = "\n".join(out) + "\n"

        if adapter is not None:
            # Block on the first part of the NEXT block: the CDN holds the
            # request until that block starts and then returns a fresh
            # playlist. Asking for a part that already exists returns at once,
            # and the CDN keeps serving a cached copy of that same URL, so the
            # playlist would stop changing and Streamlink would give up after
            # 6 s ("No new segments in playlist").
            adapter._block = (last_block + 1, 0)
        return playlist

    @staticmethod
    def _number_parts(parts, adapter, base):
        """Stable sequence numbers for `parts` ([((msn, part), url)], sorted).

        Each new part gets the next number, so the same part keeps its number
        across reloads and consecutive parts get consecutive numbers whatever
        the number of parts per block. Returns the parts that could be numbered
        consecutively (ending with the newest) and the first number.
        """
        states = adapter._seq_state if adapter is not None else {}
        state = states.setdefault(urlsplit(base or "").path, {"map": {}, "next": None, "last": None})
        numbers = state["map"]
        for key, _url in parts:
            if key in numbers or (state["last"] is not None and key < state["last"]):
                continue    # already numbered, or older than what was numbered: leave out
            if state["next"] is None:
                state["next"] = key[0] * 8 + key[1]
            numbers[key] = state["next"]
            state["next"] += 1
            state["last"] = key
        parts = [p for p in parts if p[0] in numbers]
        if not parts:       # stale playlist older than the window: list nothing new
            return [], state["next"] or 0
        i = len(parts) - 1
        while i > 0 and numbers[parts[i - 1][0]] == numbers[parts[i][0]] - 1:
            i -= 1
        parts = parts[i:]
        for key in [k for k in numbers if k < parts[0][0]]:
            del numbers[key]    # forget parts that left the window
        return parts, numbers[parts[0][0]]

    @staticmethod
    def _sign(url, key):
        """Adds psch/pkey and forces playlistType=lowLatency (without duplicating parameters)."""
        p = urlsplit(url)
        q = [(k, v) for k, v in parse_qsl(p.query) if k not in ("playlistType", "psch", "pkey")]
        q += [("playlistType", "lowLatency"), ("psch", "v2"), ("pkey", key)]
        return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), p.fragment))

    def _parse_variants(self, master_text):
        """[(quality_name, url, is_auto)] from the signed master.

        The quality name comes from `NAME` or, if missing, from the variant's
        real `RESOLUTION` (with the frame rate when it is high, e.g.
        `1080p60`). The `_auto` rendition is flagged as `is_auto` so it is also
        exposed under the `source` alias.
        """
        variants = []
        info = None
        for line in master_text.splitlines():
            s = line.strip()
            if s.startswith("#EXT-X-STREAM-INF:"):
                info = s
            elif s and not s.startswith("#"):
                variants.append((info, s))
                info = None

        result = []
        for info, url in variants:
            name = None
            resolution = None
            fps = None
            if info:
                m = re.search(r'NAME="([^"]*)"', info)
                name = m.group(1) if m else None
                mr = re.search(r"RESOLUTION=(\d+)x(\d+)", info)
                if mr:
                    resolution = min(int(mr.group(1)), int(mr.group(2)))
                mf = re.search(r"FRAME-RATE=([\d.]+)", info)
                if mf:
                    try:
                        fps = float(mf.group(1))
                    except ValueError:
                        fps = None

            is_auto = bool(re.search(r"_[^/]*_?auto\.m3u8", url)) or "/master/" in url
            if name and re.fullmatch(r"\d+p\d*", name):
                quality = name            # the CDN already names the quality
            elif resolution:
                quality = f"{resolution}p{int(fps)}" if fps and fps > 30 else f"{resolution}p"
            elif is_auto:
                quality = "source"
            else:
                quality = name or "live"
            result.append((quality, url, is_auto))
        return result


    def room_state(self, username):
        """Room state, read like `strip_alerts.py` does.

        Returns `{"status", "online", "stream"}` (`online` = status "public"
        and the cam available and active, the same rule as strip_alerts),
        `{"status": "missing", ...}` if the user doesn't exist, or `None` if
        nothing could be read.

        1. `/api/front/users/user-ids/<username>` -> numeric id, then
           `/api/front/v2/models/<id>/cam`. (The by-username cam endpoint
           answers 418 to non-browser clients; the by-id one doesn't.)
        2. Fallback: the room page's `window.__PRELOADED_STATE__` JSON, whose
           `viewCam` holds the same fields.
        """
        hdr = {"User-Agent": UA, **_XHR_HEADERS}
        site = self.site
        try:
            res = self.session.http.get(f"{site}/api/front/users/user-ids/{username}",
                                        headers={**hdr, "Referer": f"{site}/{username}"},
                                        acceptable_status=(404,))
            if res.status_code == 404:
                return {"status": "missing", "online": False, "stream": None}
            uid = res.json().get("id")
            if isinstance(uid, int):
                res = self.session.http.get(f"{site}/api/front/v2/models/{uid}/cam",
                                            headers={**hdr, "Referer": f"{site}/"})
                data = self.session.http.json(res, schema=_cam_schema)
                cam = data["cam"] if isinstance(data["cam"], dict) else {}
                user = data["user"]["user"]
                status = user["status"]
                return {"status": status,
                        "online": status == "public" and bool(cam.get("isCamAvailable")) and bool(user["isLive"]),
                        "stream": str(uid)}
        except Exception as err:  # noqa: BLE001
            log.debug("cam API failed: %s", err)
        try:
            htm = self.session.http.get(f"{site}/{username}", headers={"User-Agent": UA, **_NAV_HEADERS}).text
            m = _STATE_RE.search(htm)
            state = json.JSONDecoder().raw_decode(htm, m.end())[0]
            base = (state.get("viewCamBase") or {}).get("model") or {}
            model = base or ((state.get("viewCam") or {}).get("model") or {})
            status = model.get("status")
            return {"status": status,
                    "online": status == "public" and bool(model.get("isLive")),
                    "stream": model.get("streamName")}
        except Exception as err:  # noqa: BLE001
            log.debug("room page state failed: %s", err)
        return None

    def _resolve_stream_id(self, username):
        """Stream id of the room, only if it is broadcasting publicly right now."""
        state = self.room_state(username)
        if state is None:
            log.error("Could not read the state of %s", username)
            return None
        if state["status"] == "missing":
            log.error("%s doesn't exist on Stripchat", username)
            return None
        if not state["online"]:
            log.info("%s is %s: nothing to record right now", username, _describe_status(state["status"]))
            return None
        if not state["stream"]:
            log.error("Could not resolve the stream id for %s", username)
        return state["stream"]

    def _mount_adapter(self, psch, pkey):
        adapter = _MouflonAdapter(self, psch, pkey)
        for prefix in HOST_PREFIXES:
            self.session.http.mount(prefix, adapter)

    def _get_streams(self):
        username = self.match["username"]
        sid = self._resolve_stream_id(username)
        if not sid:
            return

        host = "edge-hls.doppiocdn.media"
        master_url = f"https://{host}/hls/{sid}/master/{sid}_auto.m3u8"
        page_url = f"{self.site}/{username}"
        try:
            master0 = self.session.http.get(master_url,
                                            headers={"Referer": page_url, "User-Agent": UA, **_CDN_HEADERS}).text
        except Exception as err:  # noqa: BLE001
            log.error("Could not fetch the master: %s", err)
            return

        pool = re.findall(r"PSCH:v2:([A-Za-z0-9]+)", master0)
        # keys we can decrypt (secret known) go first, those in the pool before
        # the rest; keys without a secret only as a last resort
        known = sorted(PSCH_SECRETS, key=lambda k: (k not in pool, k != PKEY_DECODE))
        keys = known + [k for k in pool if k not in PSCH_SECRETS]
        if pool and not set(pool) & set(PSCH_SECRETS):
            log.warning("No key with a known secret in the pool %s: segment names may "
                        "not decrypt (update PSCH_SECRETS from the current player)", pool)
        if DEFAULT_PKEY not in keys:
            keys.append(DEFAULT_PKEY)

        streams = {}
        for key in keys[:5]:
            signed = self._sign(master_url, key)
            try:
                mtext = self.session.http.get(signed,
                                              headers={"Referer": page_url, "User-Agent": UA, **_CDN_HEADERS}).text
            except Exception as err:  # noqa: BLE001
                log.debug("Master with key %s failed: %s", key[:6], err)
                continue
            has_variants = any(l.strip() and not l.strip().startswith("#") for l in mtext.splitlines())
            if "cpa/v2" in mtext or not has_variants:
                continue  # expired key: the CDN serves the ad

            self._mount_adapter("v2", key)
            for quality, url, is_auto in self._parse_variants(mtext):
                # start_offset 0: the playlist is already trimmed to the live block
                stream = HLSStream(self.session, self._sign(url, key), start_offset=0)
                if is_auto and quality in streams:
                    streams["source"] = stream        # don't overwrite the real variant
                else:
                    streams[quality] = stream
                if is_auto and quality != "source" and "source" not in streams:
                    streams["source"] = stream        # legacy alias

            if streams:
                log.info("Pool key used: %s", key[:6])
                if key not in PSCH_SECRETS:
                    log.warning("Signed with %s, whose secret is unknown: segments will "
                                "probably 404", key[:6])
                break

        if not streams:
            log.error("No streams obtained (room private/offline?)")
            return

        for quality in sorted(streams, key=lambda n: (self.stream_weight(n), n != "source")):
            yield quality, streams[quality]


__plugin__ = Stripchat

# ===========================================================================
# PART 2 -- REMOVED: vendored `hyperframe`/`hpack`/`h2` and the HTTP/2 client.
# The plugin now uses plain HTTP/1.1 (`requests`). Recover this block from git
# history (or `tools/vendor_h2.py`) if HTTP/2 ever has to come back.
# ===========================================================================
