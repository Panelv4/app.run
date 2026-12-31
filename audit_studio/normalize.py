"""URL normalization, parsing and scope helpers.

Central place for the canonical URL representation so the crawler, dedup logic
and engines all agree on what "the same endpoint" means.
"""
from __future__ import annotations

from typing import Iterable, List, Optional
from urllib.parse import (
    urlsplit,
    urlunsplit,
    quote,
    unquote,
    parse_qsl,
    urlencode,
    urlunparse,
)

DEFAULT_PORTS = {"http": "80", "https": "443"}


def normalize_url(url: str, keep_fragment: bool = False) -> str:
    """Return a canonical, comparable URL string.

    - Lowercase scheme/host.
    - Drop the default port.
    - Remove the fragment (unless requested).
    - Drop a trailing slash on the empty path.
    - Sort query parameters for a stable representation.
    - Keep percent-encoding case-insensitive but preserve the original encoding
      of the path (only lowercase the scheme/host, not the path).
    """
    if not url:
        return ""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    hostport = parts.netloc.lower()
    # strip a default port (and keep any userinfo intact)
    userinfo = ""
    if "@" in hostport:
        userinfo, _, hostport = hostport.rpartition("@")
        userinfo += "@"
    if ":" in hostport:
        h, _, p = hostport.rpartition(":")
        if DEFAULT_PORTS.get(scheme) == p:
            hostport = h
    host = userinfo + hostport
    path = parts.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    if path == "/":
        path = "/"
    # sort query params stably
    query = ""
    if parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        pairs.sort(key=lambda kv: (kv[0], kv[1]))
        query = urlencode(pairs)
    fragment = parts.fragment if keep_fragment else ""
    return urlunsplit((scheme, host, path, query, fragment))


def origin_of(url: str) -> str:
    parts = urlsplit(normalize_url(url))
    return f"{parts.scheme}://{parts.netloc}".lower()


def split_url(url: str):
    return urlsplit(normalize_url(url))


def path_of(url: str) -> str:
    parts = urlsplit(normalize_url(url))
    return parts.path or "/"


def query_params(url: str) -> List[str]:
    parts = urlsplit(normalize_url(url))
    if not parts.query:
        return []
    return [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]


def add_param(url: str, name: str, value: str) -> str:
    """Return a new URL with a single query parameter set/replaced."""
    parts = urlsplit(normalize_url(url))
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    pairs = [(k, v) for k, v in pairs if k != name]
    pairs.append((name, value))
    pairs.sort(key=lambda kv: (kv[0], kv[1]))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(pairs), "")
    )


def is_same_origin(a: str, b: str) -> bool:
    return origin_of(a) == origin_of(b)


def in_scope(url: str, scope: Iterable[str]) -> bool:
    return origin_of(url) in set(scope)


def absolute(url: str, base: str) -> Optional[str]:
    """Resolve a possibly-relative URL against a base; return None if unsafe."""
    if not url:
        return None
    url = url.strip()
    if url.startswith("//"):
        # protocol-relative -> inherit base scheme
        base_parts = urlsplit(base)
        url = base_parts.scheme + ":" + url
    from urllib.parse import urljoin

    joined = urljoin(base, url)
    if not joined or joined.startswith(("javascript:", "data:", "vbscript:", "blob:")):
        return None
    if ":" in joined.split("//")[-1].split("/")[0] and "." not in joined.split("//")[-1].split("/")[0].split(":")[0]:
        # naive guard against a scheme with no dotted host
        if not joined.split("://")[0] in ("http", "https"):
            return None
    return normalize_url(joined)
