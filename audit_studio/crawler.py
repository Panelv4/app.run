"""Deep Endpoint Discovery Engine.

A threaded, scope-enforced crawler that discovers endpoints from HTML links,
JavaScript files, inline JavaScript, sitemaps, robots.txt, forms, query strings,
API/GraphQL references, JSON responses and well-known static configuration
files. JavaScript is never executed.
"""
from __future__ import annotations

import re
import threading
from collections import deque
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin, urlsplit

from .config import ScanConfig
from .htmlparse import (
    parse_html,
    extract_comments,
    extract_meta_refresh,
    query_params_from_url,
)
from .jsextract import extract_js_routes, extract_js_params
from .models import Endpoint, FormRecord
from .normalize import (
    normalize_url,
    origin_of,
    path_of,
    absolute,
    add_param,
)
from .sitemap import parse_sitemap, parse_robots, robots_allows
from .domdetect import analyze_dom_xss
from .state import ScanState

# Well-known same-origin configuration / discovery files to probe.
_WELL_KNOWN_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/graphql",
    "/config.json",
    "/manifest.json",
    "/crossdomain.xml",
    "/.env",
)

_CLASSIFY_KEYWORDS = {
    "api": ("api", "rest", "graphql", "json", "v1", "v2"),
    "admin": ("admin", "manage", "dashboard", "console"),
    "auth": ("login", "auth", "session", "token", "oauth", "register", "signup"),
    "user": ("user", "account", "profile", "member"),
    "static": (".css", ".js", ".png", ".jpg", ".svg", ".ico", ".woff", ".map"),
}

# Well-known discovery / configuration paths. These serve configuration or
# discovery metadata, never process user input into a vulnerability context, so
# they are classified "config" and skipped by the injection engines.
_CONFIG_PATHS = frozenset(p.lower() for p in _WELL_KNOWN_PATHS)


def classify(path: str, content_type: str = "") -> str:
    p = (path or "").lower()
    ct = (content_type or "").lower()
    # Discovery / config files are never injection targets.
    if p in _CONFIG_PATHS:
        return "config"
    # Check static extensions FIRST — a CSS file like /css/meanmenu.css must
    # never be classified as "user" because "me" appears as a substring.
    if p.endswith((".css", ".js", ".png", ".jpg", ".jpeg", ".svg", ".ico",
                   ".woff", ".woff2", ".ttf", ".eot", ".map", ".gif", ".webp",
                   ".mp4", ".xlsx", ".pdf")):
        return "static"
    # Sitemap files at any path depth are config, never injection targets.
    # e.g. /sitemap/sitemap.xml or /sitemaps/index.xml must be skipped.
    segments = re.split(r"[/_\-.]", p)
    if any(seg in ("sitemap", "sitemaps", "sitemap_index") for seg in segments):
        return "config"
    # Use word-boundary matching for keywords so "me" in "fontawesome" or
    # "me" in "homework" doesn't trigger a false "user" classification.
    # Split the path into segments and match keywords as whole words.
    segments = re.split(r"[/_\-.]", p)
    for kind, keywords in _CLASSIFY_KEYWORDS.items():
        if any(kw in segments for kw in keywords):
            return kind
    if "json" in ct or "javascript" in ct or "xml" in ct:
        return "api"
    if p in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml"):
        return "config"
    return "page"


class DeepEndpointDiscovery:
    """Threaded crawler that feeds the shared endpoint inventory."""

    def __init__(self, state: ScanState, config: ScanConfig):
        self.state = state
        self.config = config
        self._lock = threading.Lock()
        self._visited: Set[str] = set()
        self._js_visited: Set[str] = set()
        self._queue: deque = deque()
        self._pages_fetched = 0

    # ------------------------------------------------------------------ #
    def _enqueue(self, url: str, depth: int, source: str) -> None:
        with self._lock:
            if self.state.is_cancelled():
                return
            if len(self.state.endpoints()) >= self.config.max_endpoints:
                return
            if depth > self.config.max_depth:
                return
            key = normalize_url(url)
            if key in self._visited:
                return
            self._visited.add(key)
            self._queue.append((key, depth, source))

    def _add_endpoint(
        self,
        url: str,
        method: str = "GET",
        params: Optional[List[str]] = None,
        source: str = "html_link",
        status: Optional[int] = None,
        content_type: str = "",
        response_size: int = 0,
        depth: int = 0,
        requires_auth: Optional[bool] = None,
        classification: Optional[str] = None,
        js_files: Optional[List[str]] = None,
        forms: Optional[List[Dict]] = None,
        elapsed_ms: Optional[float] = None,
    ) -> None:
        if not self.config.is_in_scope(url):
            return
        ep = Endpoint(
            url=normalize_url(url),
            path=path_of(url),
            method=method,
            params=params or [],
            source=source,
            status=status,
            content_type=content_type,
            response_size=response_size,
            discovered_at=__import__("time").time(),
            requires_auth=requires_auth,
            classification=classification or classify(path_of(url), content_type),
            depth=depth,
            origin=origin_of(url),
            js_files=js_files or [],
            forms=forms or [],
            elapsed_ms=elapsed_ms,
        )
        self.state.add_endpoint(ep)

    # ------------------------------------------------------------------ #
    def _fetch_json_urls(self, body: str, base: str, source: str, depth: int) -> List[str]:
        out: List[str] = []
        if not body or not body.strip().startswith(("{", "[")):
            return out
        try:
            import json

            data = json.loads(body)
        except (ValueError, TypeError):
            return out

        def walk(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(v, str):
                        resolved = absolute(v, base)
                        if resolved and self.config.is_in_scope(resolved):
                            out.append(resolved)
                    else:
                        walk(v)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(data)
        return out

    def _process_page(self, url: str, depth: int, source: str) -> None:
        from .httpclient import Response

        resp: Response = self.state.client.request(url)  # type: ignore[attr-defined]
        with self._lock:
            self._pages_fetched += 1

        if resp.error and resp.status == 0:
            self.state.log_activity(f"fetch error {url}: {resp.error}", "warn")
            # still record a 0-status endpoint for visibility
            self._add_endpoint(
                url, source=source, depth=depth,
                classification=classify(path_of(url)),
                status=0, content_type="",
            )
            return

        ct = resp.content_type or ""
        size = resp.length
        params = query_params_from_url(url)
        for name in params:
            self.state.add_discovered_param(name)
        js_files: List[str] = []
        forms: List[Dict] = []

        # DOM XSS source/sink detection (xsstrike-style): analyze inline
        # scripts for untrusted-data sources (location.href, document.URL)
        # flowing into executable sinks (innerHTML, eval, document.write).
        # Results are logged as activity and stored on the endpoint for the
        # injection/data-leak engines to reference.
        if "html" in ct.lower() or ct == "" and "<" in resp.body[:200]:
            dom_findings = analyze_dom_xss(resp.body)
            if dom_findings:
                self.state.log_activity(
                    f"DOM XSS indicators on {path_of(url)}: "
                    f"{len(dom_findings)} script(s) with source→sink flow",
                    "warn",
                )
                dom_details = []
                for f in dom_findings:
                    dom_details.append({
                        "script_index": f["script_index"],
                        "source_lines": f["source_lines"],
                        "sink_lines": f["sink_lines"],
                        "controlled_variables": f["controlled_variables"],
                        "has_flow": f["has_flow"],
                    })
                # stash on state for the scanner to pick up
                self.state.dom_xss_findings.setdefault(path_of(url), dom_details)  # type: ignore[attr-defined]

        # xsstrike-style: any URL with "=" in it has GET parameters. Create
        # a synthetic form entry so the injection engines treat the endpoint's
        # own query params as form fields (xsstrike's photon() does exactly
        # this: `if '=' in target: forms.append({'action': url, 'method': 'get'})`).
        if "?" in url and "=" in url and not any(
            f.get("action") == path_of(url) for f in forms
        ):
            inps = []
            for name, _val in __import__("urllib.parse", fromlist=["parse_qsl"]).parse_qsl(
                urlsplit(url).query, keep_blank_values=True
            ):
                inps.append({"name": name, "value": ""})
            if inps:
                record = FormRecord(
                    endpoint_url=normalize_url(url),
                    action=path_of(url),
                    method="GET",
                    fields=inps,
                    has_password=False,
                )
                self.state.add_form(record)
                forms.append(record.to_dict())

        # JSON responses: extract embedded URLs and record
        if "json" in ct.lower():
            for jurl in self._fetch_json_urls(resp.body, url, "json_response", depth):
                self._add_endpoint(jurl, source="json_response", depth=depth,
                                   status=None, content_type="")
                self._enqueue(jurl, depth + 1, "json_response")

        # XML responses: sitemap files (sitemap.xml, sitemap_N.xml, etc.)
        # contain URL lists. When the crawler follows a sitemap index to a
        # sub-sitemap, the XML body must be parsed to extract the real page
        # URLs — otherwise only the index URLs are discovered and the actual
        # pages are never crawled.
        if "xml" in ct.lower() or (ct == "" and "<" in resp.body[:200] and "<?xml" in resp.body[:200]):
            for loc in parse_sitemap(resp.body):
                lurl = absolute(loc, url)
                if lurl and self.config.is_in_scope(lurl):
                    self._add_endpoint(lurl, source="sitemap", depth=depth,
                                       status=None, content_type=ct,
                                       classification=classify(path_of(lurl)))
                    if normalize_url(lurl) not in self._visited:
                        self._enqueue(lurl, depth + 1, "sitemap")

        # HTML pages: parse links, forms, scripts, inline JS
        if "html" in ct.lower() or ct == "" and "<" in resp.body[:200]:
            parsed = parse_html(resp.body, url)
            base = parsed.get("base_href") or url

            # forms
            for form in parsed.get("forms", []):
                action = absolute(form.get("action") or url, base) or url
                if not self.config.is_in_scope(action):
                    continue
                fparams = [f.get("name") for f in form.get("fields", []) if f.get("name")]
                for name in fparams:
                    self.state.add_discovered_param(name)
                record = FormRecord(
                    endpoint_url=normalize_url(action),
                    action=path_of(action),
                    method=form.get("method", "GET"),
                    fields=form.get("fields", []),
                    has_password=any(
                        f.get("type") == "password" for f in form.get("fields", [])
                    ),
                )
                self.state.add_form(record)
                forms.append(record.to_dict())
                self._add_endpoint(
                    action,
                    method=record.method,
                    params=fparams,
                    source="html_form",
                    status=None,
                    content_type=ct,
                    response_size=size,
                    depth=depth,
                    classification=classify(path_of(action)),
                )

            # script srcs
            for src in parsed.get("script_srcs", []):
                surl = absolute(src, base)
                if surl and self.config.is_in_scope(surl) and path_of(surl).endswith(".js"):
                    js_files.append(surl)

            # inline JS routes + parameter names referenced in inline scripts
            for inline in parsed.get("inline_scripts", []):
                for route in extract_js_routes(inline):
                    rurl = absolute(route, base)
                    if rurl and self.config.is_in_scope(rurl):
                        # register any query-string / template-var params on the route
                        for rp in query_params_from_url(rurl):
                            self.state.add_discovered_param(rp)
                        self._add_endpoint(
                            rurl, source="inline_javascript", depth=depth,
                            status=None, content_type=ct,
                            params=query_params_from_url(rurl),
                        )
                        self._enqueue(rurl, depth + 1, "inline_javascript")
                for name in extract_js_params(inline):
                    self.state.add_discovered_param(name)

            # meta refresh redirects can carry query parameters / new paths
            for murl in extract_meta_refresh(resp.body):
                murl = absolute(murl, base)
                if murl and self.config.is_in_scope(murl):
                    mparams = query_params_from_url(murl)
                    for name in mparams:
                        self.state.add_discovered_param(name)
                    self._add_endpoint(
                        murl, source="meta_refresh", depth=depth,
                        status=None, content_type=ct, params=mparams,
                    )
                    self._enqueue(murl, depth + 1, "meta_refresh")

            # links
            for link in parsed.get("links", []):
                lurl = absolute(link, base)
                if not lurl or not self.config.is_in_scope(lurl):
                    continue
                link_params = query_params_from_url(lurl)
                for name in link_params:
                    self.state.add_discovered_param(name)
                self._add_endpoint(
                    lurl, source="html_link", depth=depth,
                    params=link_params,
                    status=None, content_type=ct, response_size=size,
                    classification=classify(path_of(lurl)),
                )
                if lurl not in self._visited:
                    self._enqueue(lurl, depth + 1, "html_link")

        # record the page itself
        self._add_endpoint(
            url, source=source, params=params,
            status=resp.status, content_type=ct, response_size=size,
            depth=depth, js_files=js_files, forms=forms,
            elapsed_ms=resp.elapsed_ms,
        )

        # fetch discovered JS files (limited) and extract routes
        for js_url in js_files:
            self._fetch_js(js_url, depth)

    def _fetch_js(self, url: str, depth: int) -> None:
        with self._lock:
            if len(self._js_visited) >= self.config.max_js_files:
                return
            if url in self._js_visited:
                return
            self._js_visited.add(url)
        if not self.config.is_in_scope(url):
            return
        resp = self.state.client.request(url)  # type: ignore[attr-defined]
        if resp.error:
            return
        # record the JS asset itself as a discovered endpoint
        self._add_endpoint(
            url, source="javascript_file", depth=depth,
            status=resp.status, content_type=resp.content_type,
            response_size=resp.length, classification="static",
        )
        # Extract parameter names referenced in the JS source (framework
        # accessors, URLSearchParams, route templates) so custom parameters
        # are discovered without executing the JavaScript.
        for name in extract_js_params(resp.body):
            self.state.add_discovered_param(name)

        routes = extract_js_routes(resp.body)
        for route in routes:
            rurl = absolute(route, url)
            if rurl and self.config.is_in_scope(rurl):
                rparams = query_params_from_url(rurl)
                for name in rparams:
                    self.state.add_discovered_param(name)
                # Route templates discovered in JS are unfetched — leave
                # status as None so the injection engines skip them (no baseline
                # response exists to compare against). They are still enqueued
                # for crawling; once fetched, their real status is recorded.
                self._add_endpoint(
                    rurl, source="javascript_file", depth=depth,
                    status=None, content_type=resp.content_type,
                    classification=classify(path_of(rurl), resp.content_type),
                    params=rparams,
                )
                self._enqueue(rurl, depth + 1, "javascript_file")

    def _probe_well_known(self) -> None:
        origin = self.config.origins()[0] if self.config.origins() else None
        if not origin:
            return
        for path in _WELL_KNOWN_PATHS:
            if self.state.is_cancelled():
                return
            url = origin + path
            self._add_endpoint(url, source="well_known_config", depth=0,
                               classification=classify(path))
            self._enqueue(url, 1, "well_known_config")

    def _discover_sitemap(self, base_origin: str) -> None:
        url = base_origin + "/sitemap.xml"
        resp = self.state.client.request(url)  # type: ignore[attr-defined]
        if resp.error or not resp.body:
            return
        for loc in parse_sitemap(resp.body):
            lurl = absolute(loc, base_origin)
            if lurl and self.config.is_in_scope(lurl):
                # Sitemap URLs are listed, not fetched — leave status=None so
                # they are treated as unfetched (skipped by injection until
                # the crawler actually visits them).
                self._add_endpoint(lurl, source="sitemap", depth=0,
                                   status=None, content_type=resp.content_type,
                                   classification=classify(path_of(lurl)))
                self._enqueue(lurl, 1, "sitemap")

    def _discover_robots(self, base_origin: str) -> None:
        url = base_origin + "/robots.txt"
        resp = self.state.client.request(url)  # type: ignore[attr-defined]
        if resp.error or not resp.body:
            return
        self._add_endpoint(url, source="robots_txt", depth=0,
                           status=resp.status, content_type=resp.content_type,
                           classification="config")
        rules = parse_robots(resp.body)
        self.state.robots_rules = rules  # type: ignore[attr-defined]
        # allow-listed paths from robots can reveal interesting endpoints
        for dis in rules.get("*", {}).get("disallow", []):
            if dis and dis != "/":
                cand = base_origin + dis
                if self.config.is_in_scope(cand):
                    # Robots disallow paths are listed, not fetched — leave
                    # status=None so they are skipped until crawled.
                    self._add_endpoint(cand, source="robots_txt", depth=0,
                                       status=None,
                                       classification=classify(path_of(dis)))

    # ------------------------------------------------------------------ #
    def run(self, client) -> None:
        """Run the crawl, populating the shared state."""
        self.state.client = client  # type: ignore[attr-defined]
        self.state.set_phase("discovery")
        self.state.log_activity("Deep Endpoint Discovery started", "info")

        base_origin = self.config.origins()[0] if self.config.origins() else None
        if not base_origin:
            self.state.log_error("no target origin configured", "discovery")
            self.state.finish("failed")
            return

        # seed: robots + sitemap + well-known probes
        try:
            self._discover_robots(base_origin)
            self._discover_sitemap(base_origin)
        except Exception as e:  # noqa: BLE001
            self.state.log_error(f"discovery prepass failed: {e}", "discovery")

        try:
            self._probe_well_known()
        except Exception as e:  # noqa: BLE001
            self.state.log_error(f"well-known probe failed: {e}", "discovery")

        # seed the target itself
        target = normalize_url(self.config.target)
        self._enqueue(target, 0, "target")

        # threaded BFS
        from concurrent.futures import ThreadPoolExecutor

        workers = max(1, min(self.config.max_concurrency, 12))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = []
            while self._queue:
                if self.state.is_cancelled():
                    break
                with self._lock:
                    if not self._queue:
                        break
                    if len(self.state.endpoints()) >= self.config.max_endpoints:
                        break
                    item = self._queue.popleft()
                futures.append(pool.submit(self._safe_process, item))
            for fut in futures:
                fut.result()

        with self._lock:
            total = len(self.state.endpoints())
        self.state.log_activity(
            f"Discovery complete: {total} endpoints, {self._pages_fetched} pages fetched",
            "info",
        )
        self.state.set_progress(0.25)

    def _safe_process(self, item) -> None:
        url, depth, source = item
        try:
            if self.state.is_cancelled():
                return
            if not self.config.is_in_scope(url):
                return
            # respect robots disallow for crawl politeness
            robots = getattr(self.state, "robots_rules", {})
            if robots and not robots_allows(robots, path_of(url)):
                self.state.log_activity(
                    f"skipping {url} (robots.txt disallow)", "info"
                )
                return
            self._process_page(url, depth, source)
        except Exception as e:  # noqa: BLE001
            self.state.log_error(f"crawl error {url}: {e}", "crawler")
