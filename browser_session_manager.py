"""
Persistent Stateful Playwright Browser Session Manager.

Runs Playwright inside a single dedicated background worker thread so FastAPI
handlers and agent threads can inspect, click, fill, explore, and capture
client-side JS / network activity across turns without destroying cookies,
localStorage, window state, or dynamically unlocked UI elements.
"""

import json
import os
import queue
import re
import threading
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from local_web_kg import get_web_kg_store, is_vendor_script
from tshark_analyzer import get_tshark_analyzer, is_pcap_file

MAX_SCRIPT_BYTES = 5 * 1024 * 1024
MAX_TOTAL_SCRIPT_BYTES = 15 * 1024 * 1024
DESTRUCTIVE_BTN_RE = re.compile(r"\b(logout|log out|sign out|delete|remove|reset|clear)\b", re.IGNORECASE)

DOM_EXTRACT_JS = r"""
() => {
    const cssEscape = (s) => (window.CSS && CSS.escape) ? CSS.escape(s) : String(s).replace(/([^a-zA-Z0-9_-])/g, '\\$1');
    const buildSelector = (el, idx, tag) => {
        if (el.id) return '#' + cssEscape(el.id);
        if (el.getAttribute('name')) return `${tag}[name="${el.getAttribute('name').replace(/"/g, '\\"')}"]`;
        if (el.dataset && el.dataset.testid) return `[data-testid="${el.dataset.testid}"]`;
        return `${tag}:nth-of-type(${idx + 1})`;
    };

    const inputs = Array.from(document.querySelectorAll('input, select, textarea')).map((el, i) => ({
        tag: el.tagName.toLowerCase(),
        id: el.id || '',
        name: el.name || el.id || '',
        type: el.type || '',
        placeholder: el.placeholder || '',
        value: (el.value || '').slice(0, 200),
        disabled: !!el.disabled,
        selector: buildSelector(el, i, el.tagName.toLowerCase())
    }));

    const forms = Array.from(document.querySelectorAll('form')).map((f, i) => ({
        id: f.id || `form_${i}`,
        action: f.getAttribute('action') || f.action || '',
        method: (f.method || 'GET').toUpperCase()
    }));

    const isVisible = (el) => {
        const st = window.getComputedStyle(el);
        return st.display !== 'none' && st.visibility !== 'hidden' && (el.offsetWidth > 0 || el.offsetHeight > 0 || el.getClientRects().length > 0);
    };

    const buttons = Array.from(document.querySelectorAll('button, input[type=submit], input[type=button], a.btn, [role="button"]')).map((el, i) => ({
        id: el.id || '',
        text: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 80),
        className: (typeof el.className === 'string' ? el.className : '').slice(0, 80),
        disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
        visible: isVisible(el),
        onclick: (el.getAttribute('onclick') || '').slice(0, 180),
        selector: buildSelector(el, i, el.tagName.toLowerCase())
    }));

    const scriptElements = Array.from(document.querySelectorAll('script'));
    const externalScriptUrls = [];
    const inlineScripts = [];
    for (let idx = 0; idx < scriptElements.length; idx++) {
        const s = scriptElements[idx];
        if (s.src) {
            externalScriptUrls.push(s.src);
        } else if (s.textContent && s.textContent.trim()) {
            inlineScripts.push({
                index: idx,
                content: s.textContent.trim()
            });
        }
    }

    const comments = [];
    try {
        const iterator = document.createNodeIterator(document.documentElement, NodeFilter.SHOW_COMMENT, null, false);
        let curNode;
        while ((curNode = iterator.nextNode()) && comments.length < 20) {
            const val = (curNode.nodeValue || '').trim();
            if (val) comments.push(val.slice(0, 350));
        }
    } catch (e) {}

    const storageKeys = { localStorage: {}, sessionStorage: {} };
    try {
        for (let i = 0; i < Math.min(localStorage.length, 30); i++) {
            const k = localStorage.key(i);
            storageKeys.localStorage[k] = String(localStorage.getItem(k) || '').slice(0, 200);
        }
    } catch (e) {}
    try {
        for (let i = 0; i < Math.min(sessionStorage.length, 30); i++) {
            const k = sessionStorage.key(i);
            storageKeys.sessionStorage[k] = String(sessionStorage.getItem(k) || '').slice(0, 200);
        }
    } catch (e) {}

    const windowGlobals = {};
    try {
        const keys = Object.getOwnPropertyNames(window);
        let collected = 0;
        for (const k of keys) {
            if (collected >= 25) break;
            if (k.startsWith('__') || /^[A-Z][A-Z0-9_]{3,}$/.test(k)) {
                if (k === '__REACT_DEVTOOLS_GLOBAL_HOOK__' || k === 'Infinity' || k === 'NaN') continue;
                try {
                    const v = window[k];
                    if (typeof v !== 'function' && v !== window) {
                        windowGlobals[k] = typeof v === 'object' ? JSON.stringify(v).slice(0, 300) : String(v).slice(0, 200);
                        collected++;
                    }
                } catch (err) {}
            }
        }
    } catch (e) {}

    return {
        title: document.title || '',
        body_text: document.body ? (document.body.innerText || '').slice(0, 2500) : '',
        inputs,
        forms,
        buttons,
        external_script_urls: externalScriptUrls,
        inline_scripts: inlineScripts,
        html_comments: comments,
        storage_keys: storageKeys,
        window_globals: windowGlobals
    };
}
"""


def _origin(url: str) -> str:
    p = urlparse((url or "").strip())
    if p.scheme and p.netloc:
        return f"{p.scheme.lower()}://{p.netloc.lower()}"
    return ""


def _same_url(url_a: str, url_b: str) -> bool:
    if not url_a or not url_b:
        return False
    return url_a.rstrip("/") == url_b.rstrip("/")


class PersistentBrowserManager:
    """Thread-safe persistent Playwright Chromium manager on a dedicated worker thread."""

    def __init__(self, base_dir: Optional[str] = None):
        self.base_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
        self.proof_path = os.path.join(self.base_dir, "docs", "images", "playwright_proof.png")
        self.downloads_dir = os.path.join(self.base_dir, "challenges", "apex_gauntlet", "artifacts")
        self._cmd_queue: "queue.Queue[Any]" = queue.Queue()
        self._start_lock = threading.Lock()
        self._worker_thread: Optional[threading.Thread] = None

        # Owned strictly by the Playwright worker thread
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._console_logs: List[str] = []
        self._network_events: List[Dict[str, Any]] = []
        self._captured_js_map: Dict[str, str] = {}
        self._captured_js_total_bytes = 0

    def _ensure_worker_started(self) -> None:
        with self._start_lock:
            if self._worker_thread is None or not self._worker_thread.is_alive():
                self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
                self._worker_thread.start()

    def dispatch(self, action: str, params: Optional[Dict[str, Any]] = None, timeout: float = 45.0) -> str:
        self._ensure_worker_started()
        reply_q: "queue.Queue[str]" = queue.Queue(maxsize=1)
        self._cmd_queue.put((action, dict(params or {}), reply_q))
        try:
            return reply_q.get(timeout=timeout)
        except queue.Empty:
            return json.dumps({"status": "error", "error": f"Browser action '{action}' timed out after {timeout}s"})

    # ------------------------------------------------------------------
    # Dedicated Worker Thread Internals
    # ------------------------------------------------------------------
    def _worker_loop(self) -> None:
        while True:
            action, params, reply_q = self._cmd_queue.get()
            try:
                res = self._handle_command(action, params)
            except Exception as err:
                res = json.dumps({"status": "error", "action": action, "error": f"Playwright execution error: {err}"})
            reply_q.put(res)

    def _attach_page_listeners(self, page: Any) -> None:
        def _on_console(msg: Any) -> None:
            try:
                entry = f"[{msg.type}] {str(msg.text)[:220]}"
                self._console_logs.append(entry)
                if len(self._console_logs) > 100:
                    self._console_logs = self._console_logs[-100:]
            except Exception:
                pass

        def _on_response(resp: Any) -> None:
            try:
                req = resp.request
                r_url = resp.url
                ct = (resp.headers.get("content-type") or "").lower()
                method = req.method
                status = resp.status
                path_low = urlparse(r_url).path.lower()

                is_js = ("javascript" in ct or "ecmascript" in ct or path_low.endswith(".js") or path_low.endswith(".mjs"))
                is_asset = any(path_low.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".css"))

                preview = ""
                if is_js:
                    if status == 200 and self._captured_js_total_bytes < MAX_TOTAL_SCRIPT_BYTES:
                        body = resp.body()
                        if body and len(body) <= MAX_SCRIPT_BYTES:
                            text = body.decode("utf-8", errors="replace")
                            if r_url not in self._captured_js_map:
                                self._captured_js_total_bytes += len(body)
                            self._captured_js_map[r_url] = text
                elif not is_asset and ("json" in ct or "text" in ct or req.resource_type in ("xhr", "fetch")):
                    try:
                        preview = resp.text()[:1200]
                    except Exception:
                        preview = ""

                if not is_asset:
                    self._network_events.append({
                        "url": r_url,
                        "method": method,
                        "status": status,
                        "content_type": ct[:60],
                        "resource_type": req.resource_type,
                        "body_preview": preview,
                    })
                    if len(self._network_events) > 150:
                        self._network_events = self._network_events[-150:]
            except Exception:
                pass

        page.on("console", _on_console)
        page.on("response", _on_response)

    def _ensure_page(self) -> Any:
        from playwright.sync_api import sync_playwright

        if self._pw is None:
            self._pw = sync_playwright().start()
        if self._browser is None or not self._browser.is_connected():
            self._browser = self._pw.chromium.launch(headless=True)
            self._context = None
            self._page = None
        if self._context is None:
            self._context = self._browser.new_context(viewport={"width": 1280, "height": 800})
            self._page = None
        if self._page is None or self._page.is_closed():
            self._page = self._context.new_page()
            self._attach_page_listeners(self._page)
        return self._page

    def _reset_session(self) -> Dict[str, Any]:
        try:
            if self._page and not self._page.is_closed():
                self._page.close()
        except Exception:
            pass
        try:
            if self._context:
                self._context.close()
        except Exception:
            pass
        self._page = None
        self._context = None
        self._console_logs = []
        self._network_events = []
        self._captured_js_map = {}
        self._captured_js_total_bytes = 0
        self._ensure_page()
        return {"status": "success", "action": "reset_session", "message": "Persistent browser context cleared."}

    def _capture_screenshot(self, page: Any, path: Optional[str] = None, full_page: bool = False) -> str:
        out_path = path or self.proof_path
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        try:
            page.screenshot(path=out_path, full_page=full_page)
        except Exception:
            pass
        return out_path

    def _goto_if_needed(self, page: Any, url: Optional[str], reload_if_same: bool = False) -> None:
        target = (url or "").strip()
        if not target:
            return
        cur = page.url or "about:blank"
        if cur == "about:blank":
            page.goto(target, timeout=20000)
        elif reload_if_same and not _same_url(cur, target):
            page.goto(target, timeout=20000)
        elif not reload_if_same and _origin(cur) != _origin(target):
            page.goto(target, timeout=20000)
        else:
            return
        try:
            page.wait_for_load_state("domcontentloaded", timeout=5000)
            page.wait_for_load_state("networkidle", timeout=2500)
        except Exception:
            pass

    def _fetch_missing_external_scripts(self, page: Any, script_urls: List[str]) -> None:
        cur_url = page.url or ""
        for raw_src in script_urls:
            full_url = urljoin(cur_url, raw_src)
            if full_url in self._captured_js_map:
                continue
            if self._captured_js_total_bytes >= MAX_TOTAL_SCRIPT_BYTES:
                break
            # Even if vendor CDN fails CORS/timeout, record gracefully without blocking
            try:
                resp = self._context.request.get(full_url, timeout=5000)
                if resp.ok:
                    body = resp.body()
                    if body and len(body) <= MAX_SCRIPT_BYTES:
                        self._captured_js_map[full_url] = body.decode("utf-8", errors="replace")
                        self._captured_js_total_bytes += len(body)
            except Exception:
                pass

    def _extract_and_ingest(
        self,
        page: Any,
        auto_fetch_scripts: bool = True,
        action_event: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        dom = page.evaluate(DOM_EXTRACT_JS)
        cur_url = page.url or ""
        parsed = urlparse(cur_url)
        host_tag = parsed.netloc or "target"

        if auto_fetch_scripts:
            self._fetch_missing_external_scripts(page, dom.get("external_script_urls", []))

        scripts_payload: List[Dict[str, Any]] = []
        for inl in dom.get("inline_scripts", []):
            scripts_payload.append({
                "url": f"inline://{host_tag}/script_{inl['index']}.js",
                "content": inl["content"],
                "is_inline": True,
                "is_vendor": False,
            })

        cur_origin = _origin(cur_url)
        for ext_url in dom.get("external_script_urls", []):
            full_url = urljoin(cur_url, ext_url)
            content = self._captured_js_map.get(full_url) or self._captured_js_map.get(ext_url)
            if content:
                scripts_payload.append({
                    "url": full_url,
                    "content": content,
                    "is_inline": False,
                    "is_vendor": is_vendor_script(full_url, content),
                })

        # Also include any dynamically loaded scripts intercepted for the same origin
        seen_urls = {s["url"] for s in scripts_payload}
        for cap_url, content in list(self._captured_js_map.items()):
            if cap_url not in seen_urls and (not cur_origin or _origin(cap_url) == cur_origin):
                scripts_payload.append({
                    "url": cap_url,
                    "content": content,
                    "is_inline": False,
                    "is_vendor": is_vendor_script(cap_url, content),
                })

        summary = get_web_kg_store().ingest_page_bundle(
            url=cur_url,
            title=dom.get("title", ""),
            body_text=dom.get("body_text", ""),
            scripts=scripts_payload,
            inputs=dom.get("inputs", []),
            forms=dom.get("forms", []),
            buttons=dom.get("buttons", []),
            html_comments=dom.get("html_comments", []),
            console_logs=list(self._console_logs),
            network_events=list(self._network_events),
            storage_keys=dom.get("storage_keys", {}),
            window_globals=dom.get("window_globals", {}),
            action_event=action_event,
        )
        return {"dom": dom, "summary": summary}

    # ------------------------------------------------------------------
    # Command Dispatcher
    # ------------------------------------------------------------------
    def _handle_command(self, action: str, params: Dict[str, Any]) -> str:
        if action == "reset_session":
            return json.dumps(self._reset_session(), indent=2)

        page = self._ensure_page()
        url = (params.get("url") or "").strip()
        selector = (params.get("selector") or "").strip()
        val = params.get("value", "")
        submit_selector = (params.get("submit_selector") or "").strip()
        js_script = (params.get("script") or "").strip()
        screenshot_path = (params.get("screenshot_path") or "").strip()
        force_reload = bool(params.get("force_reload", False))
        auto_fetch = bool(params.get("auto_fetch_scripts", True))

        if action == "navigate_and_inspect":
            if not url and (page.url or "about:blank") == "about:blank":
                return json.dumps({"status": "error", "error": "url is required for navigate_and_inspect"})
            if url:
                cur = page.url or "about:blank"
                if cur == "about:blank" or force_reload or not _same_url(cur, url):
                    page.goto(url, timeout=20000)
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=5000)
                        page.wait_for_load_state("networkidle", timeout=2500)
                    except Exception:
                        pass

            proof = self._capture_screenshot(page)
            bundle = self._extract_and_ingest(page, auto_fetch_scripts=auto_fetch)
            dom = bundle["dom"]
            summary = bundle["summary"]

            return json.dumps({
                "status": "success",
                "action": "navigate_and_inspect",
                "url": page.url,
                "title": dom.get("title", ""),
                "screenshot_captured": proof,
                "local_index_stats": summary.get("stats", {}),
                "scripts_indexed": summary.get("scripts", [])[:15],
                "buttons": [
                    {"selector": b["selector"], "text": b["text"], "disabled": b["disabled"], "visible": b["visible"]}
                    for b in dom.get("buttons", [])[:25]
                ],
                "inputs": [
                    {"selector": i["selector"], "name": i["name"], "type": i["type"], "placeholder": i["placeholder"], "disabled": i["disabled"]}
                    for i in dom.get("inputs", [])[:20]
                ],
                "forms": dom.get("forms", [])[:15],
                "discovered_endpoints": [e["endpoint"] for e in summary.get("endpoints", [])[:25]],
                "discovered_tokens_secrets": [
                    {"kind": s["kind"], "value": s["value"], "source": s["source"], "line": s["line"]}
                    for s in summary.get("secrets", [])[:20]
                ],
                "html_comments": dom.get("html_comments", [])[:15],
                "devtools_console": self._console_logs[-12:],
                "network_requests": [
                    {"method": n["method"], "status": n["status"], "url": n["url"]}
                    for n in self._network_events[-15:]
                ],
                "body_text_sample": dom.get("body_text", "")[:800],
                "hint": "Full inline + external JS is indexed locally. Use inspect_local_web_graph or query_local_web_index to read exact handlers, keys, or endpoints without dumping large scripts.",
            }, indent=2)

        elif action == "click":
            if not selector:
                return json.dumps({"status": "error", "error": "selector is required for click"})
            self._goto_if_needed(page, url, reload_if_same=False)
            if (page.url or "about:blank") == "about:blank":
                return json.dumps({"status": "error", "error": "url is required when no page is currently loaded"})

            before_dom = page.evaluate(DOM_EXTRACT_JS)
            before_enabled = {b["selector"] for b in before_dom.get("buttons", []) if not b.get("disabled")}
            before_net_len = len(self._network_events)
            before_log_len = len(self._console_logs)
            before_text = before_dom.get("body_text", "")

            page.wait_for_selector(selector, timeout=8000)
            page.click(selector)
            page.wait_for_timeout(800)
            try:
                page.wait_for_load_state("networkidle", timeout=1500)
            except Exception:
                pass

            self._capture_screenshot(page)
            after_dom_raw = page.evaluate(DOM_EXTRACT_JS)
            after_enabled = {b["selector"] for b in after_dom_raw.get("buttons", []) if not b.get("disabled")}
            newly_enabled = sorted(after_enabled - before_enabled)
            new_nets = self._network_events[before_net_len:]
            new_logs = self._console_logs[before_log_len:]
            after_text = after_dom_raw.get("body_text", "")

            action_ev = {
                "action": "click",
                "selector": selector,
                "newly_enabled_buttons": newly_enabled,
                "new_network_calls": [{"method": n["method"], "status": n["status"], "url": n["url"]} for n in new_nets],
                "timestamp": time.time(),
            }
            bundle = self._extract_and_ingest(page, auto_fetch_scripts=auto_fetch, action_event=action_ev)

            return json.dumps({
                "status": "success",
                "action": "click",
                "url": page.url,
                "selector": selector,
                "newly_enabled_buttons": newly_enabled,
                "new_network_calls": [
                    {"method": n["method"], "status": n["status"], "url": n["url"], "preview": n.get("body_preview", "")[:350]}
                    for n in new_nets
                ],
                "new_console_logs": new_logs[:10],
                "dom_text_changed": after_text != before_text,
                "buttons": [
                    {"selector": b["selector"], "text": b["text"], "disabled": b["disabled"]}
                    for b in after_dom_raw.get("buttons", [])[:20]
                ],
                "local_index_stats": bundle["summary"].get("stats", {}),
                "page_state_snippet": after_text[:1000],
            }, indent=2)

        elif action == "fill":
            if not selector:
                return json.dumps({"status": "error", "error": "selector is required for fill"})
            self._goto_if_needed(page, url, reload_if_same=False)
            if (page.url or "about:blank") == "about:blank":
                return json.dumps({"status": "error", "error": "url is required when no page is currently loaded"})

            before_net_len = len(self._network_events)
            before_log_len = len(self._console_logs)
            before_enabled = {
                b["selector"] for b in page.evaluate(DOM_EXTRACT_JS).get("buttons", []) if not b.get("disabled")
            }

            page.wait_for_selector(selector, timeout=8000)
            page.fill(selector, str(val))
            if submit_selector:
                page.wait_for_selector(submit_selector, timeout=5000)
                page.click(submit_selector)
                page.wait_for_timeout(800)
                try:
                    page.wait_for_load_state("networkidle", timeout=1500)
                except Exception:
                    pass
            else:
                page.wait_for_timeout(350)

            self._capture_screenshot(page)
            after_dom = page.evaluate(DOM_EXTRACT_JS)
            after_enabled = {b["selector"] for b in after_dom.get("buttons", []) if not b.get("disabled")}
            newly_enabled = sorted(after_enabled - before_enabled)
            new_nets = self._network_events[before_net_len:]
            new_logs = self._console_logs[before_log_len:]

            action_ev = {
                "action": "fill_and_submit" if submit_selector else "fill",
                "selector": selector,
                "submit_selector": submit_selector,
                "newly_enabled_buttons": newly_enabled,
                "new_network_calls": [{"method": n["method"], "status": n["status"], "url": n["url"]} for n in new_nets],
                "timestamp": time.time(),
            }
            self._extract_and_ingest(page, auto_fetch_scripts=auto_fetch, action_event=action_ev)

            return json.dumps({
                "status": "success",
                "action": "fill",
                "url": page.url,
                "selector": selector,
                "filled_value": str(val),
                "submitted_with": submit_selector or None,
                "newly_enabled_buttons": newly_enabled,
                "new_network_calls": [
                    {"method": n["method"], "status": n["status"], "url": n["url"], "preview": n.get("body_preview", "")[:350]}
                    for n in new_nets
                ],
                "new_console_logs": new_logs[:10],
                "page_state_snippet": after_dom.get("body_text", "")[:1000],
            }, indent=2)

        elif action == "click_and_explore":
            max_clicks = max(1, min(int(params.get("max_clicks") or 4), 10))
            if url:
                self._goto_if_needed(page, url, reload_if_same=False)
            if (page.url or "about:blank") == "about:blank":
                return json.dumps({"status": "error", "error": "url is required for click_and_explore"})

            # Initial ingest before exploring
            self._extract_and_ingest(page, auto_fetch_scripts=auto_fetch)
            clicked_selectors = set()
            explorations = []

            for _ in range(max_clicks):
                cur_dom = page.evaluate(DOM_EXTRACT_JS)
                candidate = None
                for b in cur_dom.get("buttons", []):
                    sel = b.get("selector", "")
                    txt = b.get("text", "")
                    if not sel or sel in clicked_selectors:
                        continue
                    if b.get("disabled") or not b.get("visible"):
                        continue
                    if DESTRUCTIVE_BTN_RE.search(txt) or DESTRUCTIVE_BTN_RE.search(sel):
                        continue
                    candidate = b
                    break
                if not candidate:
                    break

                sel = candidate["selector"]
                clicked_selectors.add(sel)
                before_enabled = {b["selector"] for b in cur_dom.get("buttons", []) if not b.get("disabled")}
                before_net_len = len(self._network_events)
                before_log_len = len(self._console_logs)
                before_text = cur_dom.get("body_text", "")

                try:
                    page.click(sel, timeout=5000)
                    page.wait_for_timeout(700)
                    try:
                        page.wait_for_load_state("networkidle", timeout=1200)
                    except Exception:
                        pass
                except Exception as click_err:
                    explorations.append({"selector": sel, "text": candidate.get("text", ""), "error": str(click_err)})
                    continue

                after_dom = page.evaluate(DOM_EXTRACT_JS)
                after_enabled = {b["selector"] for b in after_dom.get("buttons", []) if not b.get("disabled")}
                newly_enabled = sorted(after_enabled - before_enabled)
                new_nets = self._network_events[before_net_len:]
                new_logs = self._console_logs[before_log_len:]
                after_text = after_dom.get("body_text", "")

                action_ev = {
                    "action": "explore_click",
                    "selector": sel,
                    "newly_enabled_buttons": newly_enabled,
                    "new_network_calls": [{"method": n["method"], "status": n["status"], "url": n["url"]} for n in new_nets],
                    "timestamp": time.time(),
                }
                self._extract_and_ingest(page, auto_fetch_scripts=auto_fetch, action_event=action_ev)

                explorations.append({
                    "selector": sel,
                    "button_text": candidate.get("text", ""),
                    "newly_enabled_buttons": newly_enabled,
                    "new_network_calls": [{"method": n["method"], "status": n["status"], "url": n["url"]} for n in new_nets],
                    "new_console_logs": new_logs[:6],
                    "text_changed": after_text != before_text,
                })

            self._capture_screenshot(page)
            final_summary = get_web_kg_store().get_summary(page.url)
            return json.dumps({
                "status": "success",
                "action": "click_and_explore",
                "url": page.url,
                "clicks_performed": len(explorations),
                "explorations": explorations,
                "local_index_stats": final_summary.get("stats", {}),
                "discovered_endpoints": [e["endpoint"] for e in final_summary.get("endpoints", [])[:20]],
            }, indent=2)

        elif action == "eval_js":
            if not js_script:
                return json.dumps({"status": "error", "error": "script is required for eval_js"})
            if url:
                self._goto_if_needed(page, url, reload_if_same=False)
            if (page.url or "about:blank") == "about:blank":
                return json.dumps({"status": "error", "error": "url is required when no page is currently loaded"})
            js_result = page.evaluate(js_script)
            try:
                serialized = json.dumps(js_result, indent=2)
            except Exception:
                serialized = str(js_result)
            if len(serialized) > 3000:
                js_result_out: Any = serialized[:3000] + "\n...[truncated; use query_local_web_index for large JS]..."
            else:
                js_result_out = js_result
            return json.dumps({
                "status": "success",
                "action": "eval_js",
                "url": page.url,
                "script": js_script,
                "eval_result": js_result_out,
            }, indent=2)

        elif action == "screenshot":
            if url:
                self._goto_if_needed(page, url, reload_if_same=False)
            if (page.url or "about:blank") == "about:blank":
                return json.dumps({"status": "error", "error": "url is required when no page is currently loaded"})
            out_path = self._capture_screenshot(page, path=screenshot_path or self.proof_path, full_page=True)
            return json.dumps({
                "status": "success",
                "action": "screenshot",
                "url": page.url,
                "screenshot_saved": out_path,
            }, indent=2)

        elif action == "download_intercept":
            if not selector:
                return json.dumps({"status": "error", "error": "selector is required for download_intercept"})
            if url:
                self._goto_if_needed(page, url, reload_if_same=False)
            if (page.url or "about:blank") == "about:blank":
                return json.dumps({"status": "error", "error": "url is required when no page is currently loaded"})
            os.makedirs(self.downloads_dir, exist_ok=True)
            with page.expect_download(timeout=15000) as download_info:
                page.click(selector)
            download = download_info.value
            dest_file = os.path.join(self.downloads_dir, download.suggested_filename)
            download.save_as(dest_file)
            out: Dict[str, Any] = {
                "status": "success",
                "action": "download_intercept",
                "downloaded_file": dest_file,
                "file_size": os.path.getsize(dest_file),
            }
            if is_pcap_file(dest_file):
                try:
                    ts = get_tshark_analyzer().analyze(file_path=dest_file)
                    out["pcap_tshark_analysis"] = {
                        "total_packets": ts.get("total_packets"),
                        "protocol_hierarchy": ts.get("protocol_hierarchy", [])[:10],
                        "flags_found": ts.get("flags_found", []),
                        "secrets_found": ts.get("secrets_found", [])[:15],
                        "exported_objects": ts.get("exported_objects", [])[:10],
                        "dns_decoded": ts.get("dns", {}).get("decoded_payload", ""),
                        "usb_keystrokes_decoded": ts.get("usb_keystrokes_decoded", ""),
                    }
                except Exception as ts_err:
                    out["pcap_tshark_error"] = str(ts_err)
            return json.dumps(out, indent=2)

        return json.dumps({"status": "error", "error": f"Unknown playwright action: {action}"})


_MANAGER_LOCK = threading.Lock()
_GLOBAL_MANAGER: Optional[PersistentBrowserManager] = None


def get_browser_manager() -> PersistentBrowserManager:
    global _GLOBAL_MANAGER
    with _MANAGER_LOCK:
        if _GLOBAL_MANAGER is None:
            _GLOBAL_MANAGER = PersistentBrowserManager()
        return _GLOBAL_MANAGER
