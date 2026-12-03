"""
Local Client-Side Web Knowledge Graph & Pure-NumPy Vector Store.

Indexes arbitrary-length (15k-100k+ lines) inline and external client-side JS,
DOM controls, network requests, and extracted entities (API endpoints, secret
candidates, functions, button wiring) into a compact local hybrid vector DB +
knowledge graph with optional DNA Memory System synchronization.
"""

from collections import Counter
import bisect
import hashlib
import json
import math
import os
import re
import sys
import threading
import time
import zlib
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import numpy as np

VECTOR_DIM = 512

VENDOR_HOST_HINTS = (
    "cdn.tailwindcss.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "ajax.googleapis.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com",
)

VENDOR_FILE_HINTS = (
    "tailwind",
    "jquery",
    "bootstrap",
    "prism",
    "marked.min.js",
    "highlight.min.js",
    "lodash.min.js",
    "react.production",
    "react-dom.production",
    "vue.global.prod",
    "fontawesome",
)

# Precompiled regexes (bounded to prevent catastrophic backtracking on large bundles)
RE_CAMEL_SPLIT = re.compile(r"([a-z0-9])([A-Z])")
RE_IDENT_FAST = re.compile(r"[A-Za-z0-9_]{2,64}")
RE_TOKEN = re.compile(r"[a-z0-9_]+")
RE_FUNC_DEF = re.compile(
    r"(?:async\s+)?function\s+([A-Za-z_$][\w$]{1,60})\s*\(|"
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]{1,60})\s*=\s*(?:async\s*)?(?:\([^)]{0,120}\)|[A-Za-z_$][\w$]{0,30})\s*=>|"
    r"([A-Za-z_$][\w$]{1,50})\.addEventListener\(\s*['\"`](click|submit|change|input)['\"`]"
)
RE_FETCH_OR_XHR = re.compile(
    r"(?:fetch|axios\.(?:get|post|put|delete|patch))\(\s*['\"`]([^'\"`\s]{1,200})['\"`]|"
    r"\.open\(\s*['\"`](?:GET|POST|PUT|DELETE|PATCH)['\"`]\s*,\s*['\"`]([^'\"`\s]{1,200})['\"`]",
    re.IGNORECASE,
)
RE_ENDPOINT_LITERAL = re.compile(
    r"['\"`](\/(?:api|v\d+|auth|admin|login|logout|token|secret|stage|flag|user|users|graphql|upload|download|verify|unlock|audit|config|debug|internal|data|vault|apex)[a-zA-Z0-9_\-/{}.:?=&]{0,160})['\"`]",
    re.IGNORECASE,
)
RE_SECRET_PATTERNS: List[Tuple[str, Optional[str], re.Pattern]] = [
    ("google_api_key", "AIza", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("openai_or_sk_key", "sk-", re.compile(r"\b(sk-[A-Za-z0-9_\-]{16,80})\b")),
    ("github_pat", "ghp_", re.compile(r"\b(ghp_[A-Za-z0-9]{20,80})\b")),
    ("jwt_token", "eyJ", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,80}\.[A-Za-z0-9_\-]{10,120}\.[A-Za-z0-9_\-]{0,120})\b")),
    (
        "ctf_token_constant",
        "_",
        re.compile(r"\b([A-Z0-9]{2,12}_(?:INIT|KEY|TOKEN|SECRET|ADMIN|SIGNATURE|PASS|FLAG|V3CT0R)[A-Z0-9_\-!]{1,60})"),
    ),
    (
        "key_assignment",
        None,
        re.compile(
            r"(?:api[_-]?key|secret|token|passcode|auth[_-]?header|x-api-key)\s*[:=]\s*['\"`]([^'\"`\r\n]{4,120})['\"`]",
            re.IGNORECASE,
        ),
    ),
    ("flag_literal", "{", re.compile(r"((?:flag|CTF|HQX|hackquest)\{[^\}\r\n]{1,120}\})", re.IGNORECASE)),
]
RE_SELECTOR_REF = re.compile(
    r"getElementById\(\s*['\"`]([A-Za-z0-9_\-]{1,80})['\"`]\s*\)|"
    r"querySelector(?:All)?\(\s*['\"`]#([A-Za-z0-9_\-]{1,80})[^'\"`]{0,40}['\"`]\s*\)"
)


def is_vendor_script(source_url: str, content: str = "") -> bool:
    low = (source_url or "").lower()
    if low.startswith("inline://"):
        return False
    parsed = urlparse(low)
    host = parsed.netloc
    if any(h in host for h in VENDOR_HOST_HINTS):
        return True
    if any(f in low for f in VENDOR_FILE_HINTS):
        return True
    # Check copyright/license header of large external libs if clearly third-party library
    if content:
        head = content[:300].lower()
        if ("mit license" in head or "tailwindcss" in head or "jquery foundation" in head) and "api/" not in head:
            return True
    return False


_WORD_EXPANSION_CACHE: Dict[str, Tuple[str, ...]] = {}


def _expand_ident_word(word: str) -> Tuple[str, ...]:
    cached = _WORD_EXPANSION_CACHE.get(word)
    if cached is not None:
        return cached
    if word.isdigit():
        res: Tuple[str, ...] = ()
    else:
        out: List[str] = []
        low = word.lower()
        out.append(low)
        split_cc = RE_CAMEL_SPLIT.sub(r"\1 \2", word).lower() if (not word.islower() and not word.isupper()) else low
        if " " in split_cc or "_" in low:
            for part in split_cc.replace("_", " ").split():
                if len(part) >= 2 and part != low and not part.isdigit():
                    out.append(part)
        res = tuple(out)
    if len(_WORD_EXPANSION_CACHE) < 100000:
        _WORD_EXPANSION_CACHE[word] = res
    return res


def tokenize_code_counts(text: str) -> Dict[str, int]:
    """Fast C-accelerated frequency map splitting camelCase and snake_case identifiers."""
    if not text:
        return {}
    raw_words = RE_IDENT_FAST.findall(text)
    if not raw_words:
        return {}
    counts: Dict[str, int] = {}
    for word, cnt in Counter(raw_words).items():
        for sub in _expand_ident_word(word):
            counts[sub] = counts.get(sub, 0) + cnt
    return counts


def tokenize_code(text: str) -> List[str]:
    """Splits camelCase, snake_case, URLs, and paths into normalized tokens."""
    if not text:
        return []
    expanded = RE_CAMEL_SPLIT.sub(r"\1 \2", text)
    expanded = expanded.replace("/", " ").replace("-", " ").replace(".", " ")
    raw_tokens = RE_TOKEN.findall(expanded.lower())
    base_tokens: List[str] = []
    for tok in raw_tokens:
        if len(tok) < 2 or len(tok) > 64:
            continue
        base_tokens.append(tok)
        if "_" in tok:
            for part in tok.split("_"):
                if len(part) >= 2:
                    base_tokens.append(part)
    return base_tokens


def _deterministic_token_hash(token: str, dim: int = VECTOR_DIM) -> Tuple[int, float]:
    """Maps a token deterministically across restarts to (bucket_idx, sign) using fast CRC32."""
    b = token.encode("utf-8", errors="ignore")
    h1 = zlib.crc32(b)
    bucket = h1 % dim
    sign = 1.0 if (zlib.crc32(b, 0x9E3779B9) & 1) == 0 else -1.0
    return bucket, sign


def _origin_of(url: str) -> str:
    if not url:
        return "default"
    p = urlparse(url.strip())
    if p.scheme and p.netloc:
        return f"{p.scheme.lower()}://{p.netloc.lower()}"
    return url.strip() or "default"


class LocalWebKnowledgeGraphStore:
    """
    Thread-safe local vector index + knowledge graph for client-side web artifacts.
    """

    def __init__(self, base_dir: Optional[str] = None):
        root = base_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "local_web_kg_data")
        self.base_dir = root
        os.makedirs(self.base_dir, exist_ok=True)
        self._lock = threading.RLock()
        self._targets: Dict[str, Dict[str, Any]] = {}
        self._latest_origin: Optional[str] = None
        self._token_hash_cache: Dict[str, Tuple[int, float]] = {}

    def _hash_token(self, token: str) -> Tuple[int, float]:
        cached = self._token_hash_cache.get(token)
        if cached is not None:
            return cached
        pair = _deterministic_token_hash(token, VECTOR_DIM)
        if len(self._token_hash_cache) < 200000:
            self._token_hash_cache[token] = pair
        return pair

    def _target_dir(self, origin: str) -> str:
        digest = hashlib.sha1(origin.encode("utf-8", errors="ignore")).hexdigest()[:16]
        path = os.path.join(self.base_dir, digest)
        os.makedirs(path, exist_ok=True)
        return path

    def _new_target_state(self, origin: str, url: str = "") -> Dict[str, Any]:
        return {
            "origin": origin,
            "target_url": url,
            "title": "",
            "body_text": "",
            "scripts_map": {},  # url -> {url, content, is_inline, is_vendor, lines, bytes}
            "inputs": [],
            "forms": [],
            "buttons": [],
            "html_comments": [],
            "console_logs": [],
            "network_events": [],
            "storage_keys": {},
            "window_globals": {},
            "action_history": [],
            "chunks": [],
            "vectors": np.zeros((0, VECTOR_DIM), dtype=np.float32),
            "idf": {},
            "inverted_index": {},  # token -> list[int]
            "entities": {
                "functions": [],
                "endpoints": [],
                "secrets": [],
                "selectors": [],
            },
            "graph": {
                "nodes": {},  # id -> {id, type, label, attrs}
                "edges": [],  # [{source, relation, target, evidence}]
            },
            "updated_at": time.time(),
        }

    def _resolve_origin(self, target_url: Optional[str] = None) -> Optional[str]:
        if target_url:
            origin = _origin_of(target_url)
            if origin in self._targets:
                return origin
            # Try loading from disk if present
            loaded = self._load_from_disk(origin)
            if loaded is not None:
                self._targets[origin] = loaded
                return origin
        if self._latest_origin and self._latest_origin in self._targets:
            return self._latest_origin
        if self._targets:
            return next(iter(self._targets.keys()))
        return None

    # ------------------------------------------------------------------
    # Smart Code Chunker (supports normal multi-line & minified JS)
    # ------------------------------------------------------------------
    def _chunk_source(self, source_name: str, content: str, is_vendor: bool) -> List[Dict[str, Any]]:
        if not content or not content.strip():
            return []

        chunks: List[Dict[str, Any]] = []
        n_chars = len(content)
        n_newlines = content.count("\n")
        is_minified = n_chars > 2000 and n_newlines < max(1, n_chars // 400)

        if is_minified:
            chunk_size = 1200
            overlap = 180
            pos = 0
            while pos < n_chars:
                end = min(n_chars, pos + chunk_size)
                if end < n_chars:
                    # Prefer splitting cleanly on ';' or '}' near target end
                    search_start = max(pos + chunk_size // 2, end - 300)
                    split_at = -1
                    for sep in (";", "}"):
                        idx = content.rfind(sep, search_start, end + 1)
                        if idx > split_at:
                            split_at = idx
                    if split_at != -1:
                        end = split_at + 1
                raw_slice = content[pos:end]
                # Pretty-format display snippet with newlines after ';' and '}'
                pretty = re.sub(r"([;}])(?!\n)", r"\1\n", raw_slice)
                line_range = f"char:{pos}-{end}"
                chunks.append({
                    "source": source_name,
                    "is_vendor": is_vendor,
                    "is_minified": True,
                    "start_line": 1,
                    "end_line": 1,
                    "line_range": line_range,
                    "text": pretty[:1800],
                    "raw_text": raw_slice,
                })
                if end >= n_chars:
                    break
                pos = max(pos + 200, end - overlap)
            return chunks

        lines = content.splitlines()
        total_lines = len(lines)
        window = 55
        overlap_lines = 10
        i = 0
        boundary_re = re.compile(r"^\s*(?:async\s+)?(?:function\b|class\b|(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=)")
        while i < total_lines:
            end_idx = min(total_lines, i + window)
            if end_idx < total_lines:
                # Look slightly back (last 15 lines of window) for clean declaration boundary
                for probe in range(end_idx - 1, max(i + 25, end_idx - 16), -1):
                    if boundary_re.match(lines[probe]):
                        end_idx = probe
                        break
            slice_lines = lines[i:end_idx]
            text_block = "\n".join(slice_lines)
            start_line = i + 1
            end_line = end_idx
            chunks.append({
                "source": source_name,
                "is_vendor": is_vendor,
                "is_minified": False,
                "start_line": start_line,
                "end_line": end_line,
                "line_range": f"L{start_line}-L{end_line}",
                "text": text_block,
                "raw_text": text_block,
            })
            if end_idx >= total_lines:
                break
            i = max(i + 10, end_idx - overlap_lines)
        return chunks

    # ------------------------------------------------------------------
    # Pure-NumPy Vectorization + Inverted Index
    # ------------------------------------------------------------------
    def _rebuild_vectors(self, target: Dict[str, Any]) -> None:
        chunks: List[Dict[str, Any]] = target["chunks"]
        n_chunks = len(chunks)
        if n_chunks == 0:
            target["vectors"] = np.zeros((0, VECTOR_DIM), dtype=np.float32)
            target["idf"] = {}
            target["inverted_index"] = {}
            return

        chunk_token_counts: List[Dict[str, int]] = []
        df: Dict[str, int] = {}
        inverted: Dict[str, List[int]] = {}

        for idx, ch in enumerate(chunks):
            counts = tokenize_code_counts(ch["raw_text"] + " " + ch["source"])
            chunk_token_counts.append(counts)
            for tok in counts:
                df[tok] = df.get(tok, 0) + 1
                lst = inverted.get(tok)
                if lst is None:
                    inverted[tok] = [idx]
                else:
                    lst.append(idx)

        idf: Dict[str, float] = {}
        tok_proj: Dict[str, Tuple[int, float]] = {}
        for tok, freq in df.items():
            w_idf = math.log((n_chunks + 1.0) / (freq + 1.0)) + 1.0
            idf[tok] = w_idf
            b, s = self._hash_token(tok)
            tok_proj[tok] = (b, s * w_idf)

        mat = np.zeros((n_chunks, VECTOR_DIM), dtype=np.float32)
        log_fn = math.log
        for idx, counts in enumerate(chunk_token_counts):
            if not counts:
                continue
            vec = [0.0] * VECTOR_DIM
            for tok, tf in counts.items():
                bucket, sw = tok_proj[tok]
                vec[bucket] += sw if tf == 1 else sw * (1.0 + log_fn(tf))
            mat[idx] = vec

        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        norms[norms == 0.0] = 1.0
        mat /= norms

        target["vectors"] = mat
        target["idf"] = idf
        target["inverted_index"] = inverted

    # ------------------------------------------------------------------
    # Static + Dynamic Entity Extraction & Knowledge Graph Assembly
    # ------------------------------------------------------------------
    def _extract_entities_and_build_graph(self, target: Dict[str, Any]) -> None:
        url = target["target_url"] or target["origin"]
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []
        seen_edges: Set[Tuple[str, str, str]] = set()

        def add_node(node_id: str, ntype: str, label: str, **attrs: Any) -> None:
            if node_id not in nodes:
                nodes[node_id] = {"id": node_id, "type": ntype, "label": label, **attrs}
            else:
                nodes[node_id].update(attrs)

        def add_edge(src: str, rel: str, dst: str, evidence: str = "") -> None:
            key = (src, rel, dst)
            if key not in seen_edges:
                seen_edges.add(key)
                edges.append({"source": src, "relation": rel, "target": dst, "evidence": evidence})

        page_id = f"page:{target['origin']}"
        add_node(page_id, "Page", target.get("title") or target["origin"], url=url)

        functions: List[Dict[str, Any]] = []
        endpoints_map: Dict[str, Dict[str, Any]] = {}
        secrets_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
        selector_refs: Dict[str, List[Tuple[str, int]]] = {}  # btn_id -> [(source, line)]

        # 1. Scan all scripts (first-party fully; vendor lightly for high-confidence secrets only)
        for s_url, s_info in target["scripts_map"].items():
            is_vendor = bool(s_info.get("is_vendor", False))
            content = s_info.get("content", "")
            script_id = f"script:{s_url}"
            add_node(
                script_id,
                "Script",
                s_url,
                is_vendor=is_vendor,
                lines=s_info.get("lines", 0),
                bytes=s_info.get("bytes", 0),
            )
            add_edge(page_id, "loads", script_id, evidence=f"{s_info.get('lines', 0)} lines")

            if is_vendor:
                continue

            lines = content.splitlines()
            is_minified = len(content) > 2000 and len(lines) < max(2, len(content) // 400)
            line_offsets = None
            if not is_minified:
                line_offsets = [0]
                idx_nl = content.find("\n")
                while idx_nl != -1:
                    line_offsets.append(idx_nl + 1)
                    idx_nl = content.find("\n", idx_nl + 1)

            def line_for_offset(pos: int) -> int:
                if is_minified or line_offsets is None:
                    return 1
                return bisect.bisect_right(line_offsets, pos)

            def snippet_at(pos: int, line_no: int) -> str:
                if not is_minified and 1 <= line_no <= len(lines):
                    lo = max(0, line_no - 2)
                    hi = min(len(lines), line_no + 2)
                    return "\n".join(lines[lo:hi])[:280]
                lo = max(0, pos - 80)
                hi = min(len(content), pos + 160)
                return content[lo:hi][:280]

            # Extract functions (cap graph nodes per script at 300 to avoid graph bloat on massive bundles)
            fn_added = 0
            for m in RE_FUNC_DEF.finditer(content):
                if fn_added >= 300:
                    break
                fn_name = m.group(1) or m.group(2) or (f"{m.group(3)}.on_{m.group(4)}" if m.group(3) else None)
                if not fn_name or len(fn_name) < 2:
                    continue
                lno = line_for_offset(m.start())
                functions.append({"name": fn_name, "source": s_url, "line": lno})
                fn_id = f"func:{fn_name}"
                add_node(fn_id, "Function", fn_name, source=s_url, line=lno)
                add_edge(script_id, "defines", fn_id, evidence=f"L{lno}")
                fn_added += 1

            # Extract endpoints from fetch/axios/XHR + URL literals
            ep_positions: List[Tuple[str, int]] = []
            for m in RE_FETCH_OR_XHR.finditer(content):
                ep = (m.group(1) or m.group(2) or "").strip()
                if not ep or ep.startswith("data:"):
                    continue
                lno = line_for_offset(m.start())
                ep_positions.append((ep, lno))
                if ep not in endpoints_map:
                    endpoints_map[ep] = {
                        "endpoint": ep,
                        "source": s_url,
                        "line": lno,
                        "context": snippet_at(m.start(), lno),
                    }
                ep_id = f"endpoint:{ep}"
                add_node(ep_id, "APIEndpoint", ep, source=s_url, line=lno)
                add_edge(script_id, "calls_endpoint", ep_id, evidence=f"L{lno}")

            for m in RE_ENDPOINT_LITERAL.finditer(content):
                ep = m.group(1).strip()
                if not ep or len(ep) < 2:
                    continue
                lno = line_for_offset(m.start())
                ep_positions.append((ep, lno))
                if ep not in endpoints_map:
                    endpoints_map[ep] = {
                        "endpoint": ep,
                        "source": s_url,
                        "line": lno,
                        "context": snippet_at(m.start(), lno),
                    }
                ep_id = f"endpoint:{ep}"
                add_node(ep_id, "APIEndpoint", ep, source=s_url, line=lno)
                add_edge(script_id, "calls_endpoint", ep_id, evidence=f"L{lno}")

            # Extract secret / key / token / flag candidates with fast substring pre-checks
            for kind, hint, pat in RE_SECRET_PATTERNS:
                if hint is not None and hint not in content:
                    continue
                for m in pat.finditer(content):
                    val = m.group(1).strip()
                    if not val or len(val) < 4:
                        continue
                    # Ignore obvious CSS/HTML false positives
                    if val.startswith(("http://", "https://", "rgba(", "var(--")):
                        continue
                    lno = line_for_offset(m.start())
                    key = (kind, val)
                    if key not in secrets_map:
                        secrets_map[key] = {
                            "kind": kind,
                            "value": val,
                            "source": s_url,
                            "line": lno,
                            "context": snippet_at(m.start(), lno),
                        }
                    sec_id = f"secret:{val[:60]}"
                    add_node(sec_id, "SecretCandidate", val, kind=kind, source=s_url, line=lno)
                    add_edge(script_id, "contains_key", sec_id, evidence=f"{kind} @ L{lno}")

            # Track selector references (#btn-...) to wire UI buttons to scripts and nearby endpoints
            for m in RE_SELECTOR_REF.finditer(content):
                sel_name = (m.group(1) or m.group(2) or "").strip()
                if not sel_name:
                    continue
                lno = line_for_offset(m.start())
                selector_refs.setdefault(sel_name, []).append((s_url, lno))
                btn_id = f"button:#{sel_name}"
                add_node(btn_id, "UIButton", f"#{sel_name}")
                add_edge(btn_id, "wired_to", script_id, evidence=f"L{lno}")
                for ep, ep_lno in ep_positions:
                    if abs(ep_lno - lno) <= 45:
                        add_edge(btn_id, "wired_to", f"endpoint:{ep}", evidence=f"handler L{lno} -> L{ep_lno}")

        # 2. UI Forms & Buttons
        for form in target.get("forms", []):
            action = (form.get("action") or "").strip()
            fid = form.get("id") or action or "form"
            form_node = f"form:{fid}"
            add_node(form_node, "Form", fid, method=form.get("method", "GET"), action=action)
            if action:
                ep_path = urlparse(action).path or action
                ep_node = f"endpoint:{ep_path}"
                add_node(ep_node, "APIEndpoint", ep_path, source="dom_form", line=1)
                add_edge(form_node, "submits_to", ep_node, evidence=form.get("method", "GET"))
                if ep_path not in endpoints_map:
                    endpoints_map[ep_path] = {
                        "endpoint": ep_path,
                        "source": "dom://form",
                        "line": 1,
                        "context": f"<form id='{fid}' action='{action}'>",
                    }

        for btn in target.get("buttons", []):
            bid = (btn.get("id") or "").strip()
            sel = (btn.get("selector") or (f"#{bid}" if bid else "") or btn.get("text", "button")).strip()
            btn_node = f"button:{sel}"
            add_node(
                btn_node,
                "UIButton",
                sel,
                text=btn.get("text", ""),
                disabled=bool(btn.get("disabled", False)),
            )
            add_edge(page_id, "has_control", btn_node, evidence="enabled" if not btn.get("disabled") else "disabled")

        # 3. Network Events & UI Actions
        for net in target.get("network_events", []):
            net_url = net.get("url", "")
            path = urlparse(net_url).path or net_url
            if any(path.lower().endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff2", ".css")):
                continue
            net_node = f"network:{net.get('method', 'GET')} {path}"
            add_node(net_node, "NetworkCall", f"{net.get('method', 'GET')} {path}", status=net.get("status"))
            add_edge(page_id, "observed_network", net_node, evidence=f"HTTP {net.get('status')}")

        for idx, act in enumerate(target.get("action_history", [])):
            act_node = f"action:{idx + 1}:{act.get('action', 'click')}:{act.get('selector', '')}"
            add_node(act_node, "UIAction", f"{act.get('action')} {act.get('selector', '')}")
            for net in act.get("new_network_calls", []):
                path = urlparse(net.get("url", "")).path or net.get("url", "")
                net_node = f"network:{net.get('method', 'GET')} {path}"
                add_node(net_node, "NetworkCall", f"{net.get('method', 'GET')} {path}", status=net.get("status"))
                add_edge(act_node, "triggered_network", net_node, evidence=f"HTTP {net.get('status')}")
            for enabled_sel in act.get("newly_enabled_buttons", []):
                btn_node = f"button:{enabled_sel}"
                add_node(btn_node, "UIButton", enabled_sel, disabled=False)
                add_edge(act_node, "enabled_control", btn_node, evidence="unlocked by action")

        target["entities"] = {
            "functions": functions[:250],
            "endpoints": list(endpoints_map.values()),
            "secrets": list(secrets_map.values()),
            "selectors": list(selector_refs.keys()),
        }
        target["graph"] = {"nodes": nodes, "edges": edges}

    # ------------------------------------------------------------------
    # Optional DNA Memory Sync (best-effort async bridge to dna-modal)
    # ------------------------------------------------------------------
    def _sync_to_dna_memory(self, target: Dict[str, Any]) -> None:
        dna_root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dna-modal"))
        if not os.path.exists(dna_root):
            return
        origin = target["origin"]
        edges_snapshot = list(target["graph"]["edges"][:30])

        def _bg_sync():
            try:
                if dna_root not in sys.path:
                    sys.path.insert(0, dna_root)
                from dna_memory.system import DNAMemorySystem

                dna = DNAMemorySystem(dims=128)
                for edge in edges_snapshot:
                    src = str(edge["source"])[:80]
                    rel = str(edge["relation"])[:40]
                    dst = str(edge["target"])[:80]
                    dna.remember_user_fact(origin, f"{rel}:{src}", dst)
            except Exception:
                pass

        threading.Thread(target=_bg_sync, daemon=True).start()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _save_to_disk(self, target: Dict[str, Any]) -> None:
        tdir = self._target_dir(target["origin"])
        manifest = {
            "origin": target["origin"],
            "target_url": target["target_url"],
            "title": target["title"],
            "body_text": target["body_text"][:2500],
            "inputs": target["inputs"],
            "forms": target["forms"],
            "buttons": target["buttons"],
            "html_comments": target["html_comments"],
            "console_logs": target["console_logs"][-80:],
            "network_events": target["network_events"][-100:],
            "storage_keys": target["storage_keys"],
            "window_globals": target["window_globals"],
            "action_history": target["action_history"][-50:],
            "entities": target["entities"],
            "scripts_meta": [
                {
                    "url": info["url"],
                    "is_inline": info["is_inline"],
                    "is_vendor": info["is_vendor"],
                    "lines": info["lines"],
                    "bytes": info["bytes"],
                }
                for info in target["scripts_map"].values()
            ],
            "updated_at": target["updated_at"],
        }
        with open(os.path.join(tdir, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

        with open(os.path.join(tdir, "graph.json"), "w", encoding="utf-8") as f:
            json.dump(target["graph"], f, indent=2)

        slim_chunks = [
            {
                "source": c["source"],
                "is_vendor": c["is_vendor"],
                "is_minified": c["is_minified"],
                "start_line": c["start_line"],
                "end_line": c["end_line"],
                "line_range": c["line_range"],
                "text": c["text"],
                "raw_text": c["raw_text"],
            }
            for c in target["chunks"]
        ]
        with open(os.path.join(tdir, "chunks.json"), "w", encoding="utf-8") as f:
            json.dump(slim_chunks, f)

        np.savez(os.path.join(tdir, "vectors.npz"), vectors=target["vectors"])

    def _load_from_disk(self, origin: str) -> Optional[Dict[str, Any]]:
        tdir = self._target_dir(origin)
        mpath = os.path.join(tdir, "manifest.json")
        gpath = os.path.join(tdir, "graph.json")
        cpath = os.path.join(tdir, "chunks.json")
        vpath = os.path.join(tdir, "vectors.npz")
        if not (os.path.exists(mpath) and os.path.exists(cpath)):
            return None
        try:
            with open(mpath, "r", encoding="utf-8") as f:
                manifest = json.load(f)
            with open(cpath, "r", encoding="utf-8") as f:
                chunks = json.load(f)
            graph = {"nodes": {}, "edges": []}
            if os.path.exists(gpath):
                with open(gpath, "r", encoding="utf-8") as f:
                    graph = json.load(f)
            vectors = np.zeros((len(chunks), VECTOR_DIM), dtype=np.float32)
            if os.path.exists(vpath):
                vectors = np.load(vpath)["vectors"]

            state = self._new_target_state(origin, manifest.get("target_url", ""))
            state.update({
                "title": manifest.get("title", ""),
                "body_text": manifest.get("body_text", ""),
                "inputs": manifest.get("inputs", []),
                "forms": manifest.get("forms", []),
                "buttons": manifest.get("buttons", []),
                "html_comments": manifest.get("html_comments", []),
                "console_logs": manifest.get("console_logs", []),
                "network_events": manifest.get("network_events", []),
                "storage_keys": manifest.get("storage_keys", {}),
                "window_globals": manifest.get("window_globals", {}),
                "action_history": manifest.get("action_history", []),
                "entities": manifest.get("entities", state["entities"]),
                "graph": graph,
                "chunks": chunks,
                "vectors": vectors,
                "updated_at": manifest.get("updated_at", time.time()),
            })
            # Reconstruct inverted index cleanly for fast exact token matching
            inverted: Dict[str, List[int]] = {}
            for idx, ch in enumerate(chunks):
                seen_toks = set(tokenize_code(ch.get("raw_text", "") + " " + ch.get("source", "")))
                for tok in seen_toks:
                    inverted.setdefault(tok, []).append(idx)
            state["inverted_index"] = inverted
            for meta in manifest.get("scripts_meta", []):
                state["scripts_map"][meta["url"]] = {
                    **meta,
                    "content": "",
                }
            return state
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Public Ingestion, Search & Introspection API
    # ------------------------------------------------------------------
    def ingest_page_bundle(
        self,
        url: str,
        title: str = "",
        body_text: str = "",
        scripts: Optional[List[Dict[str, Any]]] = None,
        inputs: Optional[List[Dict[str, Any]]] = None,
        forms: Optional[List[Dict[str, Any]]] = None,
        buttons: Optional[List[Dict[str, Any]]] = None,
        html_comments: Optional[List[str]] = None,
        console_logs: Optional[List[str]] = None,
        network_events: Optional[List[Dict[str, Any]]] = None,
        storage_keys: Optional[Dict[str, Any]] = None,
        window_globals: Optional[Dict[str, Any]] = None,
        action_event: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            origin = _origin_of(url)
            target = self._targets.get(origin)
            if target is None:
                target = self._new_target_state(origin, url)
                self._targets[origin] = target

            self._latest_origin = origin
            target["target_url"] = url or target["target_url"]
            if title:
                target["title"] = title
            if body_text:
                target["body_text"] = body_text
            if inputs is not None:
                target["inputs"] = inputs
            if forms is not None:
                target["forms"] = forms
            if buttons is not None:
                target["buttons"] = buttons
            if html_comments is not None:
                # Merge unique comments
                merged_comments = list(dict.fromkeys((target["html_comments"] or []) + html_comments))
                target["html_comments"] = merged_comments[:40]
            if console_logs is not None:
                merged_logs = list(dict.fromkeys((target["console_logs"] or []) + console_logs))
                target["console_logs"] = merged_logs[-100:]
            if network_events is not None:
                # Keep chronologically deduplicated latest events (by method+url+status)
                existing_nets = {(n.get("method"), n.get("url"), n.get("status")): n for n in target["network_events"]}
                for n in network_events:
                    existing_nets[(n.get("method"), n.get("url"), n.get("status"))] = n
                target["network_events"] = list(existing_nets.values())[-120:]
            if storage_keys is not None:
                target["storage_keys"] = storage_keys
            if window_globals is not None:
                target["window_globals"] = window_globals
            if action_event:
                target["action_history"].append(action_event)
                target["action_history"] = target["action_history"][-50:]

            scripts_changed = False
            for s in scripts or []:
                s_url = str(s.get("url") or "").strip()
                content = str(s.get("content") or "")
                if not s_url or not content:
                    continue
                is_inline = bool(s.get("is_inline", s_url.startswith("inline://")))
                vendor_flag = s.get("is_vendor")
                if vendor_flag is None:
                    vendor_flag = is_vendor_script(s_url, content)
                line_cnt = max(1, content.count("\n") + 1)
                byte_cnt = len(content.encode("utf-8", errors="ignore"))
                prev = target["scripts_map"].get(s_url)
                if prev is None or prev.get("bytes") != byte_cnt or prev.get("content") != content:
                    target["scripts_map"][s_url] = {
                        "url": s_url,
                        "content": content,
                        "is_inline": is_inline,
                        "is_vendor": bool(vendor_flag),
                        "lines": line_cnt,
                        "bytes": byte_cnt,
                    }
                    scripts_changed = True

            if scripts_changed or not target["chunks"]:
                all_chunks: List[Dict[str, Any]] = []
                for s_url, s_info in target["scripts_map"].items():
                    if not s_info.get("content"):
                        continue
                    all_chunks.extend(self._chunk_source(s_url, s_info["content"], s_info["is_vendor"]))
                target["chunks"] = all_chunks
                self._rebuild_vectors(target)

            self._extract_entities_and_build_graph(target)
            target["updated_at"] = time.time()
            self._save_to_disk(target)
            self._sync_to_dna_memory(target)
            return self.get_summary(url)

    def search(
        self,
        query: str,
        target_url: Optional[str] = None,
        top_k: int = 6,
        first_party_only: bool = False,
        source_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            origin = self._resolve_origin(target_url)
            if not origin:
                return {"status": "empty", "message": "No target indexed yet.", "results": []}
            target = self._targets[origin]
            chunks = target["chunks"]
            vectors = target["vectors"]
            if not chunks or vectors.shape[0] == 0:
                return {"status": "empty", "origin": origin, "message": "No code chunks indexed.", "results": []}

            q_tokens = tokenize_code(query)
            if not q_tokens:
                return {"status": "error", "message": "Empty search query.", "results": []}

            # Build query vector deterministically
            q_vec = np.zeros(VECTOR_DIM, dtype=np.float32)
            idf = target.get("idf", {})
            unique_q = list(dict.fromkeys(q_tokens))
            for tok in unique_q:
                bucket, sign = self._hash_token(tok)
                q_vec[bucket] += sign * idf.get(tok, 1.5)
            q_norm = float(np.linalg.norm(q_vec))
            if q_norm > 0.0:
                q_vec /= q_norm

            cosine_scores = vectors @ q_vec  # (N_chunks,)

            # Inverted index token overlap
            inverted = target.get("inverted_index", {})
            overlap_counts = np.zeros(len(chunks), dtype=np.float32)
            for tok in unique_q:
                for idx in inverted.get(tok, ()):
                    overlap_counts[idx] += 1.0
            overlap_ratio = overlap_counts / max(1, len(unique_q))

            combined = (0.55 * cosine_scores) + (0.45 * overlap_ratio)
            q_low = query.strip().lower()
            s_filter_low = (source_filter or "").strip().lower()

            scored_indices: List[Tuple[float, int]] = []
            for idx, ch in enumerate(chunks):
                if first_party_only and ch.get("is_vendor"):
                    continue
                if s_filter_low and s_filter_low not in ch["source"].lower():
                    continue
                score = float(combined[idx])
                if not ch.get("is_vendor"):
                    score *= 1.35
                # Exact substring bonus for precise endpoints, secret names, or IDs
                if q_low and len(q_low) >= 3 and q_low in ch["raw_text"].lower():
                    score += 0.35
                scored_indices.append((score, idx))

            scored_indices.sort(key=lambda pair: pair[0], reverse=True)
            top_pairs = scored_indices[: max(1, min(int(top_k or 6), 20))]

            # Build quick line-to-entity lookup so hits also mention extracted entities
            endpoints = target["entities"].get("endpoints", [])
            secrets = target["entities"].get("secrets", [])
            functions = target["entities"].get("functions", [])

            results = []
            for rank, (score, idx) in enumerate(top_pairs, 1):
                ch = chunks[idx]
                src = ch["source"]
                s_line, e_line = ch["start_line"], ch["end_line"]
                matched_entities: List[str] = []
                for ep in endpoints:
                    if ep["source"] == src and (ch["is_minified"] or (s_line <= ep["line"] <= e_line)):
                        matched_entities.append(f"endpoint:{ep['endpoint']}")
                for sc in secrets:
                    if sc["source"] == src and (ch["is_minified"] or (s_line <= sc["line"] <= e_line)):
                        matched_entities.append(f"secret:{sc['value'][:40]}")
                for fn in functions:
                    if fn["source"] == src and (ch["is_minified"] or (s_line <= fn["line"] <= e_line)):
                        matched_entities.append(f"func:{fn['name']}")

                results.append({
                    "rank": rank,
                    "score": round(score, 4),
                    "source": src,
                    "is_vendor": ch["is_vendor"],
                    "start_line": s_line,
                    "end_line": e_line,
                    "line_range": ch["line_range"],
                    "snippet": ch["text"][:950],
                    "matched_entities": matched_entities[:12],
                })

            return {
                "status": "success",
                "origin": origin,
                "target_url": target["target_url"],
                "query": query,
                "total_chunks_indexed": len(chunks),
                "results": results,
            }

    def get_summary(self, target_url: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            origin = self._resolve_origin(target_url)
            if not origin:
                return {"status": "empty", "message": "No target captured yet.", "stats": {}}
            t = self._targets[origin]
            scripts_meta = []
            first_party_cnt = 0
            vendor_cnt = 0
            total_lines = 0
            total_bytes = 0
            for s_url, info in t["scripts_map"].items():
                if info.get("is_vendor"):
                    vendor_cnt += 1
                else:
                    first_party_cnt += 1
                total_lines += int(info.get("lines", 0))
                total_bytes += int(info.get("bytes", 0))
                scripts_meta.append({
                    "url": s_url,
                    "is_inline": bool(info.get("is_inline")),
                    "is_vendor": bool(info.get("is_vendor")),
                    "lines": int(info.get("lines", 0)),
                    "bytes": int(info.get("bytes", 0)),
                    "size_kb": round(int(info.get("bytes", 0)) / 1024.0, 2),
                })

            buttons = t.get("buttons", [])
            enabled_buttons = sum(1 for b in buttons if not b.get("disabled"))
            endpoints = t["entities"].get("endpoints", [])
            secrets = t["entities"].get("secrets", [])
            graph = t.get("graph", {"nodes": {}, "edges": []})

            return {
                "status": "success",
                "target_url": t["target_url"],
                "origin": origin,
                "title": t.get("title", ""),
                "stats": {
                    "scripts_count": len(scripts_meta),
                    "first_party_scripts": first_party_cnt,
                    "vendor_scripts": vendor_cnt,
                    "total_js_lines": total_lines,
                    "total_js_bytes": total_bytes,
                    "total_chunks": len(t.get("chunks", [])),
                    "graph_nodes": len(graph.get("nodes", {})),
                    "graph_edges": len(graph.get("edges", [])),
                    "buttons_count": len(buttons),
                    "enabled_buttons_count": enabled_buttons,
                    "inputs_count": len(t.get("inputs", [])),
                    "endpoints_count": len(endpoints),
                    "secrets_count": len(secrets),
                    "network_calls_count": len(t.get("network_events", [])),
                },
                "scripts": scripts_meta,
                "endpoints": endpoints[:60],
                "secrets": secrets[:50],
                "functions": t["entities"].get("functions", [])[:60],
                "buttons": buttons[:50],
                "inputs": t.get("inputs", [])[:40],
                "forms": t.get("forms", [])[:25],
                "html_comments": t.get("html_comments", [])[:20],
                "console_logs": t.get("console_logs", [])[-40:],
                "network_events": t.get("network_events", [])[-40:],
                "storage_keys": t.get("storage_keys", {}),
                "window_globals": t.get("window_globals", {}),
                "graph_edges": graph.get("edges", [])[:80],
                "action_history": t.get("action_history", [])[-20:],
            }

    def get_graph_view(
        self,
        view: str = "summary",
        node_id: Optional[str] = None,
        target_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            origin = self._resolve_origin(target_url)
            if not origin:
                return {"status": "empty", "message": "No target indexed yet."}
            summary = self.get_summary(origin)
            t = self._targets[origin]
            graph = t.get("graph", {"nodes": {}, "edges": []})
            v = (view or "summary").lower().strip()

            if v == "endpoints":
                return {
                    "status": "success",
                    "origin": origin,
                    "view": "endpoints",
                    "endpoints": summary["endpoints"],
                    "forms": summary["forms"],
                }
            if v == "secrets":
                return {
                    "status": "success",
                    "origin": origin,
                    "view": "secrets",
                    "secrets": summary["secrets"],
                    "storage_keys": summary["storage_keys"],
                    "window_globals": summary["window_globals"],
                    "html_comments": summary["html_comments"],
                }
            if v == "ui_controls":
                return {
                    "status": "success",
                    "origin": origin,
                    "view": "ui_controls",
                    "buttons": summary["buttons"],
                    "inputs": summary["inputs"],
                    "forms": summary["forms"],
                    "action_history": summary["action_history"],
                }
            if v == "scripts":
                return {
                    "status": "success",
                    "origin": origin,
                    "view": "scripts",
                    "scripts": summary["scripts"],
                    "functions": summary["functions"][:40],
                }
            if v == "network":
                return {
                    "status": "success",
                    "origin": origin,
                    "view": "network",
                    "network_events": summary["network_events"],
                    "console_logs": summary["console_logs"],
                }
            if v == "neighbors":
                q_node = (node_id or "").lower().strip()
                matched_edges = [
                    e for e in graph.get("edges", [])
                    if not q_node or q_node in e["source"].lower() or q_node in e["target"].lower()
                ]
                return {
                    "status": "success",
                    "origin": origin,
                    "view": "neighbors",
                    "node_filter": node_id,
                    "edges": matched_edges[:50],
                }

            # Compact summary view (~500 tokens max)
            return {
                "status": "success",
                "origin": origin,
                "target_url": summary["target_url"],
                "title": summary["title"],
                "view": "summary",
                "stats": summary["stats"],
                "scripts": summary["scripts"][:15],
                "top_endpoints": [e["endpoint"] for e in summary["endpoints"][:20]],
                "top_secrets": [{"kind": s["kind"], "value": s["value"], "source": s["source"], "line": s["line"]} for s in summary["secrets"][:15]],
                "buttons": [{"selector": b.get("selector"), "text": b.get("text"), "disabled": b.get("disabled")} for b in summary["buttons"][:20]],
                "inputs": [{"selector": i.get("selector"), "type": i.get("type"), "placeholder": i.get("placeholder")} for i in summary["inputs"][:15]],
                "sample_graph_edges": summary["graph_edges"][:25],
            }


_STORE_LOCK = threading.Lock()
_GLOBAL_STORE: Optional[LocalWebKnowledgeGraphStore] = None


def get_web_kg_store() -> LocalWebKnowledgeGraphStore:
    global _GLOBAL_STORE
    with _STORE_LOCK:
        if _GLOBAL_STORE is None:
            _GLOBAL_STORE = LocalWebKnowledgeGraphStore()
        return _GLOBAL_STORE
