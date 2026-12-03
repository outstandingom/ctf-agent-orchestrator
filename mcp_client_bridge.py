"""
Universal External MCP Client Bridge (Stdio + Playwright Extension + HTTP/SSE).

Allows ctf-agent-orchestrator to connect directly to:
1. Playwright MCP Extension (`@playwright/mcp --extension --caps devtools`) using
   PLAYWRIGHT_MCP_EXTENSION_TOKEN (real Chrome/Edge active session + DevTools).
2. Playwright MCP Managed Headless/Headed (`@playwright/mcp --caps devtools`).
3. Arbitrary HTTP/JSON-RPC or SSE MCP servers (`/mcp` or `/sse` + `/messages`)
   with optional Bearer/API key authentication.
4. Arbitrary Stdio MCP servers (command + args + env or pasted mcpServers JSON).

Also translates high-level browser actions (`navigate_and_inspect`, `click`,
`fill`, `click_and_explore`, `eval_js`, `screenshot`, `devtools_inspect`) into
live MCP tool calls and feeds collected DOM/JS/DevTools telemetry into the local
Vector DB & Knowledge Graph (`local_web_kg.py`).
"""

import glob
import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

from browser_session_manager import DOM_EXTRACT_JS
from local_web_kg import get_web_kg_store, is_vendor_script

DESTRUCTIVE_BTN_RE = re.compile(r"\b(logout|log out|sign out|delete|remove|reset|clear)\b", re.IGNORECASE)


def find_cached_playwright_mcp_cli() -> Optional[str]:
    """Finds cached @playwright/mcp/cli.js in npm _npx cache for instant <1s startup."""
    local_app = os.environ.get("LOCALAPPDATA", "")
    patterns = []
    if local_app:
        patterns.append(os.path.join(local_app, "npm-cache", "_npx", "*", "node_modules", "@playwright", "mcp", "cli.js"))
    home = os.path.expanduser("~")
    patterns.append(os.path.join(home, ".npm", "_npx", "*", "node_modules", "@playwright", "mcp", "cli.js"))

    for pat in patterns:
        matches = glob.glob(pat)
        if matches:
            # Prefer newest modified
            matches.sort(key=lambda p: os.path.getmtime(p), reverse=True)
            return matches[0]
    return None


def _extract_mcp_text(result_obj: Any) -> str:
    """Extracts readable text from standard MCP `tools/call` `content` list."""
    if isinstance(result_obj, dict):
        content = result_obj.get("content")
        if isinstance(content, list):
            parts = []
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text":
                    parts.append(str(item.get("text", "")))
                elif isinstance(item, dict) and item.get("type") == "image":
                    parts.append(f"[image:{item.get('mimeType', 'image/png')} size={len(str(item.get('data', '')))}]")
            if parts:
                return "\n".join(parts)
    try:
        return json.dumps(result_obj)
    except Exception:
        return str(result_obj)


def _parse_playwright_eval_result(text: str) -> Any:
    """Parses `@playwright/mcp` `browser_evaluate` response (`### Result\\n<json>`)."""
    if not text:
        return None
    m = re.search(r"### Result\s*\r?\n([\s\S]*?)(?:\r?\n### |\Z)", text)
    raw = m.group(1).strip() if m else text.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\r?\n|\r?\n```$", "", raw).strip()
    try:
        return json.loads(raw)
    except Exception:
        return raw


class StdioMCPConnection:
    """Persistent JSON-RPC 2.0 client over stdio for external Node/Python MCP servers."""

    def __init__(
        self,
        name: str,
        command: str,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[str] = None,
    ):
        self.name = name
        self.command = command
        self.args = list(args or [])
        self.env = dict(env or {})
        self.cwd = cwd or os.path.dirname(os.path.abspath(__file__))
        self.transport = "stdio"
        self.proc: Optional[subprocess.Popen] = None
        self._lock = threading.RLock()
        self._pending: Dict[int, "queue.Queue[dict]"] = {}
        self._next_id = 1
        self._stderr_lines: List[str] = []
        self.tools: List[Dict[str, Any]] = []
        self.server_info: Dict[str, Any] = {}
        self.connected = False
        self.last_error: Optional[str] = None

    def connect(self, timeout: float = 15.0) -> None:
        self.close()
        full_env = dict(os.environ)
        for k, v in self.env.items():
            if v is not None:
                full_env[str(k)] = str(v)

        cmd_exec = self.command
        if os.name == "nt" and cmd_exec.lower() in ("npx", "npm"):
            resolved = shutil.which(f"{cmd_exec}.cmd") or shutil.which(cmd_exec)
            if resolved:
                cmd_exec = resolved

        try:
            self.proc = subprocess.Popen(
                [cmd_exec] + self.args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=full_env,
                cwd=self.cwd,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except Exception as err:
            self.last_error = f"Failed to spawn MCP server: {err}"
            raise RuntimeError(self.last_error)

        threading.Thread(target=self._read_stdout_loop, daemon=True).start()
        threading.Thread(target=self._read_stderr_loop, daemon=True).start()

        try:
            init_res = self._rpc(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "ctf-agent-orchestrator", "version": "2.6.0"},
                },
                timeout=timeout,
            )
            self.server_info = init_res.get("serverInfo", {}) if isinstance(init_res, dict) else {}
            self._notify("notifications/initialized", {})
            tools_res = self._rpc("tools/list", {}, timeout=timeout)
            self.tools = list((tools_res or {}).get("tools", []))
            self.connected = True
            self.last_error = None
        except Exception as err:
            stderr_tail = " | ".join(self._stderr_lines[-5:])
            self.last_error = f"{err}" + (f" (stderr: {stderr_tail})" if stderr_tail else "")
            self.close()
            raise RuntimeError(self.last_error)

    def _read_stdout_loop(self) -> None:
        proc = self.proc
        if not proc or not proc.stdout:
            return
        while True:
            try:
                line = proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                msg = json.loads(line)
                req_id = msg.get("id")
                if req_id is not None:
                    with self._lock:
                        q = self._pending.get(req_id)
                    if q is not None:
                        q.put(msg)
            except Exception:
                continue
        self.connected = False

    def _read_stderr_loop(self) -> None:
        proc = self.proc
        if not proc or not proc.stderr:
            return
        while True:
            try:
                line = proc.stderr.readline()
                if not line:
                    break
                self._stderr_lines.append(line.strip()[:220])
                if len(self._stderr_lines) > 40:
                    self._stderr_lines = self._stderr_lines[-40:]
            except Exception:
                break

    def _notify(self, method: str, params: Dict[str, Any]) -> None:
        if not self.proc or not self.proc.stdin:
            return
        payload = json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n"
        with self._lock:
            self.proc.stdin.write(payload)
            self.proc.stdin.flush()

    def _rpc(self, method: str, params: Dict[str, Any], timeout: float = 20.0) -> Any:
        if not self.proc or self.proc.poll() is not None or not self.proc.stdin:
            raise RuntimeError("Stdio MCP process is not running.")
        reply_q: "queue.Queue[dict]" = queue.Queue(maxsize=1)
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
            self._pending[req_id] = reply_q
            payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n"
            self.proc.stdin.write(payload)
            self.proc.stdin.flush()
        try:
            msg = reply_q.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(f"MCP '{self.name}' timed out waiting for '{method}' ({timeout}s)")
        finally:
            with self._lock:
                self._pending.pop(req_id, None)

        if "error" in msg and msg["error"]:
            raise RuntimeError(f"MCP error: {msg['error']}")
        return msg.get("result", {})

    def call_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None, timeout: float = 25.0) -> Any:
        if not self.connected or not self.proc or self.proc.poll() is not None:
            self.connect(timeout=15.0)
        res = self._rpc("tools/call", {"name": tool_name, "arguments": arguments or {}}, timeout=timeout)
        if isinstance(res, dict) and res.get("isError"):
            raise RuntimeError(_extract_mcp_text(res))
        return res

    def close(self) -> None:
        self.connected = False
        proc = self.proc
        self.proc = None
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


class HttpSseMCPConnection:
    """MCP Client for HTTP JSON-RPC (`/mcp`) and SSE (`/sse` + `/messages`) gateways."""

    def __init__(self, name: str, url: str, api_key: str = "", transport: str = "auto"):
        self.name = name
        self.url = url.strip().rstrip("/")
        self.api_key = (api_key or "").strip()
        self.transport_pref = transport
        self.transport = "http"
        self.tools: List[Dict[str, Any]] = []
        self.server_info: Dict[str, Any] = {}
        self.connected = False
        self.last_error: Optional[str] = None
        self._next_id = 1
        self._lock = threading.RLock()
        self._sse_messages_url: Optional[str] = None
        self._sse_pending: Dict[int, "queue.Queue[dict]"] = {}
        self._sse_stop = False
        self._sse_resp = None

    def _headers(self) -> Dict[str, str]:
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
            h["X-MCP-API-KEY"] = self.api_key
        return h

    def _parse_http_or_sse_json(self, resp: requests.Response) -> dict:
        ct = (resp.headers.get("content-type") or "").lower()
        if "text/event-stream" in ct:
            for line in resp.text.splitlines():
                if line.startswith("data: "):
                    try:
                        return json.loads(line[6:].strip())
                    except Exception:
                        continue
        return resp.json()

    def connect(self, timeout: float = 12.0) -> None:
        self.close()
        use_sse = (self.transport_pref == "sse") or (self.transport_pref == "auto" and self.url.endswith("/sse"))
        if use_sse:
            self._connect_sse(timeout=timeout)
        else:
            try:
                self._connect_direct_http(timeout=timeout)
            except Exception:
                if self.transport_pref == "auto":
                    self._connect_sse(timeout=timeout)
                else:
                    raise

    def _connect_direct_http(self, timeout: float = 12.0) -> None:
        self.transport = "http"
        init_res = self._rpc_http(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ctf-agent-orchestrator", "version": "2.6.0"},
            },
            timeout=timeout,
        )
        self.server_info = init_res.get("serverInfo", {}) if isinstance(init_res, dict) else {}
        tools_res = self._rpc_http("tools/list", {}, timeout=timeout)
        self.tools = list((tools_res or {}).get("tools", []))
        self.connected = True
        self.last_error = None

    def _connect_sse(self, timeout: float = 12.0) -> None:
        self.transport = "sse"
        sse_url = self.url if self.url.endswith("/sse") else f"{self.url}/sse"
        endpoint_q: "queue.Queue[str]" = queue.Queue(maxsize=1)
        self._sse_stop = False

        def _sse_reader() -> None:
            try:
                r = requests.get(sse_url, headers=self._headers(), stream=True, timeout=60)
                self._sse_resp = r
                event_type = "message"
                for raw_line in r.iter_lines(decode_unicode=True):
                    if self._sse_stop:
                        break
                    if raw_line is None or raw_line == "":
                        event_type = "message"
                        continue
                    if raw_line.startswith("event:"):
                        event_type = raw_line[6:].strip()
                    elif raw_line.startswith("data:"):
                        data = raw_line[5:].strip()
                        if event_type == "endpoint":
                            msg_url = urljoin(sse_url, data)
                            try:
                                endpoint_q.put_nowait(msg_url)
                            except queue.Full:
                                pass
                        elif data.startswith("{"):
                            try:
                                payload = json.loads(data)
                                req_id = payload.get("id")
                                if req_id is not None:
                                    with self._lock:
                                        q = self._sse_pending.get(req_id)
                                    if q:
                                        q.put(payload)
                            except Exception:
                                pass
            except Exception as err:
                self.last_error = str(err)
            finally:
                self.connected = False

        threading.Thread(target=_sse_reader, daemon=True).start()
        self._sse_messages_url = endpoint_q.get(timeout=timeout)
        init_res = self._rpc_sse(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ctf-agent-orchestrator", "version": "2.6.0"},
            },
            timeout=timeout,
        )
        self.server_info = init_res.get("serverInfo", {}) if isinstance(init_res, dict) else {}
        tools_res = self._rpc_sse("tools/list", {}, timeout=timeout)
        self.tools = list((tools_res or {}).get("tools", []))
        self.connected = True
        self.last_error = None

    def _rpc_http(self, method: str, params: Dict[str, Any], timeout: float = 20.0) -> Any:
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
        resp = requests.post(
            self.url,
            headers=self._headers(),
            json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            timeout=timeout,
        )
        resp.raise_for_status()
        msg = self._parse_http_or_sse_json(resp)
        if "error" in msg and msg["error"]:
            raise RuntimeError(f"MCP error: {msg['error']}")
        return msg.get("result", {})

    def _rpc_sse(self, method: str, params: Dict[str, Any], timeout: float = 20.0) -> Any:
        if not self._sse_messages_url:
            raise RuntimeError("SSE messages endpoint is not connected.")
        reply_q: "queue.Queue[dict]" = queue.Queue(maxsize=1)
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
            self._sse_pending[req_id] = reply_q
        try:
            post_resp = requests.post(
                self._sse_messages_url,
                headers=self._headers(),
                json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
                timeout=timeout,
            )
            if post_resp.status_code == 200 and post_resp.headers.get("content-type", "").startswith("application/json"):
                msg = post_resp.json()
            else:
                msg = reply_q.get(timeout=timeout)
        finally:
            with self._lock:
                self._sse_pending.pop(req_id, None)
        if "error" in msg and msg["error"]:
            raise RuntimeError(f"MCP error: {msg['error']}")
        return msg.get("result", {})

    def call_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None, timeout: float = 25.0) -> Any:
        if not self.connected:
            self.connect(timeout=12.0)
        if self.transport == "sse":
            res = self._rpc_sse("tools/call", {"name": tool_name, "arguments": arguments or {}}, timeout=timeout)
        else:
            res = self._rpc_http("tools/call", {"name": tool_name, "arguments": arguments or {}}, timeout=timeout)
        if isinstance(res, dict) and res.get("isError"):
            raise RuntimeError(_extract_mcp_text(res))
        return res

    def close(self) -> None:
        self._sse_stop = True
        self.connected = False
        try:
            if self._sse_resp is not None:
                self._sse_resp.close()
        except Exception:
            pass
        self._sse_resp = None


class ExternalMCPBridgeManager:
    """Manages connected external MCP servers and routes browser/DevTools automation."""

    def __init__(self, base_dir: Optional[str] = None):
        self.base_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
        self.config_path = os.path.join(self.base_dir, "mcp_user_config.json")
        self.proof_path = os.path.join(self.base_dir, "docs", "images", "playwright_proof.png")
        self._lock = threading.RLock()
        self._connections: Dict[str, Any] = {}
        self.config: Dict[str, Any] = self._load_config()

    def _default_config(self) -> Dict[str, Any]:
        env_token = os.getenv("PLAYWRIGHT_MCP_EXTENSION_TOKEN", "").strip()
        return {
            "playwright_mcp": {
                "enabled": False,
                "mode": "extension",  # extension | headless | headed
                "token": env_token,
                "caps": "devtools,vision",
                "prefer_browser_mcp": True,
                "fallback_to_local_chromium": True,
            },
            "custom_servers": {},
        }

    def _load_config(self) -> Dict[str, Any]:
        cfg = self._default_config()
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    disk = json.load(f)
                if isinstance(disk, dict):
                    pw = disk.get("playwright_mcp")
                    if isinstance(pw, dict):
                        cfg["playwright_mcp"].update(pw)
                    if isinstance(disk.get("custom_servers"), dict):
                        cfg["custom_servers"] = disk["custom_servers"]
            except Exception:
                pass
        return cfg

    def _save_config(self) -> None:
        try:
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(self.config, f, indent=2)
        except Exception:
            pass

    def _persist_env_token(self, token: str) -> None:
        env_file = os.path.join(self.base_dir, ".env")
        if not token or not os.path.exists(env_file):
            return
        try:
            with open(env_file, "r", encoding="utf-8") as f:
                lines = f.readlines()
            updated = False
            new_lines = []
            for ln in lines:
                if ln.startswith("PLAYWRIGHT_MCP_EXTENSION_TOKEN="):
                    new_lines.append(f"PLAYWRIGHT_MCP_EXTENSION_TOKEN={token}\n")
                    updated = True
                else:
                    new_lines.append(ln)
            if not updated:
                new_lines.append(f"\nPLAYWRIGHT_MCP_EXTENSION_TOKEN={token}\n")
            with open(env_file, "w", encoding="utf-8") as f:
                f.writelines(new_lines)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Connection Management
    # ------------------------------------------------------------------
    def connect_playwright_mcp(
        self,
        token: Optional[str] = None,
        mode: str = "extension",
        caps: str = "devtools,vision",
        prefer_browser_mcp: bool = True,
        fallback_to_local_chromium: bool = True,
        save_to_env: bool = True,
    ) -> Dict[str, Any]:
        with self._lock:
            tok = (token if token is not None else self.config["playwright_mcp"].get("token") or os.getenv("PLAYWRIGHT_MCP_EXTENSION_TOKEN", "")).strip()
            clean_mode = (mode or "extension").strip().lower()
            clean_caps = (caps or "devtools,vision").strip()

            cached_cli = find_cached_playwright_mcp_cli()
            args: List[str] = []
            if cached_cli:
                command = "node"
                args.append(cached_cli)
            else:
                command = "npx"
                args.extend(["-y", "@playwright/mcp@latest"])

            if clean_mode == "extension":
                args.append("--extension")
            elif clean_mode == "headless":
                args.append("--headless")
            if clean_caps:
                args.extend(["--caps", clean_caps])

            env = {}
            if tok:
                env["PLAYWRIGHT_MCP_EXTENSION_TOKEN"] = tok
                os.environ["PLAYWRIGHT_MCP_EXTENSION_TOKEN"] = tok
                if save_to_env:
                    self._persist_env_token(tok)

            if "playwright_browser" in self._connections:
                try:
                    self._connections["playwright_browser"].close()
                except Exception:
                    pass

            conn = StdioMCPConnection("playwright_browser", command, args, env=env, cwd=self.base_dir)
            conn.connect(timeout=18.0)
            self._connections["playwright_browser"] = conn

            self.config["playwright_mcp"] = {
                "enabled": True,
                "mode": clean_mode,
                "token": tok,
                "caps": clean_caps,
                "prefer_browser_mcp": bool(prefer_browser_mcp),
                "fallback_to_local_chromium": bool(fallback_to_local_chromium),
            }
            self._save_config()

            return {
                "status": "connected",
                "server_name": "playwright_browser",
                "mode": clean_mode,
                "caps": clean_caps,
                "token_configured": bool(tok),
                "server_info": conn.server_info,
                "tools_count": len(conn.tools),
                "tools": [{"name": t["name"], "description": t.get("description", "")} for t in conn.tools],
            }

    def connect_http_mcp(self, name: str, url: str, api_key: str = "", transport: str = "auto") -> Dict[str, Any]:
        with self._lock:
            srv_name = re.sub(r"[^A-Za-z0-9_\-]", "_", (name or "custom_mcp").strip()) or "custom_mcp"
            if srv_name in self._connections:
                try:
                    self._connections[srv_name].close()
                except Exception:
                    pass
            conn = HttpSseMCPConnection(srv_name, url=url, api_key=api_key, transport=transport)
            conn.connect(timeout=12.0)
            self._connections[srv_name] = conn
            self.config["custom_servers"][srv_name] = {
                "type": "http",
                "url": url,
                "api_key": api_key,
                "transport": conn.transport,
                "enabled": True,
            }
            self._save_config()
            return {
                "status": "connected",
                "server_name": srv_name,
                "transport": conn.transport,
                "url": url,
                "server_info": conn.server_info,
                "tools_count": len(conn.tools),
                "tools": [{"name": t["name"], "description": t.get("description", "")} for t in conn.tools],
            }

    def connect_stdio_mcp(
        self,
        name: str,
        command: str,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            srv_name = re.sub(r"[^A-Za-z0-9_\-]", "_", (name or "custom_stdio_mcp").strip()) or "custom_stdio_mcp"
            if srv_name in self._connections:
                try:
                    self._connections[srv_name].close()
                except Exception:
                    pass
            conn = StdioMCPConnection(srv_name, command=command, args=args or [], env=env or {}, cwd=self.base_dir)
            conn.connect(timeout=18.0)
            self._connections[srv_name] = conn
            self.config["custom_servers"][srv_name] = {
                "type": "stdio",
                "command": command,
                "args": args or [],
                "env": env or {},
                "enabled": True,
            }
            self._save_config()
            return {
                "status": "connected",
                "server_name": srv_name,
                "transport": "stdio",
                "server_info": conn.server_info,
                "tools_count": len(conn.tools),
                "tools": [{"name": t["name"], "description": t.get("description", "")} for t in conn.tools],
            }

    def import_mcp_json(self, raw_json: Any) -> Dict[str, Any]:
        obj = json.loads(raw_json) if isinstance(raw_json, str) else dict(raw_json)
        results = []
        if isinstance(obj.get("mcpServers"), dict):
            servers = obj["mcpServers"]
        elif "command" in obj or "url" in obj:
            servers = {"custom_mcp": obj}
        else:
            servers = obj

        for s_name, s_cfg in servers.items():
            if not isinstance(s_cfg, dict):
                continue
            if "url" in s_cfg:
                results.append(self.connect_http_mcp(s_name, s_cfg["url"], s_cfg.get("apiKey", s_cfg.get("api_key", ""))))
            elif "command" in s_cfg:
                env_dict = s_cfg.get("env") or {}
                # If this looks like Playwright MCP Extension config, register cleanly in playwright_browser slot too
                args_list = list(s_cfg.get("args") or [])
                if s_name.lower() == "playwright" or any("@playwright/mcp" in str(a) for a in args_list):
                    tok = env_dict.get("PLAYWRIGHT_MCP_EXTENSION_TOKEN", "")
                    mode = "extension" if "--extension" in args_list else ("headless" if "--headless" in args_list else "headed")
                    results.append(self.connect_playwright_mcp(token=tok or None, mode=mode))
                else:
                    results.append(self.connect_stdio_mcp(s_name, s_cfg["command"], args_list, env_dict))
        return {"status": "connected", "imported": results}

    def disconnect(self, server_name: str) -> Dict[str, Any]:
        with self._lock:
            conn = self._connections.pop(server_name, None)
            if conn:
                conn.close()
            if server_name == "playwright_browser":
                self.config["playwright_mcp"]["enabled"] = False
            elif server_name in self.config.get("custom_servers", {}):
                self.config["custom_servers"].pop(server_name, None)
            self._save_config()
            return {"status": "disconnected", "server_name": server_name}

    def initialize_saved_connections(self) -> None:
        """Restores saved MCP connections silently on startup if previously enabled."""
        pw = self.config.get("playwright_mcp", {})
        if pw.get("enabled"):
            try:
                self.connect_playwright_mcp(
                    token=pw.get("token"),
                    mode=pw.get("mode", "extension"),
                    caps=pw.get("caps", "devtools,vision"),
                    prefer_browser_mcp=pw.get("prefer_browser_mcp", True),
                    fallback_to_local_chromium=pw.get("fallback_to_local_chromium", True),
                    save_to_env=False,
                )
            except Exception:
                pass
        for name, cfg in list(self.config.get("custom_servers", {}).items()):
            if not cfg.get("enabled"):
                continue
            try:
                if cfg.get("type") == "http":
                    self.connect_http_mcp(name, cfg["url"], cfg.get("api_key", ""), cfg.get("transport", "auto"))
                elif cfg.get("type") == "stdio":
                    self.connect_stdio_mcp(name, cfg["command"], cfg.get("args", []), cfg.get("env", {}))
            except Exception:
                pass

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            servers: Dict[str, Any] = {}
            total_tools = 0
            for name, conn in self._connections.items():
                is_up = bool(conn.connected)
                tools_brief = [{"name": t["name"], "description": (t.get("description") or "")[:120]} for t in getattr(conn, "tools", [])]
                total_tools += len(tools_brief)
                servers[name] = {
                    "connected": is_up,
                    "transport": getattr(conn, "transport", "unknown"),
                    "server_info": getattr(conn, "server_info", {}),
                    "tools_count": len(tools_brief),
                    "tools": tools_brief,
                    "last_error": getattr(conn, "last_error", None),
                }
            pw_cfg = dict(self.config.get("playwright_mcp", {}))
            tok = pw_cfg.get("token", "")
            return {
                "playwright_mcp_config": {
                    "enabled": bool(pw_cfg.get("enabled")),
                    "mode": pw_cfg.get("mode", "extension"),
                    "caps": pw_cfg.get("caps", "devtools,vision"),
                    "token": tok,
                    "token_masked": (tok[:6] + "..." + tok[-4:]) if len(tok) > 12 else ("set" if tok else ""),
                    "prefer_browser_mcp": bool(pw_cfg.get("prefer_browser_mcp", True)),
                    "fallback_to_local_chromium": bool(pw_cfg.get("fallback_to_local_chromium", True)),
                },
                "connected_servers": servers,
                "connected_count": sum(1 for s in servers.values() if s["connected"]),
                "total_external_tools": total_tools,
            }

    def list_tools(self, server_name: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            out: Dict[str, Any] = {}
            for name, conn in self._connections.items():
                if server_name and name != server_name:
                    continue
                out[name] = {
                    "connected": conn.connected,
                    "transport": conn.transport,
                    "tools": [{"name": t["name"], "description": t.get("description", ""), "parameters": t.get("inputSchema", {})} for t in conn.tools],
                }
            return {"status": "success", "servers": out}

    def call_tool(self, server_name: Optional[str], tool_name: str, arguments: Optional[Dict[str, Any]] = None, timeout: float = 25.0) -> Dict[str, Any]:
        with self._lock:
            target = None
            target_name = server_name
            if server_name and server_name in self._connections:
                target = self._connections[server_name]
            else:
                for cname, conn in self._connections.items():
                    if any(t["name"] == tool_name for t in getattr(conn, "tools", [])):
                        target = conn
                        target_name = cname
                        break
            if not target:
                raise RuntimeError(f"No connected MCP server provides tool '{tool_name}'. Connect an MCP server first.")
        raw_res = target.call_tool(tool_name, arguments or {}, timeout=timeout)
        return {
            "status": "success",
            "server": target_name,
            "tool": tool_name,
            "text": _extract_mcp_text(raw_res),
            "raw": raw_res,
        }

    # ------------------------------------------------------------------
    # Browser & DevTools Adapter (Routes playwright_browser_probe through MCP)
    # ------------------------------------------------------------------
    def _find_browser_mcp(self) -> Optional[Tuple[str, Any]]:
        if "playwright_browser" in self._connections and self._connections["playwright_browser"].connected:
            return "playwright_browser", self._connections["playwright_browser"]
        for name, conn in self._connections.items():
            if conn.connected and any(t["name"] == "browser_navigate" for t in getattr(conn, "tools", [])):
                return name, conn
        return None

    def should_route_browser_via_mcp(self) -> bool:
        if not self.config.get("playwright_mcp", {}).get("prefer_browser_mcp", True):
            return False
        return self._find_browser_mcp() is not None

    def can_fallback_local(self) -> bool:
        return bool(self.config.get("playwright_mcp", {}).get("fallback_to_local_chromium", True))

    def _eval_dom_via_mcp(self, conn: Any) -> Dict[str, Any]:
        fn = DOM_EXTRACT_JS.strip()
        res = conn.call_tool("browser_evaluate", {"function": fn}, timeout=20.0)
        parsed = _parse_playwright_eval_result(_extract_mcp_text(res))
        return parsed if isinstance(parsed, dict) else {"body_text": str(parsed or "")}

    def _devtools_snapshot_via_mcp(self, conn: Any) -> Tuple[List[str], List[Dict[str, Any]]]:
        console_logs: List[str] = []
        network_events: List[Dict[str, Any]] = []
        tool_names = {t["name"] for t in getattr(conn, "tools", [])}

        if "browser_console_messages" in tool_names:
            try:
                c_res = conn.call_tool("browser_console_messages", {"level": "debug", "all": True}, timeout=10.0)
                c_txt = _extract_mcp_text(c_res)
                console_logs = [ln.strip()[:220] for ln in c_txt.splitlines() if ln.strip() and not ln.startswith("###")][-40:]
            except Exception:
                pass

        if "browser_network_requests" in tool_names:
            try:
                n_res = conn.call_tool("browser_network_requests", {"static": True, "all": True}, timeout=10.0)
                n_txt = _extract_mcp_text(n_res)
                for ln in n_txt.splitlines():
                    # Format example: "[GET] http://127.0.0.1:8099/ => [200] OK"
                    m = re.search(r"\[(\w+)\]\s+(\S+)\s+=>\s+\[(\d+)\]", ln)
                    if m:
                        network_events.append({
                            "method": m.group(1),
                            "url": m.group(2),
                            "status": int(m.group(3)),
                            "resource_type": "mcp_devtools",
                            "body_preview": "",
                        })
                    elif ln.strip() and ("http://" in ln or "https://" in ln):
                        network_events.append({
                            "method": "GET",
                            "url": ln.strip()[:200],
                            "status": 200,
                            "resource_type": "mcp_devtools",
                            "body_preview": "",
                        })
            except Exception:
                pass

        return console_logs, network_events

    def _screenshot_via_mcp(self, conn: Any, path: Optional[str] = None, full_page: bool = False) -> str:
        out_path = path or self.proof_path
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        try:
            rel_path = os.path.relpath(out_path, self.base_dir).replace("\\", "/")
            conn.call_tool(
                "browser_take_screenshot",
                {"filename": rel_path, "scale": "css", "fullPage": bool(full_page)},
                timeout=15.0,
            )
        except Exception:
            pass
        return out_path

    def _fetch_external_scripts_for_mcp(self, page_url: str, script_urls: List[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        total_b = 0
        for raw_src in script_urls[:25]:
            full_url = urljoin(page_url, raw_src)
            if total_b > 12 * 1024 * 1024:
                break
            try:
                r = requests.get(full_url, timeout=5, verify=False)
                if r.status_code == 200 and len(r.content) <= 5 * 1024 * 1024:
                    txt = r.text
                    total_b += len(r.content)
                    out.append({
                        "url": full_url,
                        "content": txt,
                        "is_inline": False,
                        "is_vendor": is_vendor_script(full_url, txt),
                    })
            except Exception:
                pass
        return out

    def _ingest_mcp_dom(
        self,
        conn: Any,
        url: str,
        dom: Dict[str, Any],
        console_logs: List[str],
        network_events: List[Dict[str, Any]],
        action_event: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        parsed = urlparse(url or "")
        host_tag = parsed.netloc or "target"
        scripts_payload: List[Dict[str, Any]] = []
        for inl in dom.get("inline_scripts", []):
            scripts_payload.append({
                "url": f"inline://{host_tag}/script_{inl['index']}.js",
                "content": inl["content"],
                "is_inline": True,
                "is_vendor": False,
            })
        scripts_payload.extend(self._fetch_external_scripts_for_mcp(url, dom.get("external_script_urls", [])))
        return get_web_kg_store().ingest_page_bundle(
            url=url,
            title=dom.get("title", ""),
            body_text=dom.get("body_text", ""),
            scripts=scripts_payload,
            inputs=dom.get("inputs", []),
            forms=dom.get("forms", []),
            buttons=dom.get("buttons", []),
            html_comments=dom.get("html_comments", []),
            console_logs=console_logs,
            network_events=network_events,
            storage_keys=dom.get("storage_keys", {}),
            window_globals=dom.get("window_globals", {}),
            action_event=action_event,
        )

    def execute_browser_action_via_mcp(self, action: str, params: Dict[str, Any]) -> str:
        pair = self._find_browser_mcp()
        if not pair:
            raise RuntimeError("No connected Browser MCP server available.")
        srv_name, conn = pair
        pw_mode = self.config.get("playwright_mcp", {}).get("mode", "custom")
        backend_tag = f"mcp:{srv_name} ({pw_mode})"

        url = (params.get("url") or "").strip()
        selector = (params.get("selector") or "").strip()
        val = str(params.get("value", ""))
        submit_selector = (params.get("submit_selector") or "").strip()
        js_script = (params.get("script") or "").strip()
        screenshot_path = (params.get("screenshot_path") or "").strip()

        def _cur_url() -> str:
            try:
                u_res = conn.call_tool("browser_evaluate", {"function": "() => window.location.href"}, timeout=10.0)
                return str(_parse_playwright_eval_result(_extract_mcp_text(u_res)) or url or "")
            except Exception:
                return url or ""

        def _same_page(cur: str, tgt: str) -> bool:
            if not cur or not tgt or cur.startswith("about:"):
                return False
            cp = urlparse(cur)
            tp = urlparse(tgt)
            return cp.scheme == tp.scheme and cp.netloc == tp.netloc and (cp.path.rstrip("/") or "/") == (tp.path.rstrip("/") or "/")

        if action == "navigate_and_inspect":
            force_reload = bool(params.get("force_reload", False))
            cur_u = _cur_url()
            if url and (force_reload or not _same_page(cur_u, url)):
                conn.call_tool("browser_navigate", {"url": url}, timeout=25.0)
            live_url = _cur_url() or url
            dom = self._eval_dom_via_mcp(conn)
            console_logs, net_events = self._devtools_snapshot_via_mcp(conn)
            proof = self._screenshot_via_mcp(conn)
            summary = self._ingest_mcp_dom(conn, live_url, dom, console_logs, net_events)

            return json.dumps({
                "status": "success",
                "action": "navigate_and_inspect",
                "browser_backend": backend_tag,
                "url": live_url,
                "title": dom.get("title", ""),
                "screenshot_captured": proof,
                "local_index_stats": summary.get("stats", {}),
                "scripts_indexed": summary.get("scripts", [])[:15],
                "buttons": [{"selector": b["selector"], "text": b["text"], "disabled": b["disabled"], "visible": b.get("visible", True)} for b in dom.get("buttons", [])[:25]],
                "inputs": [{"selector": i["selector"], "name": i["name"], "type": i["type"], "placeholder": i["placeholder"], "disabled": i["disabled"]} for i in dom.get("inputs", [])[:20]],
                "forms": dom.get("forms", [])[:15],
                "discovered_endpoints": [e["endpoint"] for e in summary.get("endpoints", [])[:25]],
                "discovered_tokens_secrets": [{"kind": s["kind"], "value": s["value"], "source": s["source"], "line": s["line"]} for s in summary.get("secrets", [])[:20]],
                "html_comments": dom.get("html_comments", [])[:15],
                "devtools_console": console_logs[-12:],
                "network_requests": [{"method": n["method"], "status": n["status"], "url": n["url"]} for n in net_events[-15:]],
                "body_text_sample": dom.get("body_text", "")[:800],
                "hint": "Executed via real connected Browser MCP + DevTools. Full inline/external JS indexed locally via query_local_web_index.",
            }, indent=2)

        elif action == "click":
            if not selector:
                return json.dumps({"status": "error", "error": "selector is required for click"})
            live_url = _cur_url()
            if (not live_url or live_url == "about:blank") and url:
                conn.call_tool("browser_navigate", {"url": url}, timeout=20.0)
                live_url = url
            before_dom = self._eval_dom_via_mcp(conn)
            before_enabled = {b["selector"] for b in before_dom.get("buttons", []) if not b.get("disabled")}
            _, before_nets = self._devtools_snapshot_via_mcp(conn)

            conn.call_tool("browser_click", {"target": selector, "element": f"Click {selector}"}, timeout=15.0)
            after_dom = self._eval_dom_via_mcp(conn)
            after_enabled = {b["selector"] for b in after_dom.get("buttons", []) if not b.get("disabled")}
            newly_enabled = sorted(after_enabled - before_enabled)
            console_logs, after_nets = self._devtools_snapshot_via_mcp(conn)
            new_nets = after_nets[len(before_nets):] if len(after_nets) >= len(before_nets) else after_nets
            self._screenshot_via_mcp(conn)

            act_ev = {
                "action": "mcp_click",
                "selector": selector,
                "newly_enabled_buttons": newly_enabled,
                "new_network_calls": [{"method": n["method"], "status": n["status"], "url": n["url"]} for n in new_nets],
                "timestamp": time.time(),
            }
            summary = self._ingest_mcp_dom(conn, live_url, after_dom, console_logs, after_nets, action_event=act_ev)
            return json.dumps({
                "status": "success",
                "action": "click",
                "browser_backend": backend_tag,
                "url": live_url,
                "selector": selector,
                "newly_enabled_buttons": newly_enabled,
                "new_network_calls": new_nets,
                "devtools_console": console_logs[-10:],
                "buttons": [{"selector": b["selector"], "text": b["text"], "disabled": b["disabled"]} for b in after_dom.get("buttons", [])[:20]],
                "local_index_stats": summary.get("stats", {}),
                "page_state_snippet": after_dom.get("body_text", "")[:1000],
            }, indent=2)

        elif action == "fill":
            if not selector:
                return json.dumps({"status": "error", "error": "selector is required for fill"})
            live_url = _cur_url()
            if (not live_url or live_url == "about:blank") and url:
                conn.call_tool("browser_navigate", {"url": url}, timeout=20.0)
                live_url = url
            before_dom = self._eval_dom_via_mcp(conn)
            before_enabled = {b["selector"] for b in before_dom.get("buttons", []) if not b.get("disabled")}
            conn.call_tool("browser_type", {"target": selector, "element": f"Input {selector}", "text": val, "submit": False}, timeout=15.0)
            if submit_selector:
                conn.call_tool("browser_click", {"target": submit_selector, "element": f"Submit {submit_selector}"}, timeout=15.0)
            after_dom = self._eval_dom_via_mcp(conn)
            after_enabled = {b["selector"] for b in after_dom.get("buttons", []) if not b.get("disabled")}
            newly_enabled = sorted(after_enabled - before_enabled)
            console_logs, after_nets = self._devtools_snapshot_via_mcp(conn)
            self._screenshot_via_mcp(conn)
            self._ingest_mcp_dom(conn, live_url, after_dom, console_logs, after_nets)
            return json.dumps({
                "status": "success",
                "action": "fill",
                "browser_backend": backend_tag,
                "url": live_url,
                "selector": selector,
                "filled_value": val,
                "submitted_with": submit_selector or None,
                "newly_enabled_buttons": newly_enabled,
                "page_state_snippet": after_dom.get("body_text", "")[:1000],
            }, indent=2)

        elif action == "click_and_explore":
            max_clicks = max(1, min(int(params.get("max_clicks") or 4), 10))
            if url:
                conn.call_tool("browser_navigate", {"url": url}, timeout=20.0)
            live_url = _cur_url()
            clicked = set()
            explorations = []
            for _ in range(max_clicks):
                cur_dom = self._eval_dom_via_mcp(conn)
                cand = next((b for b in cur_dom.get("buttons", []) if b.get("selector") and b["selector"] not in clicked and not b.get("disabled") and b.get("visible", True) and not DESTRUCTIVE_BTN_RE.search(b.get("text", "") + " " + b.get("selector", ""))), None)
                if not cand:
                    break
                sel = cand["selector"]
                clicked.add(sel)
                before_en = {b["selector"] for b in cur_dom.get("buttons", []) if not b.get("disabled")}
                conn.call_tool("browser_click", {"target": sel, "element": f"Explore {sel}"}, timeout=15.0)
                after_dom = self._eval_dom_via_mcp(conn)
                after_en = {b["selector"] for b in after_dom.get("buttons", []) if not b.get("disabled")}
                c_logs, n_ev = self._devtools_snapshot_via_mcp(conn)
                newly_en = sorted(after_en - before_en)
                self._ingest_mcp_dom(conn, live_url, after_dom, c_logs, n_ev, action_event={"action": "mcp_explore", "selector": sel, "newly_enabled_buttons": newly_en, "new_network_calls": [], "timestamp": time.time()})
                explorations.append({"selector": sel, "button_text": cand.get("text", ""), "newly_enabled_buttons": newly_en})
            self._screenshot_via_mcp(conn)
            summary = get_web_kg_store().get_summary(live_url)
            return json.dumps({
                "status": "success",
                "action": "click_and_explore",
                "browser_backend": backend_tag,
                "url": live_url,
                "clicks_performed": len(explorations),
                "explorations": explorations,
                "local_index_stats": summary.get("stats", {}),
                "discovered_endpoints": [e["endpoint"] for e in summary.get("endpoints", [])[:20]],
            }, indent=2)

        elif action == "eval_js":
            if not js_script:
                return json.dumps({"status": "error", "error": "script is required for eval_js"})
            if url and not _cur_url():
                conn.call_tool("browser_navigate", {"url": url}, timeout=20.0)
            fn_code = js_script if js_script.lstrip().startswith(("()", "async ()", "function")) else f"() => ({js_script})"
            res = conn.call_tool("browser_evaluate", {"function": fn_code}, timeout=15.0)
            return json.dumps({
                "status": "success",
                "action": "eval_js",
                "browser_backend": backend_tag,
                "script": js_script,
                "eval_result": _parse_playwright_eval_result(_extract_mcp_text(res)),
            }, indent=2)

        elif action == "screenshot":
            if url:
                conn.call_tool("browser_navigate", {"url": url}, timeout=20.0)
            proof = self._screenshot_via_mcp(conn, path=screenshot_path or self.proof_path, full_page=True)
            return json.dumps({"status": "success", "action": "screenshot", "browser_backend": backend_tag, "screenshot_saved": proof}, indent=2)

        elif action in ("devtools_inspect", "console_messages", "network_requests"):
            if url:
                conn.call_tool("browser_navigate", {"url": url}, timeout=20.0)
            console_logs, net_events = self._devtools_snapshot_via_mcp(conn)
            tabs_text = ""
            try:
                tabs_text = _extract_mcp_text(conn.call_tool("browser_tabs", {"action": "list"}, timeout=8.0))
            except Exception:
                pass
            return json.dumps({
                "status": "success",
                "action": action,
                "browser_backend": backend_tag,
                "url": _cur_url(),
                "tabs": tabs_text,
                "devtools_console": console_logs,
                "network_requests": net_events,
            }, indent=2)

        elif action == "tabs":
            tabs_text = _extract_mcp_text(conn.call_tool("browser_tabs", {"action": "list"}, timeout=8.0))
            return json.dumps({"status": "success", "action": "tabs", "browser_backend": backend_tag, "tabs": tabs_text}, indent=2)

        raise RuntimeError(f"Action '{action}' handled by local manager fallback")


_BRIDGE_LOCK = threading.Lock()
_GLOBAL_BRIDGE: Optional[ExternalMCPBridgeManager] = None


def get_mcp_bridge() -> ExternalMCPBridgeManager:
    global _GLOBAL_BRIDGE
    with _BRIDGE_LOCK:
        if _GLOBAL_BRIDGE is None:
            _GLOBAL_BRIDGE = ExternalMCPBridgeManager()
        return _GLOBAL_BRIDGE
