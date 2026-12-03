"""
TShark (Wireshark CLI) Deep PCAP & Network Forensics Integration.

Provides automated protocol hierarchy, TCP/UDP stream reassembly, HTTP object
carving, DNS exfiltration decoding, ICMP payload extraction, USB HID keystroke
decoding, custom Wireshark display filtering, secret/flag hunting, and local
vector/knowledge-graph indexing so huge packet captures never overflow LLM tokens.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from local_web_kg import get_web_kg_store

MAX_PCAP_DOWNLOAD_BYTES = 25 * 1024 * 1024
DEFAULT_TIMEOUT_S = 20

PCAP_EXTENSIONS = (".pcap", ".pcapng", ".cap")
PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)

FLAG_RE = re.compile(r"((?:HQX|flag|CTF|picoCTF|hackquest)\{[^\}\r\n\t ]{1,140}\})", re.IGNORECASE)
TOKEN_SECRET_PATTERNS = [
    ("ctf_token", re.compile(r"\b([A-Z0-9]{2,12}_(?:INIT|KEY|TOKEN|SECRET|ADMIN|SIGNATURE|PASS|FLAG|V3CT0R)[A-Z0-9_\-!]{1,80})")),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("jwt_token", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,80}\.[A-Za-z0-9_\-]{10,120}\.[A-Za-z0-9_\-]{0,120})\b")),
    ("http_auth", re.compile(r"Authorization:\s*(Basic|Bearer)\s+([A-Za-z0-9+/=._\-]+)", re.IGNORECASE)),
    ("cleartext_login", re.compile(r"(?:^|\n|\r|&|\?)(?:USER|PASS)\s+(\S{3,100})|\b(?:password|passwd|secret|api_key)\s*[:=]\s*([^\r\n&'\"\s]{3,100})", re.IGNORECASE)),
]

# Standard USB HID Keyboard Boot Protocol Usage IDs (0x04..0x38)
_USB_HID_NORMAL = {
    0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f",
    0x0A: "g", 0x0B: "h", 0x0C: "i", 0x0D: "j", 0x0E: "k", 0x0F: "l",
    0x10: "m", 0x11: "n", 0x12: "o", 0x13: "p", 0x14: "q", 0x15: "r",
    0x16: "s", 0x17: "t", 0x18: "u", 0x19: "v", 0x1A: "w", 0x1B: "x",
    0x1C: "y", 0x1D: "z",
    0x1E: "1", 0x1F: "2", 0x20: "3", 0x21: "4", 0x22: "5",
    0x23: "6", 0x24: "7", 0x25: "8", 0x26: "9", 0x27: "0",
    0x28: "\n", 0x29: "[ESC]", 0x2A: "[BS]", 0x2B: "\t", 0x2C: " ",
    0x2D: "-", 0x2E: "=", 0x2F: "[", 0x30: "]", 0x31: "\\",
    0x33: ";", 0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".", 0x38: "/",
}

_USB_HID_SHIFT = {
    0x04: "A", 0x05: "B", 0x06: "C", 0x07: "D", 0x08: "E", 0x09: "F",
    0x0A: "G", 0x0B: "H", 0x0C: "I", 0x0D: "J", 0x0E: "K", 0x0F: "L",
    0x10: "M", 0x11: "N", 0x12: "O", 0x13: "P", 0x14: "Q", 0x15: "R",
    0x16: "S", 0x17: "T", 0x18: "U", 0x19: "V", 0x1A: "W", 0x1B: "X",
    0x1C: "Y", 0x1D: "Z",
    0x1E: "!", 0x1F: "@", 0x20: "#", 0x21: "$", 0x22: "%",
    0x23: "^", 0x24: "&", 0x25: "*", 0x26: "(", 0x27: ")",
    0x28: "\n", 0x29: "[ESC]", 0x2A: "[BS]", 0x2B: "\t", 0x2C: " ",
    0x2D: "_", 0x2E: "+", 0x2F: "{", 0x30: "}", 0x31: "|",
    0x33: ":", 0x34: "\"", 0x35: "~", 0x36: "<", 0x37: ">", 0x38: "?",
}


def find_tshark_path() -> Optional[str]:
    """Discovers tshark executable cleanly across Windows and Unix paths."""
    env_path = os.getenv("TSHARK_PATH", "").strip()
    if env_path and os.path.isfile(env_path):
        return env_path
    which_path = shutil.which("tshark")
    if which_path:
        return which_path
    candidates = [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
        "/opt/homebrew/bin/tshark",
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def is_pcap_file(file_path: str) -> bool:
    if not file_path or not os.path.isfile(file_path):
        return False
    if file_path.lower().endswith(PCAP_EXTENSIONS):
        return True
    try:
        with open(file_path, "rb") as f:
            magic = f.read(4)
        return magic in PCAP_MAGICS
    except Exception:
        return False


def _decode_usb_hid_reports(hex_lines: List[str]) -> str:
    """Decodes 8-byte USB HID boot keyboard reports (or 4-byte variants) into typed text."""
    chars: List[str] = []
    prev_keys = set()
    for raw in hex_lines:
        clean = raw.strip().replace(":", "").replace(" ", "")
        if len(clean) < 16 or not re.fullmatch(r"[0-9a-fA-F]+", clean):
            # Also try last 16 hex chars if prefixed by USBPcap urb header
            if len(clean) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", clean):
                clean = clean[-16:]
            else:
                continue
        if len(clean) > 16:
            clean = clean[-16:]
        try:
            data = bytes.fromhex(clean)
        except Exception:
            continue
        mod = data[0]
        shift = bool(mod & 0x22)  # Left/Right Shift
        cur_keys = {k for k in data[2:8] if k != 0}
        new_keys = [k for k in data[2:8] if k != 0 and k not in prev_keys]
        for k in new_keys:
            if k == 0x2A and chars:
                chars.pop()
                continue
            mapping = _USB_HID_SHIFT if shift else _USB_HID_NORMAL
            ch = mapping.get(k)
            if ch:
                chars.append(ch)
        prev_keys = cur_keys
    return "".join(chars)


def _scan_text_findings(text: str, source: str, flags_out: List[str], secrets_out: List[Dict[str, Any]]) -> None:
    if not text:
        return
    for fl in FLAG_RE.findall(text):
        if fl not in flags_out:
            flags_out.append(fl)
    seen = {(s["kind"], s["value"]) for s in secrets_out}
    for kind, pat in TOKEN_SECRET_PATTERNS:
        for m in pat.finditer(text):
            if kind == "http_auth":
                auth_scheme, tok = m.group(1), m.group(2)
                decoded = ""
                if auth_scheme.lower() == "basic":
                    try:
                        decoded = base64.b64decode(tok + "==").decode("utf-8", errors="ignore")
                    except Exception:
                        pass
                val = f"{auth_scheme} {tok}" + (f" (decoded: {decoded})" if decoded else "")
            else:
                val = next((g for g in m.groups() if g), "").strip()
            if val and (kind, val) not in seen and len(secrets_out) < 50:
                seen.add((kind, val))
                secrets_out.append({"kind": kind, "value": val, "source": source})


def _try_decode_ascii_hex_or_b64(val: str) -> Optional[str]:
    v = val.strip()
    if len(v) >= 6 and len(v) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", v):
        try:
            raw = bytes.fromhex(v)
            if sum(32 <= b <= 126 or b in (9, 10, 13) for b in raw) / max(1, len(raw)) > 0.8:
                return raw.decode("utf-8", errors="ignore")
        except Exception:
            pass
    if len(v) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", v):
        try:
            pad = v + "=" * (-len(v) % 4)
            raw = base64.urlsafe_b64decode(pad.encode("ascii"))
            if raw and sum(32 <= b <= 126 or b in (9, 10, 13) for b in raw) / len(raw) > 0.85:
                return raw.decode("utf-8", errors="ignore")
        except Exception:
            pass
    return None


class TSharkAnalyzer:
    """Unified Wireshark TShark PCAP/PCAPNG dissector with local knowledge-graph indexing."""

    def __init__(self, base_dir: Optional[str] = None):
        self.base_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
        self.objects_root = os.path.join(self.base_dir, "tshark_objects")
        self.downloads_dir = os.path.join(self.base_dir, "challenges", "apex_gauntlet", "artifacts")
        os.makedirs(self.objects_root, exist_ok=True)
        os.makedirs(self.downloads_dir, exist_ok=True)
        self._lock = threading.RLock()
        self._cache: Dict[str, Dict[str, Any]] = {}

    def get_version(self) -> Dict[str, Any]:
        exe = find_tshark_path()
        if not exe:
            return {"installed": False, "path": None, "version": None}
        try:
            res = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=6)
            first_line = (res.stdout or res.stderr or "").splitlines()[0] if (res.stdout or res.stderr) else ""
            return {"installed": True, "path": exe, "version": first_line}
        except Exception as err:
            return {"installed": True, "path": exe, "version": str(err)}

    def _run_tshark(
        self,
        args: List[str],
        pcap_path: str,
        tls_keylog_file: Optional[str] = None,
        timeout: int = DEFAULT_TIMEOUT_S,
    ) -> str:
        exe = find_tshark_path()
        if not exe:
            raise RuntimeError("tshark executable not found. Install Wireshark/TShark or set TSHARK_PATH.")
        cmd = [exe, "-r", pcap_path]
        if tls_keylog_file and os.path.isfile(tls_keylog_file):
            cmd += ["-o", f"tls.keylog_file:{tls_keylog_file}"]
        cmd += args
        res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return (res.stdout or "").strip()

    def resolve_pcap_input(self, file_path: Optional[str] = None, url: Optional[str] = None) -> str:
        if file_path:
            fp = os.path.abspath(file_path.strip())
            if os.path.isfile(fp):
                return fp
            # Also try relative to base_dir
            rel = os.path.abspath(os.path.join(self.base_dir, file_path.strip()))
            if os.path.isfile(rel):
                return rel
            raise FileNotFoundError(f"PCAP file not found: {file_path}")

        if url:
            clean_url = url.strip()
            resp = requests.get(clean_url, timeout=15, verify=False)
            resp.raise_for_status()
            if len(resp.content) > MAX_PCAP_DOWNLOAD_BYTES:
                raise ValueError(f"PCAP exceeds {MAX_PCAP_DOWNLOAD_BYTES // (1024 * 1024)} MB safety cap.")
            cd = resp.headers.get("content-disposition", "")
            cd_match = re.search(r'filename="?([^";\r\n]+)"?', cd, re.IGNORECASE)
            parsed = urlparse(clean_url)
            base_name = (cd_match.group(1).strip() if cd_match else os.path.basename(parsed.path)) or "downloaded_capture.pcap"
            safe_name = re.sub(r"[^A-Za-z0-9._\-]", "_", base_name)
            if not safe_name.lower().endswith(PCAP_EXTENSIONS):
                safe_name += ".pcap"
            dest = os.path.join(self.downloads_dir, safe_name)
            with open(dest, "wb") as f:
                f.write(resp.content)
            return dest

        raise ValueError("Provide either 'file_path' or 'url' to analyze a PCAP.")

    # ------------------------------------------------------------------
    # Core Dissection Methods
    # ------------------------------------------------------------------
    def _parse_protocol_hierarchy(self, phs_text: str) -> List[Dict[str, Any]]:
        protos: List[Dict[str, Any]] = []
        for line in phs_text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_\-.]+)\s+frames:(\d+)\s+bytes:(\d+)", line)
            if m:
                protos.append({
                    "protocol": m.group(1),
                    "frames": int(m.group(2)),
                    "bytes": int(m.group(3)),
                })
        return protos

    def _parse_conversations(self, conv_text: str) -> List[Dict[str, Any]]:
        convs: List[Dict[str, Any]] = []
        for line in conv_text.splitlines():
            m = re.match(r"^\s*(\S+)\s+<->\s+(\S+)\s+(\d+)\s+\d+\s+\w+\s+(\d+)\s+\d+\s+\w+\s+(\d+)", line)
            if m:
                convs.append({
                    "endpoint_a": m.group(1),
                    "endpoint_b": m.group(2),
                    "frames_a_to_b": int(m.group(4)),
                    "frames_b_to_a": int(m.group(3)),
                    "total_frames": int(m.group(5)),
                })
        return convs

    def _follow_streams(
        self,
        pcap_path: str,
        proto: str = "tcp",
        max_streams: int = 8,
        tls_keylog_file: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        streams: List[Dict[str, Any]] = []
        for idx in range(max_streams):
            try:
                raw = self._run_tshark(["-q", "-z", f"follow,{proto},ascii,{idx}"], pcap_path, tls_keylog_file=tls_keylog_file)
            except Exception:
                break
            if not raw or "Node 0:" not in raw:
                break
            lines = raw.splitlines()
            # Strip tshark header/footer dividers cleanly
            body_lines: List[str] = []
            node_0 = ""
            node_1 = ""
            in_body = False
            for ln in lines:
                if ln.startswith("Node 0:"):
                    node_0 = ln.split(":", 1)[1].strip()
                elif ln.startswith("Node 1:"):
                    node_1 = ln.split(":", 1)[1].strip()
                    in_body = True
                elif ln.startswith("======="):
                    continue
                elif in_body:
                    # Skip pure numeric byte-length markers inserted by follow,tcp,ascii if followed by payload? Keep for context cleanly
                    body_lines.append(ln)
            payload_text = "\n".join(body_lines).strip()
            streams.append({
                "protocol": proto,
                "stream_index": idx,
                "node_0": node_0,
                "node_1": node_1,
                "length": len(payload_text),
                "preview": payload_text[:1800],
                "full_text": payload_text,
            })
        return streams

    def _export_http_objects(self, pcap_path: str, tls_keylog_file: Optional[str] = None) -> List[Dict[str, Any]]:
        file_hash = hashlib.sha1(os.path.abspath(pcap_path).encode("utf-8", errors="ignore")).hexdigest()[:12]
        obj_dir = os.path.join(self.objects_root, file_hash, "http")
        if os.path.exists(obj_dir):
            shutil.rmtree(obj_dir, ignore_errors=True)
        os.makedirs(obj_dir, exist_ok=True)
        try:
            self._run_tshark(["-q", "--export-objects", f"http,{obj_dir}"], pcap_path, tls_keylog_file=tls_keylog_file)
        except Exception:
            return []

        exported: List[Dict[str, Any]] = []
        for fn in sorted(os.listdir(obj_dir)):
            full = os.path.join(obj_dir, fn)
            if not os.path.isfile(full):
                continue
            with open(full, "rb") as f:
                raw = f.read()
            text_preview = raw.decode("utf-8", errors="replace")[:1500]
            exported.append({
                "filename": fn,
                "saved_path": full,
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "text_preview": text_preview,
            })
        return exported

    def _extract_http_requests(self, pcap_path: str, tls_keylog_file: Optional[str] = None) -> List[Dict[str, Any]]:
        try:
            out = self._run_tshark(
                [
                    "-Y", "http.request or http.response",
                    "-T", "fields",
                    "-e", "frame.number",
                    "-e", "ip.src",
                    "-e", "ip.dst",
                    "-e", "http.request.method",
                    "-e", "http.host",
                    "-e", "http.request.uri",
                    "-e", "http.response.code",
                    "-e", "http.authorization",
                    "-e", "http.cookie",
                    "-e", "http.set_cookie",
                ],
                pcap_path,
                tls_keylog_file=tls_keylog_file,
            )
        except Exception:
            return []
        items: List[Dict[str, Any]] = []
        for line in out.splitlines()[:60]:
            parts = line.split("\t")
            while len(parts) < 10:
                parts.append("")
            items.append({
                "frame": parts[0],
                "src": parts[1],
                "dst": parts[2],
                "method": parts[3],
                "host": parts[4],
                "uri": parts[5],
                "status": parts[6],
                "authorization": parts[7],
                "cookie": parts[8],
                "set_cookie": parts[9],
            })
        return items

    def _extract_dns(self, pcap_path: str, tls_keylog_file: Optional[str] = None) -> Dict[str, Any]:
        try:
            out = self._run_tshark(
                [
                    "-Y", "dns",
                    "-T", "fields",
                    "-e", "frame.number",
                    "-e", "ip.src",
                    "-e", "dns.qry.name",
                    "-e", "dns.qry.type",
                    "-e", "dns.txt",
                    "-e", "dns.a",
                ],
                pcap_path,
                tls_keylog_file=tls_keylog_file,
            )
        except Exception:
            return {"queries": [], "exfil_candidates": [], "decoded_payload": ""}

        queries: List[Dict[str, Any]] = []
        seen_names = set()
        exfil_labels: List[str] = []
        txt_records: List[str] = []

        for line in out.splitlines()[:200]:
            parts = line.split("\t")
            while len(parts) < 6:
                parts.append("")
            qname = parts[2].strip().rstrip(".")
            if qname and qname not in seen_names:
                seen_names.add(qname)
                queries.append({
                    "frame": parts[0],
                    "src": parts[1],
                    "query": qname,
                    "qtype": parts[3],
                    "txt": parts[4],
                    "a": parts[5],
                })
                first_label = qname.split(".")[0]
                if len(first_label) >= 8 and (
                    re.fullmatch(r"[0-9a-fA-F]+", first_label)
                    or re.fullmatch(r"[A-Za-z0-9+/=_-]+", first_label)
                ):
                    decoded_chunk = _try_decode_ascii_hex_or_b64(first_label)
                    if decoded_chunk or len(first_label) >= 16:
                        exfil_labels.append(first_label)
            if parts[4]:
                txt_records.append(parts[4])

        combined_decoded = ""
        if exfil_labels:
            joined = "".join(exfil_labels)
            combined_decoded = _try_decode_ascii_hex_or_b64(joined) or ""
            if not combined_decoded:
                piece_decodes = [d for lbl in exfil_labels if (d := _try_decode_ascii_hex_or_b64(lbl))]
                combined_decoded = "".join(piece_decodes)

        return {
            "queries": queries[:60],
            "exfil_labels": exfil_labels[:40],
            "decoded_payload": combined_decoded[:1200],
            "txt_records": txt_records[:25],
        }

    def _extract_icmp(self, pcap_path: str, tls_keylog_file: Optional[str] = None) -> List[Dict[str, Any]]:
        try:
            out = self._run_tshark(
                ["-Y", "icmp", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst", "-e", "icmp.type", "-e", "data.data"],
                pcap_path,
                tls_keylog_file=tls_keylog_file,
            )
        except Exception:
            return []
        rows: List[Dict[str, Any]] = []
        combined_ascii: List[str] = []
        for line in out.splitlines()[:100]:
            parts = line.split("\t")
            while len(parts) < 5:
                parts.append("")
            hex_data = parts[4].replace(":", "").strip()
            decoded = _try_decode_ascii_hex_or_b64(hex_data) if hex_data else None
            if decoded:
                combined_ascii.append(decoded)
            if hex_data or parts[3]:
                rows.append({
                    "frame": parts[0],
                    "src": parts[1],
                    "dst": parts[2],
                    "icmp_type": parts[3],
                    "data_hex": hex_data[:120],
                    "decoded": decoded or "",
                })
        if combined_ascii and rows:
            rows.append({"combined_icmp_decoded": "".join(combined_ascii)[:1200]})
        return rows[:40]

    def _extract_usb_hid(self, pcap_path: str, tls_keylog_file: Optional[str] = None) -> str:
        for field_name in ("usbhid.data", "usb.capdata"):
            try:
                out = self._run_tshark(
                    ["-Y", field_name, "-T", "fields", "-e", field_name],
                    pcap_path,
                    tls_keylog_file=tls_keylog_file,
                )
            except Exception:
                continue
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            if lines:
                decoded = _decode_usb_hid_reports(lines)
                if decoded.strip():
                    return decoded[:1500]
        return ""

    def _query_packets(
        self,
        pcap_path: str,
        display_filter: Optional[str] = None,
        custom_fields: Optional[List[str]] = None,
        max_packets: int = 40,
        tls_keylog_file: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        fields = custom_fields or [
            "frame.number",
            "frame.time_relative",
            "ip.src",
            "ip.dst",
            "_ws.col.Protocol",
            "frame.len",
            "_ws.col.Info",
        ]
        args = ["-c", str(max(1, min(int(max_packets or 40), 200)))]
        if display_filter:
            args += ["-Y", display_filter]
        args += ["-T", "fields"]
        for fld in fields:
            args += ["-e", fld]
        try:
            out = self._run_tshark(args, pcap_path, tls_keylog_file=tls_keylog_file)
        except Exception:
            return []
        rows: List[Dict[str, Any]] = []
        for ln in out.splitlines():
            parts = ln.split("\t")
            while len(parts) < len(fields):
                parts.append("")
            rows.append({fields[i]: parts[i] for i in range(len(fields))})
        return rows

    def _index_pcap_into_kg(self, pcap_path: str, report: Dict[str, Any], full_streams: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Indexes extracted streams & objects into LocalWebKnowledgeGraphStore for token-free search."""
        file_name = os.path.basename(pcap_path)
        file_hash = hashlib.sha1(os.path.abspath(pcap_path).encode("utf-8", errors="ignore")).hexdigest()[:12]
        origin_url = f"pcap://{file_hash}/{file_name}"

        scripts: List[Dict[str, Any]] = []
        for s in full_streams:
            if s.get("full_text"):
                scripts.append({
                    "url": f"stream://{file_name}/{s['protocol']}_{s['stream_index']}",
                    "content": s["full_text"],
                    "is_inline": False,
                    "is_vendor": False,
                })
        for obj in report.get("exported_objects", []):
            if obj.get("text_preview"):
                scripts.append({
                    "url": f"object://{file_name}/{obj['filename']}",
                    "content": obj["text_preview"],
                    "is_inline": False,
                    "is_vendor": False,
                })

        network_events = [
            {
                "url": f"http://{r.get('host', r.get('dst', 'host'))}{r.get('uri', '')}",
                "method": r.get("method") or "HTTP",
                "status": int(r["status"]) if str(r.get("status", "")).isdigit() else 200,
                "resource_type": "pcap_http",
                "body_preview": f"auth={r.get('authorization', '')} cookie={r.get('cookie', '')}".strip(),
            }
            for r in report.get("http_requests", [])
        ]

        summary_text = json.dumps({
            "file": file_name,
            "protocols": report.get("protocol_hierarchy", []),
            "flags_found": report.get("flags_found", []),
            "secrets_found": report.get("secrets_found", []),
            "dns_decoded": report.get("dns", {}).get("decoded_payload", ""),
            "usb_keystrokes": report.get("usb_keystrokes_decoded", ""),
        }, indent=2)

        return get_web_kg_store().ingest_page_bundle(
            url=origin_url,
            title=f"PCAP Capture: {file_name}",
            body_text=summary_text[:2500],
            scripts=scripts,
            network_events=network_events,
        )

    # ------------------------------------------------------------------
    # Public API & Dispatch
    # ------------------------------------------------------------------
    def analyze(
        self,
        file_path: Optional[str] = None,
        url: Optional[str] = None,
        display_filter: Optional[str] = None,
        max_packets: int = 50,
        follow_streams_limit: int = 8,
        tls_keylog_file: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            ver = self.get_version()
            if not ver["installed"]:
                return {"status": "error", "error": "TShark executable not found on system."}

            pcap_path = self.resolve_pcap_input(file_path=file_path, url=url)
            if not is_pcap_file(pcap_path):
                return {"status": "error", "error": f"File does not appear to be a valid PCAP/PCAPNG capture: {pcap_path}"}

            t0 = time.perf_counter()
            phs_raw = self._run_tshark(["-q", "-z", "io,phs"], pcap_path, tls_keylog_file=tls_keylog_file)
            conv_tcp_raw = self._run_tshark(["-q", "-z", "conv,tcp"], pcap_path, tls_keylog_file=tls_keylog_file)
            conv_udp_raw = self._run_tshark(["-q", "-z", "conv,udp"], pcap_path, tls_keylog_file=tls_keylog_file)

            protocols = self._parse_protocol_hierarchy(phs_raw)
            proto_names = {p["protocol"].lower() for p in protocols}
            total_frames = protocols[0]["frames"] if protocols else 0

            tcp_convs = self._parse_conversations(conv_tcp_raw)
            udp_convs = self._parse_conversations(conv_udp_raw)

            tcp_streams_full = self._follow_streams(
                pcap_path,
                proto="tcp",
                max_streams=min(max(len(tcp_convs), 1), follow_streams_limit) if ("tcp" in proto_names or not protocols) else 0,
                tls_keylog_file=tls_keylog_file,
            )
            udp_streams_full = (
                self._follow_streams(
                    pcap_path,
                    proto="udp",
                    max_streams=min(max(len(udp_convs), 1), 4),
                    tls_keylog_file=tls_keylog_file,
                )
                if "udp" in proto_names and "dns" not in proto_names
                else []
            )

            http_requests = self._extract_http_requests(pcap_path, tls_keylog_file=tls_keylog_file) if "http" in proto_names else []
            exported_objects = self._export_http_objects(pcap_path, tls_keylog_file=tls_keylog_file) if "http" in proto_names else []
            dns_info = self._extract_dns(pcap_path, tls_keylog_file=tls_keylog_file) if "dns" in proto_names else {"queries": [], "exfil_labels": [], "decoded_payload": "", "txt_records": []}
            icmp_rows = self._extract_icmp(pcap_path, tls_keylog_file=tls_keylog_file) if "icmp" in proto_names else []
            usb_text = self._extract_usb_hid(pcap_path, tls_keylog_file=tls_keylog_file) if ("usb" in proto_names or "usbhid" in proto_names) else ""
            packet_rows = self._query_packets(
                pcap_path,
                display_filter=display_filter,
                max_packets=max_packets,
                tls_keylog_file=tls_keylog_file,
            )

            flags_found: List[str] = []
            secrets_found: List[Dict[str, Any]] = []

            for s in tcp_streams_full + udp_streams_full:
                _scan_text_findings(s.get("full_text", ""), f"{s['protocol']}_stream_{s['stream_index']}", flags_found, secrets_found)
            for obj in exported_objects:
                _scan_text_findings(obj.get("text_preview", ""), f"http_object:{obj['filename']}", flags_found, secrets_found)
            for req in http_requests:
                _scan_text_findings(
                    f"Authorization: {req.get('authorization', '')}\nCookie: {req.get('cookie', '')}\n{req.get('uri', '')}",
                    f"http_frame_{req.get('frame')}",
                    flags_found,
                    secrets_found,
                )
            if dns_info.get("decoded_payload"):
                _scan_text_findings(dns_info["decoded_payload"], "dns_exfil_decoded", flags_found, secrets_found)
            for txt in dns_info.get("txt_records", []):
                _scan_text_findings(txt, "dns_txt", flags_found, secrets_found)
            for row in icmp_rows:
                _scan_text_findings(row.get("decoded") or row.get("combined_icmp_decoded", ""), "icmp_payload", flags_found, secrets_found)
            if usb_text:
                _scan_text_findings(usb_text, "usb_hid_keystrokes", flags_found, secrets_found)

            all_streams_full = tcp_streams_full + udp_streams_full
            streams_compact = [
                {k: v for k, v in s.items() if k != "full_text"}
                for s in all_streams_full
            ]

            report: Dict[str, Any] = {
                "status": "flag_found" if flags_found else "success",
                "tshark_version": ver["version"],
                "file_path": pcap_path,
                "filename": os.path.basename(pcap_path),
                "file_size_bytes": os.path.getsize(pcap_path),
                "total_packets": total_frames,
                "elapsed_seconds": round(time.perf_counter() - t0, 3),
                "protocol_hierarchy": protocols,
                "tcp_conversations": tcp_convs[:25],
                "udp_conversations": udp_convs[:25],
                "flags_found": flags_found,
                "secrets_found": secrets_found,
                "http_requests": http_requests[:30],
                "exported_objects": exported_objects[:20],
                "streams": streams_compact,
                "dns": dns_info,
                "icmp": icmp_rows[:20],
                "usb_keystrokes_decoded": usb_text,
                "packet_rows": packet_rows[:40],
                "pcap_kg_origin": f"pcap://{hashlib.sha1(os.path.abspath(pcap_path).encode('utf-8', errors='ignore')).hexdigest()[:12]}/{os.path.basename(pcap_path)}",
            }

            try:
                kg_summary = self._index_pcap_into_kg(pcap_path, report, all_streams_full)
                report["local_kg_stats"] = kg_summary.get("stats", {})
            except Exception:
                report["local_kg_stats"] = {}

            self._cache[os.path.abspath(pcap_path)] = {
                "report": report,
                "full_streams": all_streams_full,
            }
            return report

    def dispatch(self, action: str, params: Optional[Dict[str, Any]] = None) -> str:
        p = dict(params or {})
        act = (action or "analyze").lower().strip()
        file_path = p.get("file_path")
        url = p.get("url")
        tls_keylog_file = p.get("tls_keylog_file")

        try:
            if act in ("analyze", "overview", "inspect"):
                res = self.analyze(
                    file_path=file_path,
                    url=url,
                    display_filter=p.get("display_filter"),
                    max_packets=int(p.get("max_packets") or 50),
                    follow_streams_limit=int(p.get("follow_streams_limit") or 8),
                    tls_keylog_file=tls_keylog_file,
                )
                return json.dumps(res, indent=2)

            pcap_path = self.resolve_pcap_input(file_path=file_path, url=url)

            if act == "filter":
                df = (p.get("display_filter") or "").strip()
                fields = p.get("fields")
                if isinstance(fields, str):
                    fields = [f.strip() for f in fields.split(",") if f.strip()]
                rows = self._query_packets(
                    pcap_path,
                    display_filter=df or None,
                    custom_fields=fields,
                    max_packets=int(p.get("max_packets") or 60),
                    tls_keylog_file=tls_keylog_file,
                )
                return json.dumps({
                    "status": "success",
                    "action": "filter",
                    "file_path": pcap_path,
                    "display_filter": df,
                    "matched_count": len(rows),
                    "packets": rows,
                }, indent=2)

            elif act == "follow_stream":
                proto = (p.get("protocol") or "tcp").lower().strip()
                if proto not in ("tcp", "udp", "tls", "http"):
                    proto = "tcp"
                stream_idx = int(p.get("stream_index") or 0)
                raw = self._run_tshark(
                    ["-q", "-z", f"follow,{proto},ascii,{stream_idx}"],
                    pcap_path,
                    tls_keylog_file=tls_keylog_file,
                )
                flags: List[str] = []
                secrets: List[Dict[str, Any]] = []
                _scan_text_findings(raw, f"{proto}_stream_{stream_idx}", flags, secrets)
                return json.dumps({
                    "status": "success",
                    "action": "follow_stream",
                    "file_path": pcap_path,
                    "protocol": proto,
                    "stream_index": stream_idx,
                    "flags_found": flags,
                    "secrets_found": secrets,
                    "stream_text": raw[:6000],
                }, indent=2)

            elif act == "export_objects":
                proto = (p.get("protocol") or "http").lower().strip()
                if proto not in ("http", "smb", "tftp", "imf", "dicom"):
                    proto = "http"
                file_hash = hashlib.sha1(os.path.abspath(pcap_path).encode("utf-8", errors="ignore")).hexdigest()[:12]
                obj_dir = os.path.join(self.objects_root, file_hash, proto)
                if os.path.exists(obj_dir):
                    shutil.rmtree(obj_dir, ignore_errors=True)
                os.makedirs(obj_dir, exist_ok=True)
                self._run_tshark(["-q", "--export-objects", f"{proto},{obj_dir}"], pcap_path, tls_keylog_file=tls_keylog_file)
                objs = []
                for fn in sorted(os.listdir(obj_dir)):
                    full = os.path.join(obj_dir, fn)
                    if os.path.isfile(full):
                        with open(full, "rb") as f:
                            raw = f.read()
                        objs.append({
                            "filename": fn,
                            "saved_path": full,
                            "size_bytes": len(raw),
                            "text_preview": raw.decode("utf-8", errors="replace")[:1500],
                        })
                return json.dumps({
                    "status": "success",
                    "action": "export_objects",
                    "protocol": proto,
                    "file_path": pcap_path,
                    "exported_count": len(objs),
                    "objects": objs,
                }, indent=2)

            elif act == "search_streams":
                query = (p.get("query") or "").strip()
                if not query:
                    return json.dumps({"status": "error", "error": "query is required for search_streams"})
                cached = self._cache.get(os.path.abspath(pcap_path))
                if not cached:
                    self.analyze(file_path=pcap_path, tls_keylog_file=tls_keylog_file)
                    cached = self._cache.get(os.path.abspath(pcap_path), {})
                origin = cached.get("report", {}).get("pcap_kg_origin")
                res = get_web_kg_store().search(query=query, target_url=origin, top_k=int(p.get("top_k") or 5), first_party_only=False)
                return json.dumps(res, indent=2)

            return json.dumps({"status": "error", "error": f"Unknown tshark action: {action}"})
        except Exception as err:
            return json.dumps({"status": "error", "action": action, "error": str(err)})


_TSHARK_LOCK = threading.Lock()
_GLOBAL_TSHARK: Optional[TSharkAnalyzer] = None


def get_tshark_analyzer() -> TSharkAnalyzer:
    global _GLOBAL_TSHARK
    with _TSHARK_LOCK:
        if _GLOBAL_TSHARK is None:
            _GLOBAL_TSHARK = TSharkAnalyzer()
        return _GLOBAL_TSHARK
