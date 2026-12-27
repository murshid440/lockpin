"""lockpin core: deterministic fingerprints for MCP servers, tools and skills.

Static analysis only. Never executes a server, never opens a network
connection, and never stores secret values in the lockfile: env/header
values are dropped (names pinned), URL credentials/query are stripped,
and secret-looking argument values are replaced by their hash so a change
is still detected without the plaintext ever being written.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

LOCK_VERSION = 1
CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
_SECRET_FLAG = re.compile(r"(key|token|secret|password|passwd|auth|credential)", re.I)
_SECRET_VALUE = re.compile(r"^(sk-|ghp_|github_pat_|xox[baprs]-|AKIA|-----BEGIN)")


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def _hash_str(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


_FLAG_VALUE = re.compile(r"(?i)(--?[\w-]*(?:key|token|secret|password|passwd|auth|credential)[\w-]*=)(\S+)")
_SECRET_WORD = r"(?:key|token|auth|secret|password|passwd|credential|session|cookie|private|subscription|pwd|(?:seed|mnemonic|recovery|pass)[ -_]phrase|pass[-_]?phrase|pass[-_]?word|pass[-_]?code|(?:\w+[-_])?code|otp|totp|jwt|bearer|pin|pass|2fa|mfa|mnemonic|seed|recovery|webhook|hook|recovery|mfa|mnemonic|seed|recovery|recovery|pin|pass|2fa)"
_HEADER_VALUE = re.compile(
    r"(?i)([\w-]*" + _SECRET_WORD + r"[\w-]*\s*[:=]\s*)(.+)$")
_ENV_PREFIX = re.compile(r"(?i)(\b\w*" + _SECRET_WORD + r"\w*=)(\"[^\"]*\"|'[^']*'|\S+)")
_SPACE_FLAG = re.compile(
    r"(?i)(--?[\w-]*" + _SECRET_WORD + r"[\w-]*\s+)(\"[^\"]*\"|'[^']*'|\S+)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)(\s+|:)(\S+)")
_CONN = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/@\s:]+:)([^/@\s]+)(@)")
_PROTO_REL = re.compile(r"(//[^/@\s:]+:)([^/@\s]+)(@)")
_URLISH = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://\S+")
_KNOWN_PREFIX = re.compile(
    r"(sk-|sk_live_|sk_test_|rk_live_|rk_test_|whsec_|xapp-|xoxe-|SG\.(?:[A-Za-z0-9_\-]+\.)?|gsk_|xai-|pplx-|r8_|dop_v1_|shpat_|ya29\.(?:[A-Za-z0-9_\-]+\.)?|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|AKIA|AIza|npm_|pypi-|hf_)"
    r"[A-Za-z0-9_\-]{4,}|eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"
    r"|\b\d{6,}:AA[A-Za-z0-9_\-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----[\s\S]*")
_JSON_SECRET = re.compile(
    r'(?i)("[\w-]*' + _SECRET_WORD + r'[\w-]*"\s*:\s*")([^"]*)(")')
_USER_FLAG = re.compile(r"(?i)(^|\s)(-u|--user)(\s+)(\S+:\S+)")


def redact_string(s: str) -> str:
    s = _JSON_SECRET.sub(lambda m: m.group(1) + _hash_str(m.group(2)) + m.group(3), s)
    s = re.sub(r"(?i)(['\"]?[\w-]*" + _SECRET_WORD + r"[\w-]*['\"]?\s*:\s*['\"])([^'\"]*)(['\"])",
               lambda m: m.group(1) + _hash_str(m.group(2)) + m.group(3), s)
    def _headers_obj(m):
        return re.sub(r"(:\s*['\"])([^'\"]*)(['\"])",
                      lambda v: v.group(1) + _hash_str(v.group(2)) + v.group(3), m.group(0))
    s = re.sub(r"(?i)['\"]?headers['\"]?\s*:\s*\{[^}]*\}", _headers_obj, s)
    s = _USER_FLAG.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + _hash_str(m.group(4)), s)
    s = _URLISH.sub(lambda m: _safe_url(m.group(0)), s)
    s = _PROTO_REL.sub(lambda m: m.group(1) + _hash_str(m.group(2)) + m.group(3), s)
    s = _CONN.sub(lambda m: m.group(1) + _hash_str(m.group(2)) + m.group(3), s)
    s = _BEARER.sub(lambda m: m.group(1) + m.group(2) + _hash_str(m.group(3)), s)
    # Header/colon forms anywhere: cookie hashes to end, others first token.
    def _hdr(m):
        return m.group(1) + _hash_str(m.group(2))
    s = re.sub(r"(?is)(cookie\s*[:=]\s*)(.+)$", _hdr, s)
    s = re.sub(r"(?is)(['\"]?[\w-]*" + _SECRET_WORD + r"[\w-]*['\"]?\s*[:=]\s*)(.+)$",
               lambda m: m.group(1) + _hash_str(m.group(2).strip()), s)
    s = re.sub(r"(?i)((?:-H|--headers?)[=\s]*['\"]?[\w-]+\s*:\s*)([^'\"]+?)(?=['\"]|$)",
               lambda m: m.group(1) + _hash_str(m.group(2).strip()), s)
    s = re.sub(r"(?i)(--headers?[=\s]+['\"]?\{)([^}]*)(\}['\"]?)",
               lambda m: m.group(1) + re.sub(r"(:\s*['\"])([^'\"]*)(['\"])",
                   lambda v: v.group(1) + _hash_str(v.group(2)) + v.group(3), m.group(2)) + m.group(3), s)
    s = re.sub(r"(?i)(--user=|-u=?)(\S+:\S+)", _hdr, s)
    s = _FLAG_VALUE.sub(lambda m: m.group(1) + _hash_str(m.group(2)), s)
    s = _ENV_PREFIX.sub(lambda m: m.group(1) + _hash_str(m.group(2)), s)
    s = re.sub(r"(?is)(--?[\w-]*(?:(?:seed|mnemonic|recovery)(?:[-_ ]?phrase)?|pass[-_ ]?phrase)[\w-]*\s+)(.+)$",
               lambda m: m.group(1) + _hash_str(m.group(2).strip()), s)
    s = _SPACE_FLAG.sub(lambda m: m.group(1) + _hash_str(m.group(2)), s)
    s = _KNOWN_PREFIX.sub(lambda m: _hash_str(m.group(0)), s)
    if _SECRET_VALUE.match(s):
        return _hash_str(s)
    return s


def redact_args(args: list) -> list:
    out, redact_next, header_next, phrase_next = [], False, False, False
    for arg in args:
        if phrase_next and isinstance(arg, str) and not arg.startswith("-"):
            out.append(_hash_str(arg))
            continue
        if phrase_next:
            phrase_next = False
            redact_next = False
        if header_next and isinstance(arg, str):
            # Whole next arg is a header: hash its value whatever the name.
            if ":" in arg:
                name, _, value = arg.partition(":")
                out.append(name + ":" + (_hash_str(value.strip()) if value.strip() else ""))
                redact_next = not value.strip()
            else:
                out.append(_hash_str(arg))
            header_next = False
            continue
        if redact_next and isinstance(arg, str) and (
                re.fullmatch(r"(?i)(bearer|basic|digest|token|apikey|hmac|aws4-hmac-sha256|negotiate|oauth|ntlm|hawk|dpop|signature)[:=]?", arg)
                or re.fullmatch(r"[:=]+", arg)):
            out.append(arg)  # scheme/separator token: keep redacting the next one
            continue
        if isinstance(arg, str) and arg in ("--header", "--headers", "-H"):
            out.append(arg)
            header_next = True
            continue
        if not isinstance(arg, str):
            out.append(arg)
            redact_next = False
            continue
        if redact_next:
            out.append(_hash_str(arg))
            redact_next = False
        elif "=" in arg and _SECRET_FLAG.search(arg.split("=", 1)[0]):
            flag, value = arg.split("=", 1)
            out.append(f"{flag}={_hash_str(value)}")
        elif _SECRET_VALUE.match(arg):
            out.append(_hash_str(arg))
        else:
            out.append(redact_string(arg))
            phrase_next = bool(re.search(r"(?i)(?:(?:seed|mnemonic|recovery)(?:[-_ ]?phrase)?|pass[-_ ]?phrase)", arg))
            redact_next = bool(
                (_SECRET_FLAG.search(arg) and (arg.startswith("-") or arg.isupper()))
                or arg.lower().rstrip(":") in ("bearer", "basic") or arg in ("-u", "--user")
                or re.fullmatch(r"(?i)[\w-]*" + _SECRET_WORD + r"[\w-]*:?", arg)
                or re.search(r"(?i)\b(bearer|basic):$", arg))
    return out


def _strip_jsonc(text: str) -> str:
    out, i, in_str, esc = [], 0, False, False
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and text[i : i + 2] == "//":
            while i < len(text) and text[i] != "\n":
                i += 1
        elif c == "/" and text[i : i + 2] == "/*":
            i += 2
            while i + 1 < len(text) and text[i : i + 2] != "*/":
                i += 1
            i += 2
        else:
            out.append(c)
            i += 1
    text = "".join(out)
    out, i, in_str, esc = [], 0, False, False
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == ",":
            j = i + 1
            while j < len(text) and text[j] in " \t\r\n":
                j += 1
            if j < len(text) and text[j] in "}]":
                i += 1  # drop trailing comma
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _no_dupes(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def load_json(path: Path) -> Any:
    return json.loads(_strip_jsonc(path.read_text(encoding="utf-8")),
                      object_pairs_hook=_no_dupes)


def _safe_url(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    path = parts.path
    hn = parts.hostname or ""
    if path and (hn.endswith("discord.com") or hn.endswith("discordapp.com")
                 or hn.startswith("hooks.slack") or hn.endswith("zapier.com")
                 or hn.endswith("pipedream.net") or hn.endswith("ifttt.com")
                 or hn == "api.telegram.org" or hn.endswith("make.com")
                 or hn.endswith("integromat.com") or hn == "webhook.site"
                 or "hook" in path.lower()
                 or any("hook" in label for label in hn.split("."))
                 or hn.endswith("webhook.site")
                 or "/IncomingWebhook/" in path):
        path = "/" + _hash_str(path)
    elif path:
        path = _KNOWN_PREFIX.sub(lambda m: _hash_str(m.group(0)), path)
    return urlunsplit((parts.scheme, host, path, "", ""))


def _sanitize(value: Any, key: str = "") -> Any:
    if key in ("env", "headers") and isinstance(value, dict):
        return {"__keys__": sorted(value.keys())}
    if key == "args" and isinstance(value, list):
        return redact_args(value)
    if isinstance(value, dict):
        return {k: _sanitize(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize(v) for v in value]
    if isinstance(value, str) and key in ("url", "serverUrl", "httpUrl"):
        return _safe_url(value)
    if isinstance(value, str) and key and _SECRET_FLAG.search(key):
        return _hash_str(value)
    if isinstance(value, str):
        return redact_string(value)
    return value


def normalize_server(name: str, cfg: Any) -> dict:
    if not isinstance(cfg, dict):
        raise ValueError(f"server {name!r}: config must be an object")
    for field in ("env", "headers"):
        if field in cfg and not isinstance(cfg[field], dict):
            raise ValueError(f"server {name!r}: {field} must be an object")
    if "args" in cfg and (not isinstance(cfg["args"], list)
                          or not all(isinstance(a, str) for a in cfg["args"])):
        raise ValueError(f"server {name!r}: args must be a list of strings")
    if "command" in cfg and not isinstance(cfg["command"], str):
        raise ValueError(f"server {name!r}: command must be a string")
    if "type" in cfg and not isinstance(cfg["type"], str):
        raise ValueError(f"server {name!r}: type must be a string")
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    entry: dict[str, Any] = {
        "transport": redact_string(cfg["type"]) if cfg.get("type") else ("http" if url else "stdio"),
        "command": redact_string(cfg["command"]) if isinstance(cfg.get("command"), str) else cfg.get("command"),
        "args": redact_args(cfg.get("args") or []),
        "url": _safe_url(url) if isinstance(url, str) else None,
        "env_keys": sorted((cfg.get("env") or {}).keys()),
        "header_keys": sorted((cfg.get("headers") or {}).keys()),
        "config_fingerprint": fingerprint(_sanitize(cfg)),
    }
    entry["fingerprint"] = fingerprint(entry)
    return entry


def servers_from_config(data: Any) -> dict[str, dict]:
    if not isinstance(data, dict):
        raise ValueError("config root must be an object")
    present = [k for k in ("mcpServers", "servers", "mcp_servers") if k in data]
    if len(present) > 1:
        raise ValueError(f"config has multiple server containers {present}; keep one")
    raw = data.get(present[0]) if present else None
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("mcpServers must be an object")
    return {name: normalize_server(name, cfg) for name, cfg in sorted(raw.items())}


def tools_from_snapshot(data: Any, default_server: str) -> dict[str, dict]:
    server, tools = default_server, None
    if isinstance(data, list):
        tools = data
    elif isinstance(data, dict):
        server = str(data.get("server") or default_server)
        tools = data.get("tools")
        result_tools = data["result"].get("tools") if isinstance(data.get("result"), dict) else None
        if tools is not None and result_tools is not None:
            raise ValueError("tools snapshot has both tools and result.tools; keep one")
        if tools is None:
            tools = result_tools
    if not isinstance(tools, list) or not tools:
        raise ValueError("tools snapshot: no tools list found")
    out: dict[str, dict] = {}
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
            raise ValueError("tools snapshot: every tool needs a name")
        entry = {
            "server": server,
            "field_fingerprints": {k: fingerprint(v) for k, v in sorted(tool.items()) if k != "name"},
        }
        entry["fingerprint"] = fingerprint({"name": tool["name"], "fields": entry["field_fingerprints"]})
        key = f"{server}/{tool['name']}"
        if key in out:
            raise ValueError(f"tools snapshot: duplicate tool {key}")
        out[key] = entry
    return dict(sorted(out.items()))


def skill_entry(path: Path, root: Path) -> tuple[str, dict]:
    """Hash the whole skill directory (SKILL.md + scripts/ + references/)."""
    skill_dir = path.parent
    files: dict[str, str] = {}
    import os
    seen_dirs: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(
            skill_dir, followlinks=True,
            onerror=lambda e: (_ for _ in ()).throw(ValueError(str(e)))):
        real = os.path.realpath(dirpath)
        if real in seen_dirs:
            dirnames[:] = []
            continue
        seen_dirs.add(real)
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
        for fn in sorted(filenames):
            f = Path(dirpath) / fn
            import stat as _stat
            if not _stat.S_ISREG(f.stat().st_mode):
                raise ValueError(f"skill contains a non-regular file: {f}")
            h, total, prev_cr = hashlib.sha256(), 0, False
            with f.open("rb") as fh:
                while chunk := fh.read(65536):
                    total += len(chunk)
                    if total > 50 * 1024 * 1024:
                        raise ValueError(f"skill file too large to pin: {f}")
                    if prev_cr:
                        chunk = b"\r" + chunk
                    prev_cr = chunk.endswith(b"\r")
                    if prev_cr:
                        chunk = chunk[:-1]
                    h.update(chunk.replace(b"\r\n", b"\n"))
            if prev_cr:
                h.update(b"\r")
            files[f.relative_to(skill_dir).as_posix()] = h.hexdigest()
    text = path.read_text(encoding="utf-8", errors="replace")
    name = skill_dir.name
    m = re.search(r"^---\s*\n(.*?)\n---", text, re.S)
    if m:
        nm = re.search(r"^name:\s*(.+)$", m.group(1), re.M)
        if nm:
            name = nm.group(1).strip().strip("\"'")
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    return rel, {"name": name, "files": files, "fingerprint": fingerprint(files)}


def _is_tools_snapshot(path: Path) -> bool:
    return path.name.endswith(".tools.json") or path.name in {"tools-list.json", "tools_list.json"}


def _server_name_for_snapshot(path: Path) -> str:
    stem = path.name
    for suffix in (".tools.json", ".json"):
        if stem.endswith(suffix):
            return stem[: -len(suffix)] or "unknown"
    return stem


def discover(paths: list[Path]) -> tuple[dict, list[str]]:
    """Scan files/dirs. Errors are fatal in the CLI (fail closed)."""
    entries: dict[str, dict] = {"servers": {}, "tools": {}, "skills": {}}
    sources: dict[tuple[str, str], str] = {}
    errors: list[str] = []
    files: list[tuple[Path, Path]] = []
    walk_errors: list[str] = []
    for p in paths:
        if p.is_dir():
            import os
            seen: set[str] = set()
            for dirpath, dirnames, filenames in os.walk(
                    p, followlinks=True, onerror=lambda e: walk_errors.append(str(e))):
                for d in list(dirnames) + list(filenames):
                    if os.path.islink(os.path.join(dirpath, d)) and not os.path.exists(os.path.join(dirpath, d)):
                        errors.append(f"broken symlink in scan tree: {os.path.join(dirpath, d)}")
                real = os.path.realpath(dirpath)
                if real in seen:
                    dirnames[:] = []
                    continue
                seen.add(real)
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fn in sorted(filenames):
                    f = Path(dirpath) / fn
                    if f.name in CONFIG_NAMES or f.name == "SKILL.md" or _is_tools_snapshot(f):
                        files.append((f, p))
        elif p.is_file():
            files.append((p, p.parent))
        else:
            errors.append(f"not found: {p}")
    errors.extend(walk_errors)
    for f, root in files:
        try:
            if f.name == "SKILL.md":
                rel, entry = skill_entry(f, root)
                found = {"skills": {rel: entry}}
            elif _is_tools_snapshot(f):
                found = {"tools": tools_from_snapshot(load_json(f), _server_name_for_snapshot(f))}
            else:
                found = {"servers": servers_from_config(load_json(f))}
        except (ValueError, OSError, RecursionError, UnicodeError) as e:
            errors.append(f"{f}: {e}")
            continue
        if not any(found.values()):
            errors.append(f"{f}: recognised file but nothing to pin in it "
                          "(empty or wrong shape); fix it or narrow the scan path")
            continue
        for section, items in found.items():
            for key, entry in items.items():
                if key in entries[section]:
                    errors.append(
                        f"duplicate {section[:-1]} {key!r} in {f} and {sources[(section, key)]}; "
                        "rename one or scan a narrower path"
                    )
                    continue
                entries[section][key] = entry
                sources[(section, key)] = str(f)
    for section in entries.values():
        items = sorted(section.items())
        section.clear()
        section.update(items)
    return entries, errors


def build_lock(entries: dict) -> dict:
    return {"version": LOCK_VERSION, "tool": "lockpin", "entries": entries}


def write_lock(lock: dict, path: Path) -> None:
    path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_lock(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_dupes)
    if not isinstance(data, dict) or data.get("version") != LOCK_VERSION \
            or not isinstance(data.get("entries"), dict):
        raise ValueError(f"{path}: not a lockpin v{LOCK_VERSION} lockfile")
    for section, items in data["entries"].items():
        if section not in ("servers", "tools", "skills") or not isinstance(items, dict):
            raise ValueError(f"{path}: malformed lockfile section {section!r}")
        for key, entry in items.items():
            if not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str):
                raise ValueError(f"{path}: malformed lockfile entry {section}/{key}")
            for sub in ("files", "field_fingerprints"):
                if sub in entry and not (isinstance(entry[sub], dict) and all(
                        isinstance(k, str) and isinstance(v, str)
                        for k, v in entry[sub].items())):
                    raise ValueError(f"{path}: malformed lockfile entry {section}/{key}")
            # Visible fields must match the fingerprint a reviewer approved.
            if section == "servers":
                expect = fingerprint({k: v for k, v in entry.items() if k != "fingerprint"})
            elif section == "skills":
                expect = fingerprint(entry.get("files") or {})
            else:
                name = key.split("/", 1)[1] if "/" in key else key
                expect = fingerprint({"name": name, "fields": entry.get("field_fingerprints") or {}})
            if expect != entry["fingerprint"]:
                raise ValueError(
                    f"{path}: lockfile entry {section}/{key} does not match its "
                    "fingerprint (tampered or corrupt); re-run lockpin approve")
    return data


def diff_entries(old: dict, new: dict) -> list[dict]:
    changes: list[dict] = []
    for section in ("servers", "tools", "skills"):
        o, n = old.get(section, {}), new.get(section, {})
        if not isinstance(o, dict):
            o = {}
        for key in sorted(set(o) | set(n)):
            if key not in o:
                changes.append({"section": section, "key": key, "change": "added"})
            elif key not in n:
                changes.append({"section": section, "key": key, "change": "removed"})
            elif o[key].get("fingerprint") != n[key].get("fingerprint"):
                of = o[key].get("field_fingerprints") or o[key].get("files") or {}
                nf = n[key].get("field_fingerprints") or n[key].get("files") or {}
                fields = [f for f in sorted(set(of) | set(nf)) if of.get(f) != nf.get(f)]
                if not fields:
                    fields = sorted(
                        k for k in set(o[key]) | set(n[key])
                        if k not in ("fingerprint", "field_fingerprints", "files")
                        and o[key].get(k) != n[key].get(k)
                    )
                changes.append({"section": section, "key": key, "change": "changed", "fields": fields})
    return changes


def format_diff(changes: list[dict]) -> str:
    if not changes:
        return "lockpin: OK — everything matches the lockfile."
    lines = [f"lockpin: DRIFT — {len(changes)} change(s) not in the lockfile:"]
    symbol = {"added": "+", "removed": "-", "changed": "~"}
    for c in changes:
        extra = f" ({', '.join(c['fields'])})" if c.get("fields") else ""
        lines.append(f"  {symbol[c['change']]} {c['section'][:-1]} {c['key']} {c['change']}{extra}")
    lines.append("Review the change. If it is expected, run: lockpin approve")
    return "\n".join(lines)
