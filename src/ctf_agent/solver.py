"""Solve-loop engine (v0.6 Phase 3: observation feedback, working memory, preemption).

The engine is model-agnostic. A *policy* decides what the agent does each round:

- ``BackendPolicy`` prompts a model CLI (see :mod:`ctf_agent.backends`) and asks
  for a strict JSON action object; the engine executes actions **in-process**
  (``quiet=True``, no per-action ``ctfctl`` fork) inside the challenge
  workspace so every command is logged, scoped, budgeted, and evidence-linked.
- ``ScriptedPolicy`` (tests / deterministic replay) returns canned responses.

Round contract (model output JSON):

.. code-block:: json

    {
      "analysis": "what I learned / why",
      "facts": ["optional short durable notes to persist into state.yaml"],
      "commands": [
        ["run", "--tag", "x", "--", "python3", "work/x.py"],
        ["tool", "file", "original/in"],
        {"type": "write_file", "path": "work/exp.py", "content": "...", "executable": true},
        {"type": "read_slice", "path": "logs/000001-x.stdout", "start_line": 1, "max_lines": 120},
        {"type": "add_fact", "statement": "offset is 72", "evidence": ["LOG-000001"]}
      ],
      "flag_candidate": "flag{...} | null",
      "conclusion": "stuck | null"
    }

Flag detection uses :func:`ctf_agent.util.detect_flags` and filters obvious
placeholders via :func:`ctf_agent.util.is_placeholder_flag`. When
``require_confirmation=True``, flag-shaped strings seen in output are fed back
to the next round as ``flag_hints`` and only an explicit model
``flag_candidate`` concludes ``SOLVED``.
"""
from __future__ import annotations

import inspect
import json
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from . import backends as backends_module
from . import knowledge as knowledge_module
from .commands.common import command_rest, parse_env
from .commands.tool_cmd import dispatch_tool
from .errors import CTFError
from .flag import candidate as flag_candidate_api
from .policy import PolicyError, ensure_not_original, resolve_inside
from .runner import run_command
from .state import StateStore
from .triage import format_triage_markdown, triage_challenge
from .util import atomic_write_text, detect_flags, is_placeholder_flag, sha256_bytes

LOG_ID_RE = re.compile(r"LOG-\d{6}")
ALLOWED_ACTION_ROOTS = {"run", "tool"}
ALLOWED_WRITE_ROOTS = frozenset({"work", "scripts"})
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CTFCTL = REPO_ROOT / "tools" / "ctfctl"
MAX_TOKENS_PER_ARG = 500
MAX_ARGS = 48
MAX_WRITE_BYTES = 65_536
DEFAULT_SLICE_LINES = 120
MAX_SLICE_LINES = 400
HEAD_PREVIEW_CHARS = 800
TAIL_PREVIEW_CHARS = 2200

#: Static per-category playbooks (skill injection; knowledge base enriches per query).
PLAYBOOKS: dict[str, str] = {
    "default": (
        "1. Review AUTO-TRIAGE SUMMARY first; use `tool file <path>` for uninspected inputs.\n"
        "2. Write scripts to work/ or scripts/ with write_file (never modify original/).\n"
        "3. Persist key discoveries (offsets, bases, URLs, creds) with add_fact.\n"
        "4. Verify flag_hints before returning flag_candidate."
    ),
    "WEB": (
        "1. Review `tool web-inventory <url>`; use `tool http <url>` for baseline requests.\n"
        "2. Use `tool browser <url>` (Playwright) for JS/SPA rendering, XHR/Fetch, and storage.\n"
        "3. Keep cookie state with `tool http --session <id>` for login flows.\n"
        "4. Fuzz only with `tool ffuf` and explicit wordlists."
    ),
    "PWN": (
        "1. Copy binary to work/, review `tool file` and `tool elf` (protections/symbols).\n"
        "2. Inspect `tool imports`, `tool rop`, and `tool rev disasm|decompile`.\n"
        "3. Reproduce locally with a script written via write_file in work/.\n"
        "4. Remote exploit only after local reproduction."
    ),
    "REV": (
        "1. Use `tool rev functions` / `strings --with-xrefs` / `disasm` / `decompile` first.\n"
        "2. Use `tool ghidra` when full export is needed; prefer targeted queries otherwise.\n"
        "3. Write a solver script in work/ with write_file to test one hypothesis at a time."
    ),
    "CRYPTO": (
        "1. Identify hashes with `tool hashid <hash>`.\n"
        "2. Crack local hashes with `tool crack --wordlist ...` (john default).\n"
        "3. Write math/solver scripts in work/ with write_file."
    ),
    "FORENSICS": (
        "1. `tool exif <file>`, `tool binwalk <file>`, `tool archive`, `tool zsteg`.\n"
        "2. Summarize pcaps with `tool pcap`; extract only into work/."
    ),
    "MISC": (
        "1. `tool file <path>` first: type, hash, strings.\n"
        "2. Encode/decode and verify step-by-step with scripts in work/."
    ),
}


class Policy(Protocol):
    def act(self, round_index: int, prompt: str) -> dict[str, Any]:
        ...


@dataclass
class ScriptedPolicy:
    """Deterministic policy for tests and replays."""

    responses: list[dict[str, Any]] = field(default_factory=list)
    generator: Callable[[int, str], dict[str, Any]] | None = None

    def act(self, round_index: int, prompt: str) -> dict[str, Any]:
        if self.generator is not None:
            return self.generator(round_index, prompt)
        if round_index - 1 < len(self.responses):
            return self.responses[round_index - 1]
        raise CTFError(f"ScriptedPolicy exhausted at round {round_index}")


class BackendPolicy:
    """Ask a model backend for a JSON action object; supports optional cancellation."""

    def __init__(self, backend: backends_module.Backend, timeout: float = 300.0):
        self.backend = backend
        self.timeout = timeout
        self._accepts_cancel = self._check_cancel_param(backend)

    @staticmethod
    def _check_cancel_param(backend: Any) -> bool:
        try:
            sig = inspect.signature(backend.complete)
        except (TypeError, ValueError):
            return False
        if "cancel_event" in sig.parameters:
            return True
        return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())

    def act(self, round_index: int, prompt: str, cancel_event: Any | None = None) -> dict[str, Any]:
        if self._accepts_cancel and cancel_event is not None:
            text = self.backend.complete(prompt, timeout=self.timeout, cancel_event=cancel_event)  # type: ignore[call-arg]
        else:
            text = self.backend.complete(prompt, timeout=self.timeout)
        parsed = extract_json_object(text)
        if not parsed or not isinstance(parsed, dict):
            raise CTFError(f"Backend reply was not a JSON object (round {round_index}).")
        return parsed


def _category_playbook(category: str) -> str:
    return PLAYBOOKS.get(str(category).upper(), PLAYBOOKS["default"])


def _preview_text(text: str, head: int = HEAD_PREVIEW_CHARS, tail: int = TAIL_PREVIEW_CHARS) -> str:
    limit = head + tail
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    return f"{text[:head]}\n... [omitted {omitted} chars; use read_slice on output_ref] ...\n{text[-tail:]}"


def _triage_summary_block(challenge_dir: Path, max_chars: int = 1600) -> str:
    summary_path = challenge_dir / "artifacts" / "triage" / "summary.json"
    if not summary_path.is_file():
        return ""
    try:
        report = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(report, dict):
        return ""
    md = format_triage_markdown(report)
    if len(md) > max_chars:
        md = md[:max_chars] + "\n... [truncated; read artifacts/triage/SUMMARY.md for full card]\n"
    return f"AUTO-TRIAGE SUMMARY\n{md}\n"


def _knowledge_block(
    challenge_dir: Path,
    category: str,
    limit: int = 3,
    query_terms: list[str] | None = None,
) -> str:
    """Inject evidence-backed lessons ranked by category + keyword relevance."""
    try:
        entries = knowledge_module.match_entries(
            challenge_dir, category, limit=limit, query_terms=query_terms
        )
    except CTFError:
        return ""
    if not entries:
        return ""
    lines = ["KNOWLEDGE (from previous challenges, do not repeat failed ones)", ""]
    for item in entries:
        lines.append(
            f"- [{item.get('outcome')}] {item.get('technique')} "
            f"(trigger: {item.get('trigger')}; lesson: {item.get('conclusion')})"
        )
    lines.append("")
    return "\n".join(lines)


def _state_digest(challenge_dir: Path) -> dict[str, Any]:
    data = StateStore(challenge_dir).load()
    facts = []
    for item in data.get("facts", []) or []:
        if isinstance(item, dict):
            statement = item.get("statement")
            fid = item.get("id", "")
            ev = item.get("evidence") or []
            if statement:
                ev_suffix = f" ({','.join(str(e) for e in ev[:3])})" if ev else ""
                facts.append(f"[{fid}] {statement}{ev_suffix}" if fid else str(statement))
        elif item:
            facts.append(str(item))
    hypotheses = []
    for item in data.get("hypotheses", []) or []:
        if not isinstance(item, dict):
            continue
        statement = item.get("statement")
        if statement:
            hypotheses.append(f"[{item.get('status')}] {statement}")
    failed_techniques = []
    for item in ((data.get("techniques") or {}).get("failed") or [])[-10:]:
        if isinstance(item, dict) and item.get("technique"):
            failed_techniques.append(str(item["technique"]))
        elif isinstance(item, str):
            failed_techniques.append(item)
    return {
        "category": str((data.get("challenge") or {}).get("category", "MISC")),
        "status": str(data.get("status", "INIT")),
        "facts": facts[-30:],
        "hypotheses": hypotheses[-12:],
        "failed_techniques": failed_techniques,
        "next_action": str(data.get("next_action", "")),
    }


def _file_inventory(challenge_dir: Path, limit: int = 20) -> list[str]:
    entries: list[str] = []
    for sub in ("original", "work", "scripts"):
        root = challenge_dir / sub
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*"))[:limit]:
            if path.is_file():
                entries.append(f"{sub}/{path.relative_to(root).as_posix()}")
    return entries


def _recent_query_terms(inventory: list[str], history: list[dict[str, Any]]) -> list[str]:
    terms: list[str] = list(inventory[:10])
    for item in history[-2:]:
        for act in item.get("executed", []) or []:
            err = act.get("error")
            if err:
                terms.append(str(err))
            argv = act.get("argv") or act.get("action")
            if argv:
                terms.append(json.dumps(argv, ensure_ascii=False)[:120])
    return terms


def _format_history(history: list[dict[str, Any]]) -> str:
    if not history:
        return "(none)"
    lines: list[str] = []
    for item in history[-6:]:
        lines.append(f"- round {item.get('round')}: {str(item.get('analysis', ''))[:400]}")
        for act in item.get("executed", []) or []:
            label = act.get("argv") if act.get("argv") is not None else act.get("action")
            rc = act.get("rc")
            dur = act.get("duration_s")
            log_ids = act.get("log_ids") or []
            err = act.get("error")
            out_ref = act.get("output_ref")
            hints = act.get("flag_hints") or []
            preview = act.get("output_preview") or act.get("output_tail") or ""
            meta_parts = [f"rc={rc}", f"dur={dur}s"]
            if log_ids:
                meta_parts.append(f"logs={','.join(log_ids)}")
            if out_ref:
                meta_parts.append(f"ref={out_ref}")
            if err:
                meta_parts.append(f"error={err}")
            lines.append(f"  * {json.dumps(label, ensure_ascii=False)[:220]} ({'; '.join(meta_parts)})")
            if hints:
                lines.append(f"    flag_hints (UNVERIFIED): {json.dumps(hints, ensure_ascii=False)}")
            if preview:
                indented = "\n".join(f"    | {line}" for line in str(preview).splitlines()[:80])
                lines.append(indented)
        if item.get("flag_candidate"):
            lines.append(f"  flag_candidate: {item.get('flag_candidate')}")
    return "\n".join(lines) + "\n"


def compose_round_prompt(
    challenge_dir: Path,
    round_index: int,
    max_rounds: int,
    history: list[dict[str, Any]],
    extra_context: str | None = None,
) -> str:
    digest = _state_digest(challenge_dir)
    inventory = _file_inventory(challenge_dir)
    extra_text = f"EXTRA CONTEXT (from the benchmark/operator)\n{extra_context}\n\n" if extra_context else ""
    triage_text = _triage_summary_block(challenge_dir)
    query_terms = _recent_query_terms(inventory, history)
    knowledge_text = _knowledge_block(challenge_dir, digest["category"], query_terms=query_terms)
    failed_text = (
        "FAILED TECHNIQUES (do not repeat)\n" + "\n".join("- " + t for t in digest["failed_techniques"]) + "\n\n"
        if digest["failed_techniques"]
        else ""
    )
    return f"""You are an autonomous CTF solver operating inside an authorized challenge workspace.
Every action is logged with evidence. Never edit original/.

CHALLENGE
- category: {digest['category']}
- status: {digest['status']}
- objective/next action: {digest['next_action']}
- inputs: {json.dumps(inventory, ensure_ascii=False)}

{extra_text}{triage_text}RECORDED FACTS (working memory)
{chr(10).join('- ' + f for f in digest['facts']) or '(none yet)'}

HYPOTHESES
{chr(10).join('- ' + h for h in digest['hypotheses']) or '(none yet)'}

{failed_text}PLAYBOOK ({digest['category']})
{_category_playbook(digest['category'])}

{knowledge_text}PREVIOUS ROUNDS
{_format_history(history)}
You are at round {round_index} of {max_rounds}. Reply with ONE JSON object only:
{{
  "analysis": "what you learned and why the next actions make sense",
  "facts": ["short durable findings to keep in working memory"],
  "commands": [
    ["run", "--tag", "NAME", "--", "COMMAND", "ARGS..."],
    ["tool", "file", "PATH"],
    {{"type": "write_file", "path": "work/exp.py", "content": "...", "executable": true}},
    {{"type": "read_slice", "path": "logs/000001-NAME.stdout", "start_line": 1, "max_lines": 120}},
    {{"type": "add_fact", "statement": "offset=72", "evidence": ["LOG-000001"]}}
  ],
  "flag_candidate": "flag{{...}}" or null,
  "conclusion": "stuck" or null
}}
Constraints: never write outside work/ or scripts/; never modify original/;
treat flag_hints as unverified until confirmed; do not submit flags.
"""


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Extract the first JSON object from model text (tolerates prose/fences)."""
    if not text:
        return None
    candidates: list[str] = []
    for match in re.finditer(r"```(?:json)?\s*(.*?)```", text, re.DOTALL):
        candidates.append(match.group(1).strip())
    candidates.append(text.strip())
    decoder = json.JSONDecoder()
    for candidate in candidates:
        start = candidate.find("{")
        while start != -1:
            try:
                parsed, _ = decoder.raw_decode(candidate[start:])
            except json.JSONDecodeError:
                start = candidate.find("{", start + 1)
                continue
            if isinstance(parsed, dict):
                return parsed
            start = candidate.find("{", start + 1)
    return None


def _sanitize_argv(argv: list[str]) -> list[str]:
    if not argv or not isinstance(argv[0], str) or argv[0] not in ALLOWED_ACTION_ROOTS:
        raise CTFError(f"Unsupported action (must start with run|tool): {argv!r}")
    if len(argv) > MAX_ARGS:
        raise CTFError(f"Action too long ({len(argv)} args; max {MAX_ARGS}).")
    for token in argv:
        if not isinstance(token, str) or len(token) > MAX_TOKENS_PER_ARG:
            raise CTFError("Action contains a non-string or over-long token.")
    return [str(token) for token in argv]


def _resolve_write_path(challenge_dir: Path, rel_path: str, work_subdir: str | None) -> tuple[Path, Path]:
    candidate = Path(str(rel_path))
    if candidate.is_absolute():
        raise CTFError("write_file requires a relative path under work/ or scripts/.")
    # Isolate racer writes under work/<backend>/ when work_subdir is set.
    if work_subdir and candidate.parts and candidate.parts[0] == "work":
        sub = Path(work_subdir)
        if not candidate.parts[1:] or candidate.parts[: len(sub.parts)] != sub.parts:
            candidate = sub / Path(*candidate.parts[1:])
    try:
        resolved = resolve_inside(challenge_dir, candidate)
        ensure_not_original(challenge_dir, resolved)
    except PolicyError as exc:
        raise CTFError(str(exc)) from exc
    rel = resolved.relative_to(challenge_dir)
    if not rel.parts or rel.parts[0] not in ALLOWED_WRITE_ROOTS:
        raise CTFError("write_file is restricted to paths under work/ or scripts/.")
    return resolved, rel


def _execute_write_file(
    challenge_dir: Path,
    action: dict[str, Any],
    work_subdir: str | None,
) -> dict[str, Any]:
    started = time.monotonic()
    rel_path = str(action.get("path") or "")
    content = str(action.get("content") or "")
    executable = bool(action.get("executable", False))
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_WRITE_BYTES:
        raise CTFError(f"write_file exceeds {MAX_WRITE_BYTES} byte limit ({len(raw_bytes)} bytes).")
    resolved, rel = _resolve_write_path(challenge_dir, rel_path, work_subdir)
    atomic_write_text(resolved, content)
    if executable:
        os.chmod(resolved, 0o755)
    sha = sha256_bytes(raw_bytes)
    StateStore(challenge_dir).event(
        "file_written",
        {"path": rel.as_posix(), "bytes": len(raw_bytes), "sha256": sha, "executable": executable},
    )
    return {
        "action": {"type": "write_file", "path": rel.as_posix(), "bytes": len(raw_bytes)},
        "argv": None,
        "rc": 0,
        "error": None,
        "duration_s": round(time.monotonic() - started, 3),
        "log_ids": [],
        "output_ref": rel.as_posix(),
        "output_hash": sha,
        "output_preview": f"wrote {rel.as_posix()} ({len(raw_bytes)} bytes, sha256={sha[:12]})",
        "output_tail": f"wrote {rel.as_posix()} ({len(raw_bytes)} bytes)",
        "wrote_file": rel.as_posix(),
    }


def _execute_read_slice(challenge_dir: Path, action: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    rel_path = str(action.get("path") or "")
    try:
        resolved = resolve_inside(challenge_dir, rel_path)
    except PolicyError as exc:
        raise CTFError(str(exc)) from exc
    if not resolved.is_file():
        raise CTFError(f"File not found: {rel_path}")
    text = resolved.read_text(encoding="utf-8", errors="replace")
    all_lines = text.splitlines()
    start = max(1, int(action.get("start_line", 1)))
    limit = max(1, min(int(action.get("max_lines", DEFAULT_SLICE_LINES)), MAX_SLICE_LINES))
    grep_pat = action.get("grep")
    if grep_pat:
        try:
            regex = re.compile(str(grep_pat))
        except re.error as exc:
            raise CTFError(f"Invalid grep regex: {exc}") from exc
        selected = [f"{idx}: {line}" for idx, line in enumerate(all_lines, start=1) if regex.search(line)]
        chunk = selected[start - 1 : start - 1 + limit]
    else:
        chunk = all_lines[start - 1 : start - 1 + limit]
    body = "\n".join(chunk)
    rel = resolved.relative_to(challenge_dir).as_posix()
    return {
        "action": {"type": "read_slice", "path": rel, "start_line": start, "max_lines": limit},
        "argv": None,
        "rc": 0,
        "error": None,
        "duration_s": round(time.monotonic() - started, 3),
        "log_ids": [],
        "output_ref": rel,
        "output_hash": sha256_bytes(body.encode("utf-8", errors="replace")),
        "output_preview": _preview_text(body),
        "output_tail": body[-1800:],
    }


def _execute_add_fact(challenge_dir: Path, action: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    statement = str(action.get("statement") or "").strip()
    if not statement:
        raise CTFError("add_fact requires a non-empty statement.")
    evidence = [str(ref) for ref in (action.get("evidence") or []) if str(ref).strip()]
    record = StateStore(challenge_dir).add_fact(
        statement=statement,
        evidence=evidence,
        confidence=str(action.get("confidence", "HIGH")),
        classification=str(action.get("classification", "FACT")),
    )
    return {
        "action": {"type": "add_fact", "statement": statement, "id": record["id"]},
        "argv": None,
        "rc": 0,
        "error": None,
        "duration_s": round(time.monotonic() - started, 3),
        "log_ids": [ref for ref in evidence if LOG_ID_RE.fullmatch(ref)],
        "output_ref": "state.yaml",
        "output_hash": sha256_bytes(statement.encode("utf-8")),
        "output_preview": f"saved fact {record['id']}: {statement}",
        "output_tail": f"saved fact {record['id']}: {statement}",
        "added_fact": record["id"],
    }


def _execute_argv_inprocess(
    challenge_dir: Path,
    argv: list[str],
    timeout: float,
    stop_event: Any | None,
) -> dict[str, Any]:
    from .cli import build_parser

    parser = build_parser()
    started = time.monotonic()
    try:
        ns = parser.parse_args(["-C", str(challenge_dir), *argv])
    except SystemExit as exc:
        return {
            "argv": argv,
            "rc": 2,
            "error": f"invalid ctfctl arguments (code={exc.code})",
            "duration_s": round(time.monotonic() - started, 3),
            "log_ids": [],
            "output_ref": None,
            "output_hash": "",
            "output_preview": "",
            "output_tail": "",
        }

    if ns.root_command == "run":
        command = command_rest(ns)
        env_vars = dict(parse_env(item) for item in getattr(ns, "env", []))
        effective_timeout = ns.timeout if ns.timeout is not None else timeout
        meta = run_command(
            challenge_dir,
            command,
            tag=ns.tag,
            classification=ns.classification,
            network=ns.network,
            target=ns.target,
            port=ns.port,
            timeout=effective_timeout,
            force=ns.force,
            quiet=True,
            print_limit=ns.print_limit,
            input_file=ns.input_file,
            env_vars=env_vars,
            cwd_subdir=getattr(ns, "cwd", None),
            cancel_event=stop_event,
        )
        stdout_rel = str(meta.get("stdout_file") or "")
        stderr_rel = str(meta.get("stderr_file") or "")
        stdout_text = (challenge_dir / stdout_rel).read_text(encoding="utf-8", errors="replace") if stdout_rel and (challenge_dir / stdout_rel).is_file() else ""
        stderr_text = (challenge_dir / stderr_rel).read_text(encoding="utf-8", errors="replace") if stderr_rel and (challenge_dir / stderr_rel).is_file() else ""
        combined = stdout_text + (f"\n[stderr]\n{stderr_text}" if stderr_text else "")
        log_id = str(meta.get("id") or "")
        return {
            "argv": argv,
            "rc": int(meta.get("exit_code", 1)),
            "error": meta.get("error"),
            "duration_s": round(time.monotonic() - started, 3),
            "log_ids": [log_id] if log_id else [],
            "output_ref": stdout_rel or None,
            "output_hash": str(meta.get("stdout_sha256") or sha256_bytes(combined.encode("utf-8", errors="replace"))),
            "output_preview": _preview_text(combined),
            "output_tail": combined[-1800:],
            "raw_output": combined,
        }

    if ns.root_command == "tool":
        payload = dispatch_tool(challenge_dir, ns)
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        log_ids = sorted(set(LOG_ID_RE.findall(text)))
        return {
            "argv": argv,
            "rc": 0,
            "error": None,
            "duration_s": round(time.monotonic() - started, 3),
            "log_ids": log_ids,
            "output_ref": None,
            "output_hash": sha256_bytes(text.encode("utf-8", errors="replace")),
            "output_preview": _preview_text(text),
            "output_tail": text[-1800:],
            "raw_output": text,
        }

    raise CTFError(f"Unsupported action root: {ns.root_command}")


def _execute_action(
    challenge_dir: Path,
    action: Any,
    ctfctl_path: Path,
    timeout: float,
    *,
    work_subdir: str | None = None,
    stop_event: Any | None = None,
) -> dict[str, Any]:
    if isinstance(action, dict):
        kind = str(action.get("type") or action.get("action") or "").strip().lower()
        if kind == "write_file":
            return _execute_write_file(challenge_dir, action, work_subdir)
        if kind == "read_slice":
            return _execute_read_slice(challenge_dir, action)
        if kind == "add_fact":
            return _execute_add_fact(challenge_dir, action)
        if kind in {"run", "tool"} and isinstance(action.get("argv"), list):
            action = list(action["argv"])
        else:
            raise CTFError(f"Unsupported structured action type: {kind!r}")

    if not isinstance(action, list):
        raise CTFError(f"Action must be a command argv list or structured object: {action!r}")

    argv = _sanitize_argv(action)
    if ctfctl_path == DEFAULT_CTFCTL:
        return _execute_argv_inprocess(challenge_dir, argv, timeout, stop_event)

    # Explicit custom ctfctl_path fallback (preserves external wrapper overrides).
    started = time.monotonic()
    try:
        proc = subprocess.run(
            [str(ctfctl_path), "-C", str(challenge_dir), *argv],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        rc = proc.returncode
        output = (proc.stdout or "") + (proc.stderr or "")
        error = None
    except subprocess.TimeoutExpired:
        rc = 124
        output = ""
        error = f"timed out after {timeout:.0f}s"
    log_ids = sorted(set(LOG_ID_RE.findall(output)))
    return {
        "argv": argv,
        "rc": rc,
        "error": error,
        "duration_s": round(time.monotonic() - started, 3),
        "log_ids": log_ids,
        "output_ref": None,
        "output_hash": sha256_bytes(output.encode("utf-8", errors="replace")),
        "output_preview": _preview_text(output),
        "output_tail": output[-1800:],
        "raw_output": output,
    }


@dataclass
class SolveSummary:
    challenge: str
    category: str
    status: str
    reason: str | None
    rounds: int
    flag: str | None
    round_dir: Path | None
    round_records: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "challenge": self.challenge,
            "category": self.category,
            "status": self.status,
            "reason": self.reason,
            "rounds": self.rounds,
            "flag": self.flag,
            "round_dir": str(self.round_dir) if self.round_dir else None,
            "rounds_detail": self.round_records,
        }


def _persist_inline_facts(challenge_dir: Path, raw_facts: Any, default_evidence: list[str]) -> list[str]:
    if not isinstance(raw_facts, list):
        return []
    store = StateStore(challenge_dir)
    added: list[str] = []
    for item in raw_facts[:10]:
        if isinstance(item, dict):
            stmt = str(item.get("statement") or "").strip()
            ev = [str(e) for e in (item.get("evidence") or default_evidence) if str(e).strip()]
        else:
            stmt = str(item or "").strip()
            ev = list(default_evidence)
        if not stmt:
            continue
        try:
            rec = store.add_fact(statement=stmt, evidence=ev)
            added.append(rec["id"])
        except CTFError:
            pass
    return added


def run_solve(
    challenge_dir: Path,
    policy: Policy | None = None,
    backend: backends_module.Backend | None = None,
    max_rounds: int = 20,
    max_actions: int = 5,
    idle_limit: int = 4,
    action_timeout: float = 120.0,
    model_timeout: float = 300.0,
    extra_context: str | None = None,
    rounds_subdir: str | None = None,
    work_subdir: str | None = None,
    stop_event: Any | None = None,
    flag_regex: str | None = None,
    require_confirmation: bool = False,
    auto_triage: bool = False,
    ctfctl_path: Path = DEFAULT_CTFCTL,
) -> SolveSummary:
    """Run the solve loop against one challenge workspace until solved or stuck."""
    challenge_dir = challenge_dir.resolve()
    if not (challenge_dir / "state.yaml").is_file():
        raise CTFError(f"Not a challenge directory (missing state.yaml): {challenge_dir}")
    if policy is None:
        if backend is None:
            raise CTFError("run_solve requires a policy or a model backend.")
        policy = BackendPolicy(backend, timeout=model_timeout)

    if auto_triage and not (challenge_dir / "artifacts" / "triage" / "summary.json").is_file():
        try:
            triage_challenge(challenge_dir, timeout=min(action_timeout, 15.0))
        except Exception:
            pass

    store = StateStore(challenge_dir)
    data = store.load()
    category = str((data.get("challenge") or {}).get("category", "MISC")).upper()
    challenge_name = str((data.get("challenge") or {}).get("name", challenge_dir.name))
    rounds_dir = challenge_dir / "agent_rounds"
    if rounds_subdir:
        rounds_dir = rounds_dir / rounds_subdir
    rounds_dir.mkdir(parents=True, exist_ok=True)
    if work_subdir:
        (challenge_dir / work_subdir).mkdir(parents=True, exist_ok=True)

    history: list[dict[str, Any]] = []
    seen_command_keys: set[str] = set()
    seen_log_ids: set[str] = set()
    seen_output_hashes: set[str] = set()
    seen_files: set[str] = set()
    idle_rounds = 0
    invalid_rounds = 0
    effective_idle_limit = max(1, int(idle_limit))
    summary = SolveSummary(
        challenge=challenge_name,
        category=category,
        status="STUCK",
        reason=None,
        rounds=0,
        flag=None,
        round_dir=rounds_dir,
    )

    for round_index in range(1, max_rounds + 1):
        if stop_event is not None and stop_event.is_set():
            summary.status = "CANCELLED"
            summary.reason = "cancelled (another racer won or operator stop)"
            summary.rounds = len(history)
            break
        prompt = compose_round_prompt(challenge_dir, round_index, max_rounds, history, extra_context=extra_context)
        try:
            if isinstance(policy, BackendPolicy):
                response = policy.act(round_index, prompt, cancel_event=stop_event)
            else:
                response = policy.act(round_index, prompt)
        except Exception as exc:
            if stop_event is not None and stop_event.is_set():
                summary.status = "CANCELLED"
                summary.reason = "cancelled (another racer won or operator stop)"
                summary.rounds = len(history)
                break
            invalid_rounds += 1
            record = {
                "round": round_index,
                "analysis": f"invalid model reply: {exc}",
                "executed": [],
                "flag_candidate": None,
                "conclusion": None,
            }
            history.append(record)
            _write_round(rounds_dir, round_index, prompt, response=None, record=record)
            store.event("solve_round_invalid", {"round": round_index, "error": str(exc)})
            if invalid_rounds >= 2:
                summary.status = "STUCK"
                summary.reason = "model returned two consecutive unparseable replies"
                summary.rounds = round_index
                break
            continue

        invalid_rounds = 0
        if not isinstance(response, dict):
            raise CTFError("Policy returned a non-dict response.")

        analysis = str(response.get("analysis", "")).strip()
        conclusion = response.get("conclusion")
        flag_candidate = response.get("flag_candidate")
        raw_actions = response.get("commands")
        if raw_actions is None:
            raw_actions = response.get("actions")
        actions = [item for item in (raw_actions or []) if isinstance(item, (list, dict))][:max_actions]

        executed: list[dict[str, Any]] = []
        detected_real_flag: str | None = None
        round_new_logs: list[str] = []
        activity = False

        for action in actions:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                result = _execute_action(
                    challenge_dir,
                    action,
                    ctfctl_path,
                    action_timeout,
                    work_subdir=work_subdir,
                    stop_event=stop_event,
                )
            except CTFError as exc:
                result = {
                    "argv": action if isinstance(action, list) else None,
                    "action": action if isinstance(action, dict) else None,
                    "rc": -1,
                    "error": str(exc),
                    "duration_s": 0.0,
                    "log_ids": [],
                    "output_ref": None,
                    "output_hash": "",
                    "output_preview": "",
                    "output_tail": "",
                }

            raw_scan_text = str(result.pop("raw_output", result.get("output_tail", "")) or "")
            hints = detect_flags(raw_scan_text, pattern=flag_regex)
            result["flag_hints"] = hints
            executed.append(result)

            key = json.dumps(result.get("argv") if result.get("argv") is not None else result.get("action"), sort_keys=True)
            if key not in seen_command_keys:
                seen_command_keys.add(key)
                activity = True
            for log_id in result.get("log_ids", []):
                if log_id not in seen_log_ids:
                    seen_log_ids.add(log_id)
                    round_new_logs.append(log_id)
                    activity = True
            out_hash = str(result.get("output_hash") or "")
            if out_hash and out_hash not in seen_output_hashes:
                seen_output_hashes.add(out_hash)
                activity = True
            wrote_file = result.get("wrote_file")
            if wrote_file and wrote_file not in seen_files:
                seen_files.add(str(wrote_file))
                activity = True
            if result.get("added_fact"):
                activity = True
            for hint in hints:
                if not is_placeholder_flag(hint):
                    detected_real_flag = hint
                    activity = True
                    break

        inline_facts = _persist_inline_facts(challenge_dir, response.get("facts"), round_new_logs)
        if inline_facts:
            activity = True

        if stop_event is not None and stop_event.is_set():
            summary.status = "CANCELLED"
            summary.reason = "cancelled (another racer won or operator stop)"
            summary.rounds = len(history)
            break

        if not activity:
            idle_rounds += 1
        else:
            idle_rounds = 0

        model_candidate: str | None = None
        if flag_candidate:
            matches = detect_flags(str(flag_candidate), pattern=flag_regex, limit=1)
            if matches and not is_placeholder_flag(matches[0]):
                model_candidate = matches[0]

        chosen_flag = model_candidate if require_confirmation else (model_candidate or detected_real_flag)
        if chosen_flag:
            source = (
                (round_new_logs or sorted(seen_log_ids))[-1]
                if (round_new_logs or seen_log_ids)
                else f"agent-round-{round_index}"
            )
            try:
                flag_candidate_api(
                    challenge_dir,
                    chosen_flag,
                    source=source,
                    command=f"solver round {round_index}",
                    pattern=flag_regex,
                )
            except CTFError:
                pass
            store.event("solve_solved", {"round": round_index, "flag": chosen_flag, "source": source})
            summary.status = "SOLVED"
            summary.flag = chosen_flag
            summary.reason = f"flag found at round {round_index}"
            summary.rounds = round_index
            record = {
                "round": round_index,
                "analysis": analysis,
                "executed": executed,
                "flag_candidate": chosen_flag,
                "conclusion": conclusion,
            }
            history.append(record)
            _write_round(rounds_dir, round_index, prompt, response, record)
            break

        record = {
            "round": round_index,
            "analysis": analysis,
            "executed": executed,
            "flag_candidate": None,
            "conclusion": conclusion,
        }
        history.append(record)
        _write_round(rounds_dir, round_index, prompt, response, record)
        store.event(
            "solve_round",
            {
                "round": round_index,
                "analysis": analysis[:400],
                "actions": len(executed),
                "new_logs": round_new_logs,
                "facts_added": inline_facts,
                "conclusion": conclusion,
            },
        )

        if str(conclusion).strip().lower() == "stuck":
            summary.status = "STUCK"
            summary.reason = "policy concluded stuck"
            summary.rounds = round_index
            break
        if idle_rounds >= effective_idle_limit:
            summary.status = "STUCK"
            summary.reason = f"{effective_idle_limit} consecutive rounds with no new evidence"
            summary.rounds = round_index
            break
    else:
        summary.status = "STUCK"
        summary.reason = f"max rounds ({max_rounds}) reached"

    summary.round_records = history
    summary.rounds = len(history)
    (rounds_dir / "summary.json").write_text(
        json.dumps(summary.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def _write_round(
    rounds_dir: Path,
    round_index: int,
    prompt: str,
    response: dict[str, Any] | None,
    record: dict[str, Any],
) -> None:
    round_dir = rounds_dir / f"round-{round_index:02d}"
    round_dir.mkdir(parents=True, exist_ok=True)
    (round_dir / "prompt.md").write_text(prompt, encoding="utf-8")
    (round_dir / "response.json").write_text(
        json.dumps(response if response is not None else {"error": record.get("analysis")}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (round_dir / "record.json").write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def race_solve(
    challenge_dir: Path,
    backends: list[backends_module.Backend],
    per_worker_rounds: int = 6,
    max_actions: int = 5,
    idle_limit: int = 4,
    action_timeout: float = 120.0,
    model_timeout: float = 300.0,
    extra_context: str | None = None,
    flag_regex: str | None = None,
    require_confirmation: bool = False,
) -> dict[str, Any]:
    """Race multiple model backends on one challenge; first SOLVED wins & preempts others.

    Each worker gets its own ``agent_rounds/<backend>/`` and ``work/<backend>/``
    directories so round transcripts and helper scripts never collide. When any
    worker hits ``SOLVED``, ``stop_event`` is set and active commands/CLI calls
    in sibling workers are preempted via process-group termination.
    """
    challenge_dir = challenge_dir.resolve()
    if not backends:
        raise CTFError("race_solve requires at least one backend.")
    if not (challenge_dir / "state.yaml").is_file():
        raise CTFError(f"Not a challenge directory (missing state.yaml): {challenge_dir}")

    stop_event = threading.Event()
    results: list[tuple[str, SolveSummary]] = []
    results_lock = threading.Lock()

    def worker(backend: backends_module.Backend) -> None:
        subdir = re.sub(r"[^A-Za-z0-9._-]", "-", backend.name or "worker")
        summary = run_solve(
            challenge_dir,
            backend=backend,
            max_rounds=per_worker_rounds,
            max_actions=max_actions,
            idle_limit=idle_limit,
            action_timeout=action_timeout,
            model_timeout=model_timeout,
            extra_context=extra_context,
            rounds_subdir=subdir,
            work_subdir=f"work/{subdir}",
            stop_event=stop_event,
            flag_regex=flag_regex,
            require_confirmation=require_confirmation,
        )
        with results_lock:
            results.append((backend.name, summary))
        if summary.status == "SOLVED":
            stop_event.set()

    threads = [threading.Thread(target=worker, args=(backend,), daemon=True) for backend in backends]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    winner_name = next((name for name, summary in results if summary.status == "SOLVED"), None)
    winner = next((summary for name, summary in results if summary.status == "SOLVED"), None)
    status = "SOLVED" if winner else "STUCK"
    reason = winner.reason if winner else ("no backend solved within caps" if results else "no workers returned")
    per_backend = [
        {
            "backend": name,
            "status": summary.status,
            "rounds": summary.rounds,
            "flag": summary.flag,
            "reason": summary.reason,
        }
        for name, summary in results
    ]
    rounds_dir = challenge_dir / "agent_rounds"
    rounds_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "schema_version": 1,
        "challenge": str((StateStore(challenge_dir).load().get("challenge") or {}).get("name", challenge_dir.name)),
        "status": status,
        "reason": reason,
        "winner_backend": winner_name,
        "flag": winner.flag if winner else None,
        "per_backend": per_backend,
        "round_dir": str(rounds_dir),
    }
    (rounds_dir / "race-summary.json").write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return record
