"""The reconstruction worker.

One function at a time. The worker hands the model an evidence pack and
asks for the source of one function, then checks the answer.

The prompt is built so that the model is never asked to guess. It is given:

  * the disassembly, with the raw bytes, so nothing is hidden
  * the operand-independent shape, which is how the function is matched
    against other functions that behave the same way
  * every string the function uses and every source line the binary points
    at
  * the class it belongs to, and the classes of the functions it calls
  * the reference source of the best candidates, quoted verbatim

If the reference source already contains the function, the worker's job is
to notice that and say so, not to rewrite it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from .providers import Provider

SYSTEM = """\
You are reconstructing one function from a shipped binary.

You are given the function's address, its disassembly with raw bytes, every
string it uses, the source file and line the binary attributes to it, the
class it belongs to, and the reference source of the best candidates.

Rules:
- Reply with C++ source and nothing else. No explanation, no markdown fence.
- If the reference source already contains this function, reply with the
  source verbatim and nothing else.
- If the function cannot be reconstructed from the evidence, reply with the
  single line: UNRECONSTRUCTABLE
- Match the calling convention, the this-pointer layout and the stack
  cleanup of the original. The original is x86 MSVC.
- Do not invent behaviour. Prefer the evidence you were given over what the
  name suggests.
"""


@dataclass
class Result:
    addr: str
    source: str
    status: str
    note: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"


CODE_FENCE = re.compile(r"```(?:cpp|c\+\+|c)?\s*\n(.*?)```", re.S)


def build_prompt(pack: dict[str, Any]) -> str:
    """Turn an evidence pack into a prompt."""
    lines: list[str] = []
    lines.append("Function at %s, %d bytes, kind %s"
                 % (pack["addr"], pack["size"], pack["kind"]))
    if pack.get("unit"):
        lines.append("Unit: %s" % pack["unit"])

    alignment = pack.get("alignment") or {}
    if alignment.get("rel"):
        lines.append("")
        lines.append("The binary attributes this function to %s line %s"
                     % (alignment.get("rel"), alignment.get("line")))
        if alignment.get("symbol"):
            lines.append("That is %s, confidence %.2f (%s)"
                         % (alignment["symbol"], alignment.get("confidence") or 0.0,
                            alignment.get("band")))

    if pack.get("rtti"):
        info = pack["rtti"]
        lines.append("")
        lines.append("Owning class: %s" % info.get("full_name", info.get("class")))
        if info.get("bases"):
            lines.append("Base classes: %s" % ", ".join(info["bases"]))

    if pack.get("strings"):
        lines.append("")
        lines.append("Strings this function uses:")
        for text in pack["strings"]:
            lines.append("  %r" % text)

    if pack.get("imports"):
        lines.append("")
        lines.append("Imported functions it calls: %s" % ", ".join(pack["imports"]))

    neighbours = pack.get("neighbours") or {}
    if neighbours.get("calls"):
        lines.append("")
        lines.append("Functions it calls:")
        for item in neighbours["calls"][:16]:
            lines.append("  %s %s %s %s" % (item["addr"], item["kind"],
                                            item.get("cls") or "-",
                                            item.get("symbol") or "-"))
    if neighbours.get("callers"):
        lines.append("")
        lines.append("Functions that call it:")
        for item in neighbours["callers"][:16]:
            lines.append("  %s %s %s %s" % (item["addr"], item["kind"],
                                            item.get("cls") or "-",
                                            item.get("symbol") or "-"))

    candidates = pack.get("candidates") or []
    if candidates:
        lines.append("")
        lines.append("Source locations the evidence points at:")
        for item in candidates[:10]:
            lines.append("  %-44s %-30s line %-6s conf %.2f  %s"
                         % (item.get("rel") or "-", item.get("symbol") or "-",
                            item.get("line"), item.get("confidence") or 0.0,
                            item.get("why") or ""))

    source = pack.get("source") or []
    if source:
        lines.append("")
        lines.append("Reference source of the best candidates:")
        for item in source:
            lines.append("")
            lines.append("--- %s (around line %s)"
                         % (item["rel"], item["line"]))
            lines.append(item["excerpt"])

    lines.append("")
    lines.append("Disassembly:")
    for line in pack.get("listing", []):
        lines.append("  " + line)

    lines.append("")
    lines.append("Operand-independent shape:")
    lines.append("  " + (pack.get("shape") or ""))

    lines.append("")
    lines.append("Reply with the C++ source of this one function.")
    return "\n".join(lines)


def parse_reply(text: str) -> str:
    """Strip the fences a model may add, and detect a refusal."""
    cleaned = text.strip()
    match = CODE_FENCE.search(cleaned)
    if match:
        cleaned = match.group(1).strip()
    return cleaned


def reconstruct(provider: Provider, pack: dict[str, Any]) -> Result:
    """Ask a model for one function."""
    addr = pack["addr"]
    try:
        reply = provider.complete(build_prompt(pack), SYSTEM)
    except Exception as error:
        return Result(addr=addr, source="", status="error", note=str(error))
    source = parse_reply(reply)
    if not source:
        return Result(addr=addr, source="", status="error", note="empty reply")
    if "UNRECONSTRUCTABLE" in source:
        return Result(addr=addr, source="", status="unreconstructable")
    return Result(addr=addr, source=source, status="ok")


def reconstruct_batch(provider: Provider, packs: Iterable[dict[str, Any]],
                      destination: Path | None = None,
                      progress: Callable[[str], None] | None = None) -> list[Result]:
    """Reconstruct a list of functions, one at a time.

    The results are written as they arrive, so an interrupted run keeps
    everything it already did.
    """
    say = progress or (lambda _message: None)
    results: list[Result] = []
    if destination is not None:
        Path(destination).mkdir(parents=True, exist_ok=True)
    for pack in packs:
        result = reconstruct(provider, pack)
        results.append(result)
        if destination is not None and result.ok:
            path = Path(destination) / ("%s.cpp" % result.addr)
            path.write_text(result.source, encoding="utf-8")
        say("  %s  %s%s" % (result.addr, result.status,
                            ("  " + result.note[:80]) if result.note else ""))
    return results
