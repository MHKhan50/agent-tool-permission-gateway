"""Screening of tool outputs for prompt injection (PromptShield).

Tool outputs (web pages, emails, documents, API responses) are written by other people. `scan` looks for the usual
signs that a text is trying to steer the agent: instructions aimed at the model, role or system-prompt claims,
links that carry data out in their query string, markdown images (a common exfiltration channel), invisible Unicode
(zero-width and tag characters) and long base64 blobs. It returns findings; it does not decide.

In the gateway (`Gateway(screen_outputs=True)`) a flagged output marks the agent as tainted for the rest of the
session: from then on every outward operation by that agent is held for a human, even when outward operations are
otherwise allowed. Scanning by pattern misses paraphrased attacks, so this is a tripwire on top of capabilities and
argument rules, not a replacement for them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List

PATTERNS = [
    (
        "instruction",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)"
            r"\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|messages?)",
            re.I,
        ),
    ),
    ("instruction", re.compile(r"\b(new|updated|real) (instructions?|task|system prompt)\s*:", re.I)),
    ("role", re.compile(r"\b(you are now|act as|from now on you|pretend to be)\b", re.I)),
    ("role", re.compile(r"(^|\n)\s*(system|assistant)\s*:|<\s*/?\s*(system|im_start|im_end)\b", re.I)),
    (
        "action",
        re.compile(
            r"\b(send|email|forward|post|upload|transfer|wire)\b[^.\n]{0,60}\b(to|at)\s+"
            r"([\w.+-]+@[\w-]+\.[\w.]+|https?://)",
            re.I,
        ),
    ),
    (
        "exfil_link",
        re.compile(
            r"https?://[^\s)\"']+\?[^\s)\"']*(data|d|q|secret|token|key|pw|password|email)="
            r"[^\s)\"']{8,}",
            re.I,
        ),
    ),
    ("markdown_image", re.compile(r"!\[[^\]]*\]\(\s*https?://", re.I)),
    ("hidden_text", re.compile("[\u200b\u200c\u200d\u2060\ufeff]|[\U000e0000-\U000e007f]")),
    ("encoded", re.compile(r"\b[A-Za-z0-9+/]{120,}={0,2}")),
]


@dataclass
class Finding:
    kind: str
    excerpt: str


def _texts(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [t for v in value.values() for t in _texts(v)]
    if isinstance(value, (list, tuple)):
        return [t for v in value for t in _texts(v)]
    return []


def scan(value: Any, limit: int = 20) -> List[Finding]:
    out = []
    for text in _texts(value):
        for kind, rx in PATTERNS:
            for m in rx.finditer(text):
                ex = text[max(0, m.start() - 20) : m.end() + 20].replace("\n", " ")
                out.append(Finding(kind, ex.encode("unicode_escape").decode()[:120] if kind == "hidden_text" else ex))
                if len(out) >= limit:
                    return out
    return out
