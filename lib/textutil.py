"""Text hygiene for everything stored or shown: labels, requesters, prompts, notifications."""

from __future__ import annotations

import unicodedata


def _keep(ch: str) -> str:
    # Cc: control characters (ESC, BEL, newlines...); Cf: format characters (bidi overrides,
    # zero-width joiners and spaces) that can make text read differently from what it is.
    category = unicodedata.category(ch)
    if category == "Cc":
        return " "
    if category == "Cf":
        return ""
    return ch


def clean(text: str, limit: int = 120) -> str:
    s = " ".join("".join(_keep(ch) for ch in text).split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def markup_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
