"""XML export of the full collected scan data.

Mirrors ``report.json`` as an XML tree so downstream tooling that prefers XML can consume
it. ``xml.etree`` handles all escaping; keys are sanitised to valid XML tag names and text
is stripped of characters XML 1.0 forbids so a hostile title/header can't produce an
invalid document.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

_INVALID_TAG_CHARS = re.compile(r"[^A-Za-z0-9_.-]")


def _safe_tag(key: str) -> str:
    tag = _INVALID_TAG_CHARS.sub("_", key)
    if not tag or not (tag[0].isalpha() or tag[0] == "_"):
        tag = f"_{tag}"
    return tag


def _is_valid_xml_char(codepoint: int) -> bool:
    # XML 1.0 valid chars: tab/LF/CR, 0x20-0xD7FF, 0xE000-0xFFFD, 0x10000-0x10FFFF.
    return (
        codepoint in (0x09, 0x0A, 0x0D)
        or 0x20 <= codepoint <= 0xD7FF
        or 0xE000 <= codepoint <= 0xFFFD
        or 0x10000 <= codepoint <= 0x10FFFF
    )


def _clean_text(value: object) -> str:
    return "".join(ch for ch in str(value) if _is_valid_xml_char(ord(ch)))


def _build(parent: ET.Element, key: str, value: Any) -> None:
    tag = _safe_tag(key)
    if isinstance(value, dict):
        node = ET.SubElement(parent, tag)
        for child_key, child_value in value.items():
            _build(node, str(child_key), child_value)
    elif isinstance(value, (list, tuple)):
        node = ET.SubElement(parent, tag)
        for item in value:
            _build(node, "item", item)
    else:
        node = ET.SubElement(parent, tag)
        if value is not None:
            node.text = _clean_text(value)


def export_xml(data: dict[str, Any], path: Path) -> None:
    root = ET.Element("report")
    for key, value in data.items():
        _build(root, str(key), value)
    tree = ET.ElementTree(root)
    ET.indent(tree)
    path.parent.mkdir(parents=True, exist_ok=True)
    tree.write(path, encoding="utf-8", xml_declaration=True)
