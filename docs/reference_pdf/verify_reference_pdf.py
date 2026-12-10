#!/usr/bin/env python3
"""Sanity-check a generated detection module reference PDF.

Usage:  python verify_reference_pdf.py <reference.pdf> [module_reference_data.json]
Requires: pypdf.

Fails (exit 1) unless the PDF opens, has pages, and mentions every module title
and module ID listed in the data file. Run by CI after building the PDF.
"""
import json
import re
import sys
from pathlib import Path

from pypdf import PdfReader

HERE = Path(__file__).resolve().parent


def squash(text: str) -> str:
    """Drop all whitespace so titles that wrap across lines still match."""
    return re.sub(r"\s+", "", text)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    pdf = Path(argv[0])
    data = Path(argv[1]) if len(argv) > 1 else HERE / "module_reference_data.json"
    modules = json.loads(data.read_text(encoding="utf-8"))
    reader = PdfReader(str(pdf))
    text = squash("\n".join(page.extract_text() or "" for page in reader.pages))
    problems = []
    if len(reader.pages) < 1:
        problems.append("PDF has no pages")
    for module in modules:
        for field in ("title", "id"):
            if squash(module[field]) not in text:
                problems.append(f"module {module['num']}: {field} {module[field]!r} not found in the PDF")
    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print(f"OK: {pdf.name} has {len(reader.pages)} pages and covers all {len(modules)} modules.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
