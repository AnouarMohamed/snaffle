#!/usr/bin/env python3
"""Render a plain-text terminal transcript as an auditable SVG screenshot."""

import argparse
import html
import textwrap
from pathlib import Path


def color(line: str) -> str:
    if line.startswith("$"):
        return "#7ee787"
    if "[session]" in line:
        return "#d2a8ff"
    if "[credential]" in line:
        return "#ffa657"
    if "[HTTP]" in line or "[TLS]" in line:
        return "#79c0ff"
    if "PASS" in line or line.startswith("ok  "):
        return "#7ee787"
    return "#d4d4d4"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("transcript", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--title", default="Snaffle — recorded terminal output")
    parser.add_argument("--width", type=int, default=1600)
    args = parser.parse_args()

    wrapped = []
    for raw in args.transcript.read_text().splitlines():
        if not raw:
            wrapped.append("")
            continue
        lines = textwrap.wrap(
            raw,
            width=142,
            replace_whitespace=False,
            drop_whitespace=False,
            subsequent_indent="    ",
        )
        wrapped.extend(lines or [""])

    line_height = 23
    top = 70
    height = top + line_height * len(wrapped) + 28
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{args.width}" height="{height}" viewBox="0 0 {args.width} {height}">',
        '<rect width="100%" height="100%" rx="12" fill="#111418"/>',
        f'<path d="M0 12 Q0 0 12 0 H{args.width - 12} Q{args.width} 0 {args.width} 12 V44 H0Z" fill="#252a31"/>',
        '<circle cx="24" cy="22" r="7" fill="#ff5f57"/>',
        '<circle cx="48" cy="22" r="7" fill="#febc2e"/>',
        '<circle cx="72" cy="22" r="7" fill="#28c840"/>',
        f'<text x="100" y="28" fill="#c9d1d9" font-family="DejaVu Sans, sans-serif" font-size="16">{html.escape(args.title)}</text>',
        '<g font-family="DejaVu Sans Mono, monospace" font-size="15">',
    ]
    for index, line in enumerate(wrapped):
        y = top + index * line_height
        parts.append(
            f'<text x="24" y="{y}" xml:space="preserve" fill="{color(line)}">{html.escape(line)}</text>'
        )
    parts.extend(["</g>", "</svg>", ""])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(parts))


if __name__ == "__main__":
    main()
