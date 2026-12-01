"""Minimal dependency-free SVG charts for benchmark reports (confusion matrices, latency bars)."""
from __future__ import annotations

from html import escape


def confusion_svg(matrix: list, labels: list, title: str, xlab: str = "predicted", ylab: str = "actual") -> str:
    n = len(labels)
    cell, left, top = 70, 150, 60
    w, h = left + n * cell + 20, top + n * cell + 60
    mx = max([max(r) for r in matrix] + [1])
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" font-family="Arial" font-size="12">',
             f'<text x="{w / 2}" y="20" text-anchor="middle" font-size="14" font-weight="bold">{escape(title)}</text>',
             f'<text x="{left + n * cell / 2}" y="{top - 25}" text-anchor="middle">{escape(xlab)}</text>',
             f'<text x="15" y="{top + n * cell / 2}" transform="rotate(-90 15 {top + n * cell / 2})" text-anchor="middle">{escape(ylab)}</text>']
    for j, lab in enumerate(labels):
        parts.append(f'<text x="{left + j * cell + cell / 2}" y="{top - 8}" text-anchor="middle">{escape(str(lab))}</text>')
    for i, lab in enumerate(labels):
        parts.append(f'<text x="{left - 8}" y="{top + i * cell + cell / 2 + 4}" text-anchor="end">{escape(str(lab))}</text>')
        for j in range(n):
            v = matrix[i][j]
            a = 0.08 + 0.85 * (v / mx)
            col = "27,127,59" if i == j else "176,58,46"
            parts.append(f'<rect x="{left + j * cell}" y="{top + i * cell}" width="{cell - 2}" height="{cell - 2}" '
                         f'fill="rgba({col},{a:.2f})" stroke="#999"/>')
            parts.append(f'<text x="{left + j * cell + cell / 2}" y="{top + i * cell + cell / 2 + 5}" '
                         f'text-anchor="middle" font-size="16">{v}</text>')
    parts.append("</svg>")
    return "".join(parts)


def latency_svg(stats: dict, title: str) -> str:
    """stats: {stage: {"median": ms, "p95": ms, "max": ms}}"""
    stages = [s for s in stats if stats[s].get("median") is not None]
    bar_h, left, top = 22, 230, 50
    w, h = 820, top + len(stages) * (bar_h * 2 + 10) + 40
    mx = max([stats[s]["max"] or 0 for s in stages] + [1])
    sc = (w - left - 120) / mx
    p = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" font-family="Arial" font-size="12">',
         f'<text x="{w / 2}" y="22" text-anchor="middle" font-size="14" font-weight="bold">{escape(title)}</text>',
         f'<rect x="{left}" y="30" width="12" height="10" fill="#2e86c1"/><text x="{left + 16}" y="39">median</text>',
         f'<rect x="{left + 80}" y="30" width="12" height="10" fill="#d35400"/><text x="{left + 96}" y="39">p95</text>']
    for k, s in enumerate(stages):
        y = top + k * (bar_h * 2 + 10)
        p.append(f'<text x="{left - 8}" y="{y + bar_h + 4}" text-anchor="end">{escape(s)}</text>')
        for off, key, col in ((0, "median", "#2e86c1"), (bar_h, "p95", "#d35400")):
            v = stats[s][key] or 0
            p.append(f'<rect x="{left}" y="{y + off}" width="{max(1, v * sc):.1f}" height="{bar_h - 3}" fill="{col}"/>')
            p.append(f'<text x="{left + max(1, v * sc) + 4:.1f}" y="{y + off + 14}">{v:.1f} ms</text>')
    p.append("</svg>")
    return "".join(p)
