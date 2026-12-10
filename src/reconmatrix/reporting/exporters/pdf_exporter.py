"""PDF summary export.

Requires ``reportlab`` (the optional ``pdf`` extra). It is imported lazily so the core
framework has no hard dependency on it — if it isn't installed, :func:`export_pdf` returns
``False`` and the report generator simply skips the PDF. The document is a concise
executive summary (scan meta, scores, headline stats, top technologies/findings), not a
dump of every row — the HTML report remains the full interactive view.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def export_pdf(data: dict[str, Any], boot: dict[str, Any], path: Path) -> bool:
    """Write a summary PDF from the collected data + precomputed dashboard boot payload.
    Returns True if written, False if reportlab is unavailable."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import cm
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError:
        return False

    styles = getSampleStyleSheet()
    scan = boot.get("meta", {}).get("scan", {})
    stats = boot.get("stats", {})
    aggregates = boot.get("aggregates", {})
    surface = aggregates.get("attack_surface_score", {})
    recon = aggregates.get("recon_score", {})

    story: list[Any] = [
        Paragraph("ReconMatrix Recon — Report", styles["Title"]),
        Paragraph(f"Target: <b>{scan.get('target', '-')}</b>", styles["Normal"]),
        Paragraph(f"Status: {scan.get('status', '-')}", styles["Normal"]),
        Paragraph(
            f"Started: {scan.get('started_at', '-')} &nbsp; "
            f"Finished: {scan.get('finished_at', '-')}",
            styles["Normal"],
        ),
        Spacer(1, 0.4 * cm),
        Paragraph(
            f"<b>Attack surface:</b> {surface.get('score', 0)}/100 ({surface.get('label', '-')}) "
            f"&nbsp;&nbsp; <b>Recon coverage:</b> {recon.get('score', 0)}/100 "
            f"(grade {recon.get('grade', '-')})",
            styles["Normal"],
        ),
        Spacer(1, 0.4 * cm),
        Paragraph("Headline statistics", styles["Heading2"]),
    ]

    stat_keys = [
        ("Subdomains", "subdomains"),
        ("Live hosts", "live_hosts"),
        ("IP addresses", "ip_addresses"),
        ("Open ports", "open_ports"),
        ("Technologies", "technologies"),
        ("URLs", "urls"),
        ("CMS detections", "cms"),
        ("Interesting findings", "interesting_findings"),
        ("Secrets/exposures", "secrets"),
        ("Screenshots", "screenshots"),
    ]
    stat_rows = [["Metric", "Count"]]
    stat_rows += [[label, str(stats.get(key, 0))] for label, key in stat_keys]
    stat_table = Table(stat_rows, colWidths=[8 * cm, 4 * cm])
    stat_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f6feb")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f3f7")]),
            ]
        )
    )
    story.append(stat_table)
    story.append(Spacer(1, 0.4 * cm))

    top_tech = aggregates.get("top_technologies", [])
    if top_tech:
        story.append(Paragraph("Top technologies", styles["Heading2"]))
        rows = [["Technology", "Hosts"]] + [
            [str(t.get("label", "")), str(t.get("count", ""))] for t in top_tech[:10]
        ]
        story.append(_simple_table(Table, TableStyle, colors, cm, rows))
        story.append(Spacer(1, 0.4 * cm))

    finding_types = aggregates.get("finding_types", [])
    if finding_types:
        story.append(Paragraph("Interesting findings", styles["Heading2"]))
        rows = [["Type", "Count"]] + [
            [str(f.get("label", "")), str(f.get("count", ""))] for f in finding_types[:12]
        ]
        story.append(_simple_table(Table, TableStyle, colors, cm, rows))

    path.parent.mkdir(parents=True, exist_ok=True)
    SimpleDocTemplate(str(path), pagesize=A4, title="ReconMatrix Recon Report").build(story)
    return True


def _simple_table(
    table_cls: Any, style_cls: Any, colors: Any, cm: Any, rows: list[list[str]]
) -> Any:
    table = table_cls(rows, colWidths=[8 * cm, 4 * cm])
    table.setStyle(
        style_cls(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#30363d")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ]
        )
    )
    return table
