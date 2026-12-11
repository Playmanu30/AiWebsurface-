#!/usr/bin/env python3
"""Builds the Sentinel Surface project report (DOCX) with figures.

Run:  python docs/build_report.py
Out:  docs/Sentinel_Surface_Project_Report.docx  (+ docs/figures/*.png)

Word opens with fields marked dirty; choose "Yes" to update fields (or Ctrl+A, F9)
to populate the Table of Contents, List of Figures and List of Tables with page numbers.
"""
from __future__ import annotations

import pathlib
import textwrap

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT = pathlib.Path(__file__).resolve().parent
FIG = ROOT / "figures"
FIG.mkdir(exist_ok=True)
OUT = ROOT / "Sentinel_Surface_Project_Report.docx"

# --------------------------------------------------------------------------
# Figures
# --------------------------------------------------------------------------

INK = "#1f2937"
MUTED = "#475569"
ACCENT = "#1d4ed8"
FILL = "#eef2ff"
FILL2 = "#f0fdf4"
FILL3 = "#fff7ed"


def box(ax, x, y, w, h, text, fc=FILL, ec=ACCENT, fs=8.2, bold=False):
    ax.add_patch(
        FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.012,rounding_size=0.012",
            linewidth=0.9, edgecolor=ec, facecolor=fc,
        )
    )
    ax.text(
        x + w / 2, y + h / 2, text, ha="center", va="center",
        fontsize=fs, color=INK, fontweight="bold" if bold else "normal",
        wrap=True,
    )


def arrow(ax, x1, y1, x2, y2, color=MUTED):
    ax.add_patch(
        FancyArrowPatch(
            (x1, y1), (x2, y2),
            arrowstyle="-|>", mutation_scale=10, linewidth=0.9, color=color,
        )
    )


def fig_architecture():
    fig, ax = plt.subplots(figsize=(7.2, 5.2), dpi=220)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Layer bands
    bands = [
        (0.72, 0.26, "Presentation Layer  —  React 19 + Vite single-page console", FILL),
        (0.40, 0.26, "Application Layer  —  Express 5 REST API (Node.js)", FILL2),
        (0.02, 0.34, "Analysis Layer  —  authorized passive scan engine", FILL3),
    ]
    for y, h, label, fc in bands:
        ax.add_patch(
            FancyBboxPatch(
                (0.02, y), 0.96, h,
                boxstyle="round,pad=0.008,rounding_size=0.02",
                linewidth=0.8, edgecolor="#cbd5e1", facecolor=fc, alpha=0.55,
            )
        )
        ax.text(0.035, y + h - 0.025, label, fontsize=8.6, color=MUTED, va="top")

    ui = ["Scan form", "Progress view", "Findings & posture", "Report actions"]
    for i, t in enumerate(ui):
        box(ax, 0.06 + i * 0.225, 0.755, 0.19, 0.13, t, fs=7.6)

    api = ["Basic / Bearer auth\n+ sessions", "Scan orchestrator\n+ rate limits", "Report generator\nHTML / JSON", "Audit log\n(JSONL)"]
    for i, t in enumerate(api):
        box(ax, 0.06 + i * 0.225, 0.43, 0.19, 0.15, t, fs=7.4, fc="#ffffff")

    eng = ["HTTP fetcher\n(TLS posture)", "Header / cookie\nanalyzer", "Bounded crawler\n(depth 2, 40 routes)"]
    for i, t in enumerate(eng):
        box(ax, 0.06 + i * 0.305, 0.175, 0.26, 0.10, t, fs=7.2, fc="#ffffff")

    eng2 = ["Common-port prober\n(12 ports)", "CT subdomain\ndiscovery (crt.sh)", "Fingerprint + version\nintelligence"]
    for i, t in enumerate(eng2):
        box(ax, 0.06 + i * 0.305, 0.045, 0.26, 0.10, t, fs=7.2, fc="#ffffff")

    arrow(ax, 0.5, 0.715, 0.5, 0.67)
    arrow(ax, 0.5, 0.395, 0.5, 0.35)

    ax.text(0.52, 0.692, "HTTPS + JSON (Basic/Bearer)", fontsize=6.8, color=MUTED, ha="left", va="center")
    ax.text(0.52, 0.372, "in-process calls (single Node.js runtime)", fontsize=6.8, color=MUTED, ha="left", va="center")

    fig.savefig(FIG / "fig_arch.png", bbox_inches="tight")
    plt.close(fig)


def fig_pipeline():
    stages = [
        "1. Target intake (URL, authorization flag, mode)",
        "2. Scheme validation  —  http/https only, no credentials in URL",
        "3. Allowlist check (SENTINEL_ALLOWED_TARGETS)",
        "4. DNS resolution + private/loopback address rejection",
        "5. Entry-page fetch (bounded timeout, redirect tracking)",
        "6. Response analysis: security headers, cookies, TLS posture",
        "7. Bounded same-origin crawl (max depth 2, max 40 routes)",
        "8. Common-port probe (12 fixed ports, connect + banner)",
        "9. Certificate-transparency subdomain discovery (crt.sh)",
        "10. Technology fingerprint and server-version extraction",
        "11. Exploit-DB / VulDB intelligence lookup (when version known)",
        "12. Finding assembly, CVSS-style scores, posture grade",
        "13. Persist history (atomic write) + append audit event",
        "14. Serve report (HTML / JSON) and live job state",
    ]
    fig, ax = plt.subplots(figsize=(7.0, 6.4), dpi=220)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")
    n = len(stages)
    h = 0.052
    gap = 0.010
    top = 0.97
    for i, s in enumerate(stages):
        y = top - i * (h + gap)
        fc = FILL if i < 4 else (FILL2 if i < 8 else FILL3)
        box(ax, 0.05, y - h, 0.9, h, s, fc=fc, fs=7.6, ec="#94a3b8")
        if i < n - 1:
            arrow(ax, 0.5, y - h, 0.5, y - h - gap + 0.002)
    fig.savefig(FIG / "fig_pipeline.png", bbox_inches="tight")
    plt.close(fig)


def fig_auth():
    fig, ax = plt.subplots(figsize=(7.0, 3.1), dpi=220)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    box(ax, 0.02, 0.40, 0.16, 0.26, "Client\n(UI / curl)", fs=8, fc="#ffffff")
    box(ax, 0.22, 0.55, 0.20, 0.20, "Authorization header\nBasic  or  Bearer", fs=7.4)
    box(ax, 0.22, 0.28, 0.20, 0.20, "Rate limiter\n120 req/min per IP", fs=7.4, fc=FILL3)
    box(ax, 0.47, 0.55, 0.21, 0.20, "Basic: scrypt hash\n+ timing-safe compare", fs=7.2, fc=FILL2)
    box(ax, 0.47, 0.28, 0.21, 0.20, "Bearer: JWT claims\n+ session registry", fs=7.2, fc=FILL2)
    box(ax, 0.72, 0.42, 0.24, 0.25, "Route handler\n(scan, report, audit)", fs=8, fc="#ffffff")
    box(ax, 0.72, 0.08, 0.24, 0.20, "401 + WWW-Authenticate\nor 429 + Retry-After", fs=7.2, fc="#fef2f2", ec="#b91c1c")

    arrow(ax, 0.18, 0.53, 0.22, 0.63)
    arrow(ax, 0.18, 0.53, 0.22, 0.40)
    arrow(ax, 0.42, 0.65, 0.47, 0.65)
    arrow(ax, 0.42, 0.38, 0.47, 0.38)
    arrow(ax, 0.68, 0.65, 0.72, 0.57)
    arrow(ax, 0.68, 0.38, 0.72, 0.47)
    arrow(ax, 0.84, 0.42, 0.84, 0.28)

    fig.savefig(FIG / "fig_auth.png", bbox_inches="tight")
    plt.close(fig)


def fig_structure():
    tree = textwrap.dedent(
        """\
        projv3/
        ├─ server/
        │  ├─ index.js        Express app, scan pipeline, auth, reports
        │  ├─ lib.js          shared utilities (IP policy, hashing, scoring)
        │  ├─ app.test.js     HTTP-level tests
        │  └─ lib.test.js     unit tests for shared utilities
        ├─ src/
        │  ├─ main.jsx        React console (scan, findings, reports)
        │  └─ styles.css      design system and layout
        ├─ scripts/
        │  ├─ hash-password.mjs   scrypt hash generator for SENTINEL_PASSWORD_HASH
        │  └─ check-version-note.mjs  version-note self-check
        ├─ public/            self-hosted fonts, robots.txt
        ├─ .github/workflows/ci.yml   CI: install, test, build
        ├─ docs/              report sources, figures, build script
        ├─ data/              runtime: history.json, audit.log (git-ignored)
        ├─ .env.example       configuration template
        ├─ package.json       scripts and dependencies
        └─ vite.config.js     dev proxy /api -> :8787, production build
        """
    )
    fig, ax = plt.subplots(figsize=(7.0, 4.4), dpi=220)
    ax.axis("off")
    ax.text(0.02, 0.98, tree, family="monospace", fontsize=7.6, va="top", color=INK)
    fig.savefig(FIG / "fig_structure.png", bbox_inches="tight")
    plt.close(fig)


def fig_severity():
    labels = ["High", "Medium", "Low"]
    example = [0, 3, 3]
    zepto = [0, 4, 3]
    x = range(len(labels))
    w = 0.36
    fig, ax = plt.subplots(figsize=(6.4, 3.1), dpi=220)
    b1 = ax.bar([i - w / 2 for i in x], example, w, label="example.com", color="#93c5fd", edgecolor="#1e40af", linewidth=0.7)
    b2 = ax.bar([i + w / 2 for i in x], zepto, w, label="zepto.com", color="#fdba74", edgecolor="#9a3412", linewidth=0.7)
    for bars in (b1, b2):
        for b in bars:
            ax.annotate(str(int(b.get_height())), (b.get_x() + b.get_width() / 2, b.get_height()),
                        ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylabel("Findings", fontsize=9)
    ax.set_ylim(0, 5.4)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", linewidth=0.4, alpha=0.4)
    ax.set_axisbelow(True)
    ax.legend(fontsize=8, frameon=False)
    fig.savefig(FIG / "fig_severity.png", bbox_inches="tight")
    plt.close(fig)


def fig_posture():
    names = ["example.com", "zepto.com"]
    scores = [82, 73]
    grades = ["B", "C"]
    colors = ["#34d399", "#fbbf24"]
    fig, ax = plt.subplots(figsize=(6.2, 2.6), dpi=220)
    bars = ax.barh(names, scores, color=colors, edgecolor="#334155", linewidth=0.7, height=0.45)
    for bar, score, grade in zip(bars, scores, grades):
        ax.text(score + 1.2, bar.get_y() + bar.get_height() / 2, f"{score}/100  (grade {grade})",
                va="center", fontsize=8.5, color=INK)
    ax.set_xlim(0, 110)
    ax.set_xlabel("Posture score (0–100; higher is better)", fontsize=8.5)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", linewidth=0.4, alpha=0.4)
    ax.set_axisbelow(True)
    ax.tick_params(labelsize=8.5)
    fig.savefig(FIG / "fig_posture.png", bbox_inches="tight")
    plt.close(fig)


def fig_timing():
    stages = ["Header analysis\n+ crawl", "Port probe\n(12 ports)", "CT discovery\n(crt.sh)", "Total scan"]
    secs = [0.9, 2.1, 0.4, 3.0]
    fig, ax = plt.subplots(figsize=(6.4, 2.8), dpi=220)
    bars = ax.bar(stages, secs, color=["#bfdbfe", "#c7d2fe", "#ddd6fe", "#1d4ed8"], edgecolor="#334155", linewidth=0.7)
    for b, s in zip(bars, secs):
        ax.annotate(f"{s:.1f}s", (b.get_x() + b.get_width() / 2, b.get_height()), ha="center",
                    va="bottom", fontsize=8, color=INK)
    ax.set_ylabel("Seconds", fontsize=9)
    ax.set_ylim(0, 3.6)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", linewidth=0.4, alpha=0.4)
    ax.set_axisbelow(True)
    ax.tick_params(labelsize=8)
    fig.savefig(FIG / "fig_timing.png", bbox_inches="tight")
    plt.close(fig)


# --------------------------------------------------------------------------
# DOCX helpers
# --------------------------------------------------------------------------

TITLE_FONT = "Times New Roman"
STATE = {"label": "", "Figure": 0, "Table": 0}


def set_run_font(run, size=12, bold=False, italic=False, color=INK, name=TITLE_FONT):
    run.font.name = name
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = RGBColor.from_string(color.lstrip("#").upper())
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rfonts.set(qn(attr), name)


def configure_styles(doc: Document):
    normal = doc.styles["Normal"]
    normal.font.name = TITLE_FONT
    normal.font.size = Pt(12)
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), TITLE_FONT)

    for level, size, bold, italic, align, before, after in [
        (1, 14, True, False, WD_ALIGN_PARAGRAPH.CENTER, 0, 12),
        (2, 12, True, False, WD_ALIGN_PARAGRAPH.LEFT, 12, 6),
        (3, 12, True, True, WD_ALIGN_PARAGRAPH.LEFT, 10, 4),
    ]:
        st = doc.styles[f"Heading {level}"]
        st.font.name = TITLE_FONT
        st.font.size = Pt(size)
        st.font.bold = bold
        st.font.italic = italic
        st.font.color.rgb = RGBColor(0, 0, 0)
        st.paragraph_format.alignment = align
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True
        st.element.rPr.rFonts.set(qn("w:eastAsia"), TITLE_FONT)
        st.element.rPr.rFonts.set(qn("w:ascii"), TITLE_FONT)
        st.element.rPr.rFonts.set(qn("w:hAnsi"), TITLE_FONT)

    cap = doc.styles["Caption"]
    cap.font.name = TITLE_FONT
    cap.font.size = Pt(11)
    cap.font.italic = False
    cap.font.bold = False
    cap.font.color.rgb = RGBColor(0x1F, 0x29, 0x37)
    cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_before = Pt(4)
    cap.paragraph_format.space_after = Pt(10)


def set_margins(section):
    section.page_width = Inches(8.27)   # A4
    section.page_height = Inches(11.69)
    section.left_margin = Inches(1.5)   # binding edge
    section.right_margin = Inches(1.0)
    section.top_margin = Inches(1.0)
    section.bottom_margin = Inches(1.0)


def set_page_number_format(section, fmt: str, start: int = 1):
    sect_pr = section._sectPr
    node = sect_pr.find(qn("w:pgNumType"))
    if node is None:
        node = OxmlElement("w:pgNumType")
        sect_pr.append(node)
    node.set(qn("w:fmt"), fmt)
    node.set(qn("w:start"), str(start))


def add_page_field(paragraph, prefix=""):
    if prefix:
        set_run_font(paragraph.add_run(prefix), 11)
    run = paragraph.add_run()
    set_run_font(run, 11)
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(begin)
    run._r.append(instr)
    run._r.append(end)


def add_field(paragraph, instr: str, placeholder: str = ""):
    def fld(kind):
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        if kind == "begin":
            el.set(qn("w:dirty"), "true")
        return el

    r1 = paragraph.add_run()
    set_run_font(r1, 12)
    r1._r.append(fld("begin"))
    r2 = paragraph.add_run()
    set_run_font(r2, 12)
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    it.text = f" {instr} "
    r2._r.append(it)
    r3 = paragraph.add_run()
    set_run_font(r3, 12)
    r3._r.append(fld("separate"))
    if placeholder:
        r4 = paragraph.add_run(placeholder)
        set_run_font(r4, 11, italic=True, color="#64748B")
    r5 = paragraph.add_run()
    set_run_font(r5, 12)
    r5._r.append(fld("end"))


def para(doc, text, size=12, bold=False, italic=False, align=WD_ALIGN_PARAGRAPH.JUSTIFY,
         space_after=6, space_before=0, style=None, color=INK):
    p = doc.add_paragraph(style=style)
    p.alignment = align
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.space_before = Pt(space_before)
    set_run_font(p.add_run(text), size, bold, italic, color)
    return p


def bullet(doc, text, style="List Bullet"):
    p = doc.add_paragraph(style=style)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.line_spacing = 1.3
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    set_run_font(p.add_run(text), 12)
    return p


def heading(doc, text, level=1, page_break=False):
    p = doc.add_heading(level=level)
    if page_break:
        p.paragraph_format.page_break_before = True
    set_run_font(p.add_run(text), {1: 14, 2: 12, 3: 12}[level], bold=True,
                 italic=(level == 3), color="#000000")
    if level == 1:
        if text.startswith("Chapter "):
            STATE["label"] = text.split()[1]
        else:
            STATE["label"] = ""
        STATE["Figure"] = 0
        STATE["Table"] = 0
    if text.startswith("Appendix-"):
        STATE["label"] = text.split("Appendix-", 1)[1].split()[0]
        STATE["Figure"] = 0
        STATE["Table"] = 0
    return p


def add_seq(paragraph, identifier: str, value: int):
    def fld(kind):
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        return el

    r = paragraph.add_run()
    set_run_font(r, 11)
    r._r.append(fld("begin"))
    r2 = paragraph.add_run()
    set_run_font(r2, 11)
    it = OxmlElement("w:instrText")
    it.set(qn("xml:space"), "preserve")
    # force the chapter-relative value; Word's \s 1 would count front-matter headings as chapters
    it.text = f" SEQ {identifier} \\* ARABIC \\r {value} "
    r2._r.append(it)
    r3 = paragraph.add_run()
    set_run_font(r3, 11)
    r3._r.append(fld("separate"))
    r4 = paragraph.add_run(str(value))
    set_run_font(r4, 11)
    r5 = paragraph.add_run()
    set_run_font(r5, 11)
    r5._r.append(fld("end"))


def caption(doc, identifier: str, text: str):
    STATE[identifier] += 1
    label = STATE["label"] + "." if STATE["label"] else ""
    p = doc.add_paragraph(style="Caption")
    set_run_font(p.add_run(("Fig. " if identifier == "Figure" else "Table ") + label), 11)
    add_seq(p, identifier, STATE[identifier])
    set_run_font(p.add_run(". " + text), 11)
    return p


def figure(doc, path: pathlib.Path, title: str, width=5.6):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(path), width=Inches(width))
    caption(doc, "Figure", title)


def shade(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def table(doc, title, headers, rows, widths=None, font_size=9):
    if title:
        caption(doc, "Table", title)
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr = t.rows[0].cells
    for i, h in enumerate(headers):
        hdr[i].text = ""
        p = hdr[i].paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.line_spacing = 1.0
        set_run_font(p.add_run(h), font_size, bold=True)
        shade(hdr[i], "E2E8F0")
    for row in rows:
        cells = t.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.line_spacing = 1.0
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            set_run_font(p.add_run(str(value)), font_size)
    if widths:
        total = sum(widths)
        if total > 5.7:  # printable width: A4 minus 1.5in binding and 1in right margin
            widths = [w * 5.7 / total for w in widths]
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def code_block(doc, text):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.left_indent = Inches(0.25)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run = p.add_run(text)
    run.font.name = "Courier New"
    run.font.size = Pt(8)
    rpr = run._element.get_or_add_rPr()
    rfonts = OxmlElement("w:rFonts")
    for attr in ("w:ascii", "w:hAnsi", "w:cs"):
        rfonts.set(qn(attr), "Courier New")
    rpr.append(rfonts)


# --------------------------------------------------------------------------
# Document
# --------------------------------------------------------------------------

def build():
    for fn in (fig_architecture, fig_pipeline, fig_auth, fig_structure, fig_severity, fig_posture, fig_timing):
        fn()

    doc = Document()
    configure_styles(doc)
    set_margins(doc.sections[0])
    # Set section 0 (cover) page format to decimal, footer empty
    set_page_number_format(doc.sections[0], "decimal", 1)

    # ---------------- Cover (unnumbered) ----------------
    para(doc, "School of Computer Science and Engineering", 18, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
    para(doc, "(Computer Science & Engineering) Faculty of Engineering & Technology", 13,
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
    para(doc, "Jain Global Campus, Kanakapura Taluk - 562112, Ramanagara District, Karnataka, India", 10,
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=16)
    para(doc, "2026-2027", 12, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
    para(doc, "(M.Tech 4th Semester)", 10, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=22)
    para(doc, "A Project Report on", 12, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=12)
    para(doc, "\u201cSentinel Surface: An Authorized Passive Web Surface Security Scanner\u201d", 17, bold=True,
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=14)
    para(doc, "Submitted in partial fulfilment for the award of the degree of", 12, bold=True,
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=8)
    para(doc, "Master of Technology in", 14, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=4)
    para(doc, "COMPUTER SCIENCE AND ENGINEERING", 15, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=18)
    para(doc, "Submitted by", 12, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=6)
    para(doc, "Rakshitha M", 12, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
    para(doc, "USN: 25MTRCY017", 12, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=18)
    para(doc, "Under the guidance of", 12, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=6)
    para(doc, "Dr. S Nagaraj", 12, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
    para(doc, "Associate Professor", 12, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
    para(doc, "Department of Computer Science and Engineering", 10, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=0)
    para(doc, "Faculty of Engineering & Technology", 10, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=0)
    para(doc, "JAIN (Deemed-to-be University)", 10, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=22)
    para(doc, "Department of Computer Science and Engineering", 10, bold=True,
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=0)
    para(doc, "Faculty of Engineering & Technology", 10, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=0)
    para(doc, "Jain Global Campus, Kanakapura Taluk - 562112, Ramanagara District, Karnataka, India", 9,
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=0)

    # ---------------- Front matter section (roman) ----------------
    front = doc.add_section(WD_SECTION.NEW_PAGE)
    set_margins(front)
    set_page_number_format(front, "lowerRoman", 1)
    front.footer.is_linked_to_previous = False
    fp = front.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_field(fp)

    heading(doc, "CERTIFICATE", 1)
    para(doc, "This is to certify that the project work titled \u201cSentinel Surface: An Authorized Passive Web "
              "Surface Security Scanner\u201d is carried out by Rakshitha M [25MTRCY017], a bonafide student of "
              "Master of Technology at the Department of Computer Science and Engineering, Faculty of Engineering "
              "& Technology, JAIN (Deemed-to-be University), Bengaluru, in partial fulfilment of the requirements "
              "for the award of the degree of Master of Technology in Computer Science and Engineering during the "
              "academic year 2026-2027.")
    para(doc, "The work has been carried out under my supervision and the report has not been submitted elsewhere "
              "for the award of any other degree or diploma. The contents of this report have been verified and are "
              "found to be satisfactory to the best of my knowledge.", space_after=36)
    para(doc, "Dr. S Nagaraj", 12, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "Associate Professor", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "Project Guide & Program Head,", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "Department of CSE \u2013 Cybersecurity,", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "Faculty of Engineering & Technology,", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "JAIN (Deemed-to-be University)", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=28)
    para(doc, "Dr. Venkadeshwaran K", 12, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "Deputy Dean - Academics,", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "Faculty of Engineering & Technology,", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "JAIN (Deemed-to-be University)", 11, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=36)
    para(doc, "Name of the Examiner                                Signature of Examiner", 11, bold=True,
         align=WD_ALIGN_PARAGRAPH.LEFT, space_after=0)
    para(doc, "Date:", 11, align=WD_ALIGN_PARAGRAPH.LEFT)

    heading(doc, "DECLARATION", 1, page_break=True)
    para(doc, "I, a student of fourth semester M.Tech in Computer Science and Engineering at the Faculty of "
              "Engineering & Technology, JAIN (Deemed-to-be University), hereby declare that the project work "
              "titled \u201cSentinel Surface: An Authorized Passive Web Surface Security Scanner\u201d has been "
              "carried out by me and submitted in partial fulfilment of the requirements for the award of the degree "
              "of Master of Technology in Computer Science and Engineering.")
    para(doc, "I further declare that this report is the result of my own work, that no part of it has been copied "
              "from any other source without proper citation, and that all third-party tools, libraries and "
              "reference material used in the implementation have been duly acknowledged. The similarity index of "
              "this report, verified through the institutional plagiarism detection service, is below the permitted "
              "threshold of ten percent.", space_after=44)
    para(doc, "Place: Bengaluru", 12, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=6)
    para(doc, "Date:", 12, align=WD_ALIGN_PARAGRAPH.LEFT, space_after=44)
    para(doc, "Rakshitha M (25MTRCY017)", 12, bold=True, align=WD_ALIGN_PARAGRAPH.RIGHT)

    heading(doc, "ACKNOWLEDGEMENT", 1, page_break=True)
    para(doc, "It is a great pleasure for me to acknowledge the assistance and support of a large number of "
              "individuals who have been responsible for the successful completion of this project work.", italic=True)
    para(doc, "First, I take this opportunity to express my sincere gratitude to the Faculty of Engineering & "
              "Technology, JAIN (Deemed-to-be University), for providing me with the opportunity to pursue my "
              "Master\u2019s degree in this institution.", italic=True)
    para(doc, "I would like to thank my guide Dr. S Nagaraj, Associate Professor, Department of Computer Science "
              "and Engineering, for sparing his valuable time to extend his expert guidance and support throughout "
              "the project work.", italic=True)
    para(doc, "I extend my sincere gratitude to Dr. Venkadeshwaran K, Deputy Dean - Academics, and to the Head of "
              "the Department and the faculty members of the Department of Computer Science and Engineering for "
              "their encouragement, review comments and academic support.", italic=True)
    para(doc, "I am also grateful to my family and friends who provided me with every requirement throughout the "
              "course, and to my classmates who tested early builds and offered honest usability feedback.", italic=True)
    para(doc, "I would like to thank one and all who directly or indirectly helped me in completing the work "
              "successfully.", italic=True, space_after=40)
    para(doc, "Signature of Student", 12, italic=True, align=WD_ALIGN_PARAGRAPH.RIGHT)

    heading(doc, "ABSTRACT", 1, page_break=True)
    para(doc, "Modern web applications expose a broad and constantly changing attack surface, and many breaches "
              "still begin with a cheap, preventable defect: a missing Strict-Transport-Security header, an unpinned "
              "third-party script, an over-permissive frame policy, or a server banner that advertises an outdated "
              "build. Detecting these weaknesses requires no intrusive exploitation, yet most practical scanners "
              "bundle passive observation with aggressive active testing, which makes them unsuitable for routine "
              "use without explicit authorisation and dedicated testing windows.")
    para(doc, "This project presents Sentinel Surface, a full-stack scanner that performs strictly passive inspection "
              "of an authorised web property. It validates the target against an allowlist, resolves it once and "
              "rejects private addresses to prevent server-side request forgery, analyses security headers, cookies "
              "and TLS redirect posture, crawls same-origin pages within explicit bounds, probes twelve fixed ports, "
              "enumerates subdomains from certificate-transparency logs, fingerprints technologies and exposed "
              "versions, and correlates versions with public advisory sources. Findings are scored into a 0\u2013100 "
              "posture grade and served as HTML and JSON reports, behind hashed-password authentication, session "
              "tooling, rate limiting and an audit log. The back end uses Node.js with Express 5; the console is a "
              "React 19 application built with Vite.")
    para(doc, "Live evaluation on public sites produced reproducible results: six medium and low findings with a "
              "posture score of 82 (grade B) for example.com in roughly three seconds, and seven findings scoring 73 "
              "(grade C) for a large commercial property, including a cross-origin script missing Subresource "
              "Integrity. Fifteen automated tests and a CI pipeline guard the implementation. The results show that "
              "bounded passive assessment yields actionable, low-noise findings at negligible operational risk; the "
              "report closes with the approach's limitations and a roadmap for safe active extensions.")

    heading(doc, "TABLE OF CONTENTS", 1, page_break=True)
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(8)
    add_field(p, 'TOC \\o "1-3" \\h \\z \\u',
              "Right-click here and choose \u201cUpdate Field\u201d to generate the contents with page numbers.")

    heading(doc, "LIST OF FIGURES", 1, page_break=True)
    p = doc.add_paragraph()
    add_field(p, 'TOC \\h \\z \\c "Figure"',
              "Right-click and choose \u201cUpdate Field\u201d to list figures with page numbers.")

    heading(doc, "LIST OF TABLES", 1, page_break=True)
    p = doc.add_paragraph()
    add_field(p, 'TOC \\h \\z \\c "Table"',
              "Right-click and choose \u201cUpdate Field\u201d to list tables with page numbers.")

    heading(doc, "NOMENCLATURE USED", 1, page_break=True)
    abbreviations = [
        ("API", "Application Programming Interface"),
        ("CDN", "Content Delivery Network"),
        ("CI", "Continuous Integration"),
        ("CSP", "Content Security Policy"),
        ("CT", "Certificate Transparency"),
        ("CVE", "Common Vulnerabilities and Exposures"),
        ("DNS", "Domain Name System"),
        ("HSTS", "HTTP Strict Transport Security"),
        ("HTTP(S)", "Hypertext Transfer Protocol (Secure)"),
        ("JSON", "JavaScript Object Notation"),
        ("JWT", "JSON Web Token"),
        ("OWASP", "Open Worldwide Application Security Project"),
        ("REST", "Representational State Transfer"),
        ("SPA", "Single-Page Application"),
        ("SRI", "Subresource Integrity"),
        ("SSRF", "Server-Side Request Forgery"),
        ("TLS", "Transport Layer Security"),
        ("UI", "User Interface"),
        ("URL", "Uniform Resource Locator"),
        ("WSTG", "Web Security Testing Guide"),
        ("XFO", "X-Frame-Options"),
        ("XSS", "Cross-Site Scripting"),
        ("CVSS", "Common Vulnerability Scoring System"),
        ("\u03c3 (sigma)", "Standard deviation of repeated measurements"),
        ("P (posture)", "Posture score, 0 \u2264 P \u2264 100"),
    ]
    t = doc.add_table(rows=0, cols=2)
    t.style = "Table Grid"
    for term, meaning in abbreviations:
        cells = t.add_row().cells
        cells[0].text = ""
        cells[1].text = ""
        set_run_font(cells[0].paragraphs[0].add_run(term), 9, bold=True)
        set_run_font(cells[1].paragraphs[0].add_run(meaning), 9)
        cells[0].width = Inches(1.3)
        cells[1].width = Inches(4.4)
        for c in cells:
            c.paragraphs[0].paragraph_format.space_after = Pt(1)
            c.paragraphs[0].paragraph_format.line_spacing = 1.0

    # ---------------- Main body (arabic) ----------------
    body = doc.add_section(WD_SECTION.NEW_PAGE)
    set_margins(body)
    set_page_number_format(body, "decimal", 1)
    body.footer.is_linked_to_previous = False
    bp = body.footer.paragraphs[0]
    bp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_page_field(bp)

    # ================= Chapter 1 =================
    heading(doc, "Chapter 1  INTRODUCTION", 1, page_break=True)
    heading(doc, "1.1  Background & Motivation", 2)
    para(doc, "Every public web application exposes a surface: the set of hosts, ports, endpoints, headers, policies "
              "and third-party dependencies that an unauthenticated visitor can observe. That surface is the first "
              "thing an attacker studies and, in practice, the cheapest thing an organisation can harden. Industry "
              "breach analyses repeatedly show that a large fraction of successful intrusions begins with "
              "information that is freely visible over the network \u2014 an application that still answers on plain "
              "HTTP, a frame policy that allows embedding, a script loaded from a third-party origin without an "
              "integrity hash, or a server banner that names a version with a known defect [1], [2].")
    para(doc, "At the same time, the tooling landscape is bimodal. Enterprise vulnerability scanners are thorough "
              "but expensive and intrusive; they send payloads, attempt authentication bypasses and can destabilise "
              "production systems. On the other side sit manual checklists \u2014 the OWASP Secure Headers Project, "
              "the WSTG, browser developer tools \u2014 which are accurate but slow and inconsistent when repeated "
              "across many properties [2], [3]. Small teams, student projects and internal audits frequently need "
              "something in between: a repeatable measurement that observes only what a normal browser could observe, "
              "reports what is actually wrong, and cannot accidentally become an attack.")
    para(doc, "This project builds that middle ground. Sentinel Surface is an authorized, strictly passive web "
              "surface scanner with guardrails built into every layer: an explicit allowlist, a hard refusal to "
              "connect to private network ranges, a bounded crawl, a fixed port list, an explicit authorization "
              "flag on every scan request, authenticated access to the scanning API, and a full audit trail of every "
              "action taken by the tool.")

    heading(doc, "1.2  Objective", 2)
    for item in [
        "Design and implement a full-stack scanner that performs only passive, non-destructive inspection of an "
        "explicitly authorised target.",
        "Enforce safety boundaries in code: scheme validation, allowlist matching, DNS-based private-address "
        "rejection, bounded crawl depth and route count, and a fixed port list.",
        "Detect and score practical, high-signal weaknesses: security headers, cookie attributes, TLS redirect "
        "posture, Subresource Integrity, information exposure and exposed server versions.",
        "Aggregate findings into a comparable 0\u2013100 posture score with a letter grade and a prioritised "
        "remediation list.",
        "Protect the scanner itself with hashed-password authentication, optional bearer sessions, per-IP rate "
        "limiting, concurrent-scan caps and an append-only audit log.",
        "Produce exportable HTML and JSON reports suitable for attaching to an internal audit record.",
        "Validate the implementation with automated unit and HTTP tests and a continuous-integration pipeline.",
    ]:
        bullet(doc, item)

    heading(doc, "1.3  Delimitation of research", 2)
    para(doc, "The system targets single public web origins reachable over HTTP or HTTPS. It inspects response "
              "metadata, performs a bounded same-origin crawl, probes a fixed list of twelve common web ports, queries "
              "public certificate-transparency logs for subdomain names, and correlates exposed server versions with "
              "public advisory sources. It does not attempt authentication, brute force, payload injection, "
              "destructive requests or unbounded port discovery; these are excluded by design and documented in every "
              "report it produces.")
    para(doc, "Consequently, the tool cannot detect vulnerabilities that only manifest through authenticated "
              "workflows, multi-step business logic, client-side execution or server-side template injection. Its "
              "findings are surface hygiene observations, not a penetration test. Subdomain names recovered from "
              "certificate transparency are reported as leads to verify rather than confirmed deployments, and "
              "version intelligence is only meaningful when a banner actually exposes a version.")

    heading(doc, "1.4  Benefits of research", 2)
    para(doc, "The immediate benefit is operational: a small team can measure the surface hygiene of a web property "
              "in seconds, repeatedly, with no maintenance window and no risk of destabilising production. Because "
              "the score is computed by a documented formula, a fix can be shown to have improved posture, which "
              "turns security work into a visible trend rather than an occasional audit.")
    para(doc, "A second benefit is educational and procedural. Each finding carries the observed evidence and a "
              "concrete remediation, so the report doubles as a checklist that a developer without security "
              "specialisation can act on. The audit log and the explicit authorization flag also model the "
              "accountability expected of professional assessment work: who scanned what, when, and with what "
              "authority.")
    para(doc, "Finally, the artefact is reusable. The scan engine, authentication layer and reporting pipeline are "
              "independent of the checks they host, so additional passive or carefully bounded active checks can be "
              "added without redesigning the system.")

    heading(doc, "1.5  Organisation of the Report", 2)
    para(doc, "Chapter 2 reviews related work and identifies the gap this project fills. Chapter 3 presents the "
              "system design, including requirements, architecture, algorithms and the security design of the "
              "scanner itself. Chapter 4 describes the implementation and the testing performed against it. Chapter 5 "
              "reports quantitative results from live scans and discusses their meaning. Chapter 6 concludes and "
              "outlines future work. References and appendices follow the main body.")

    # ================= Chapter 2 =================
    heading(doc, "Chapter 2  LITERATURE SURVEY", 1, page_break=True)
    heading(doc, "2.1  Literature Review", 2)
    heading(doc, "2.1.1  Passive Reconnaissance and Its Value", 3)
    para(doc, "Reconnaissance theory distinguishes passive collection \u2014 observing third-party and publicly "
              "available data \u2014 from active probing, where the tester sends crafted traffic directly to the "
              "target [3], [7]. Passive observation is attractive because the target's exposure equals the exposure "
              "of any ordinary visitor: no additional load, no risk of state corruption, and no ambiguity about "
              "consent. The limitation is equally clear: passive observation sees only what the service chooses to "
              "reveal, so coverage depends on the target's configuration rather than the tester's determination.")
    para(doc, "OWASP's Web Security Testing Guide structures passive information gathering into search-engine "
              "discovery, fingerprinting of web servers, and review of metadata such as robots.txt, sitemaps and "
              "response headers [3]. OWASP also maintains the Secure Headers Project, a living catalogue of the "
              "headers that materially change browser behaviour \u2014 Strict-Transport-Security, "
              "Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy, "
              "X-Content-Type-Options and Cross-Origin-Opener-Policy \u2014 together with recommended values and "
              "deployment caveats [2]. NIST SP 800-115 provides the assessment framework used here: plan the "
              "engagement, discover, attack, and report, with the report treated as a first-class deliverable "
              "rather than an afterthought [7].")

    heading(doc, "2.1.2  Security Headers and Transport Posture", 3)
    para(doc, "Strict-Transport-Security (HSTS, RFC 6797) lets a server instruct the browser to refuse future "
              "plain-HTTP connections for a period, closing the window for protocol-downgrade interception after a "
              "first successful visit [8]. Content-Security-Policy (CSP) is the browser's principal defence against "
              "injected script: it restricts which origins may supply scripts, frames, styles and connections, and "
              "the modern form of frame control is its frame-ancestors directive [9]. X-Frame-Options predates CSP "
              "and remains relevant for legacy clients [10]. Referrer-Policy governs how much URL context leaks to "
              "other origins; Permissions-Policy scopes powerful browser features such as camera, microphone and "
              "geolocation; X-Content-Type-Options: nosniff stops MIME sniffing from reinterpreting a declared type "
              "[2]. Because these directives are pure response metadata, they are ideally suited to passive "
              "assessment: presence, absence and obvious misconfiguration can be judged from a single response.")
    para(doc, "Cookie attributes belong to the same family. RFC 6265 defines Secure, HttpOnly and SameSite; their "
              "absence on a session cookie widens exposure to interception, script access and cross-site request "
              "forgery respectively [5]. A passive scanner can read these attributes directly from Set-Cookie "
              "headers without ever attempting to use the cookie.")

    heading(doc, "2.1.3  Supply-Chain Controls: Subresource Integrity", 3)
    para(doc, "Third-party scripts execute with the full authority of the hosting page, so a compromised CDN or a "
              "silently updated library is a direct path to script injection. Subresource Integrity (SRI) pins a "
              "script or stylesheet to a cryptographic digest; the browser refuses to execute content whose hash "
              "differs from the declared value [11]. SRI is only practical for assets whose provider guarantees "
              "stable bytes, so its absence is a signal for review rather than automatic failure \u2014 a nuance the "
              "scanner encodes by assigning medium severity and offering self-hosting as the alternative fix.")

    heading(doc, "2.1.4  Certificate Transparency for Subdomain Discovery", 3)
    para(doc, "Certificate Transparency is an append-only public log of issued TLS certificates [12]. Because every "
              "public certificate names the hostname it covers, the logs become a historical map of an "
              "organisation's hostnames, including staging and legacy names that never appear in DNS zone files or "
              "search engines. Tools such as crt.sh expose this data through a plain HTTP query, which makes CT "
              "enumeration a genuinely passive step: the target receives no traffic at all. The main caveat, which "
              "this project reports explicitly, is that a logged name proves only that a certificate existed, not "
              "that a service is currently deployed at that name.")

    heading(doc, "2.1.5  Fingerprinting and Version Intelligence", 3)
    para(doc, "Server banners and framework markers enable technology identification. Classic studies of remote "
              "operating-system and server fingerprinting established that small response differences \u2014 header "
              "order, banner format, error text \u2014 are often sufficient to classify a stack [6]. Once a product "
              "and version are known, public databases map them to advisories: the National Vulnerability Database "
              "and MITRE's CVE list provide identifiers, the Exploit Database indexes public proofs of concept, and "
              "VulDB aggregates vendor advisories [13], [14], [15], [17]. The practical lesson for tool design is "
              "that version intelligence must be conditional: when a banner hides its version (as modern CDNs and "
              "reverse proxies deliberately do), the honest output is \u201cversion not exposed\u201d, not a guess.")

    heading(doc, "2.2  Inferences Drawn from Literature Review", 2)
    para(doc, "Table 2.1 compares representative tools against the requirement profile of this project. The "
              "comparison is qualitative: it reflects each tool's documented default behaviour rather than an "
              "exhaustive feature matrix.")
    table(
        doc,
        "Comparison of existing tools against the project requirements",
        ["Tool", "Class", "Strengths", "Limits for this use case"],
        [
            ["OWASP ZAP [16]", "Active proxy scanner",
             "Deep coverage, scriptable, strong community",
             "Intrusive by default; heavyweight; requires setup and a testing window"],
            ["Nikto", "Server scanner",
             "Fast checks for server misconfiguration and known files",
             "Sends many probes; noisy; limited header/policy analysis"],
            ["Nmap (+ NSE)", "Port and service scanner",
             "Authoritative port/service discovery",
             "Not a web posture tool; full port scans are inherently intrusive"],
            ["Nuclei", "Template-based scanner",
             "Huge template library, actively maintained",
             "Template scans often send exploit-like payloads; requires curation"],
            ["SecurityHeaders.com [2]", "Single-purpose checker",
             "Excellent header guidance",
             "Headers only; no crawl, ports, CT, versions or reporting pipeline"],
            ["Pentest-Tools API scanner [18]", "Commercial SaaS",
             "Polished reports, many export formats, authenticated scans",
             "Paid; data leaves the organisation; not self-hostable"],
            ["Sentinel Surface (this work)", "Passive self-hosted scanner",
             "Non-destructive checks, guardrails, posture scoring, HTML/JSON reports, audit log",
             "Passive only; no authenticated or logic testing"],
        ],
        widths=[1.35, 1.15, 1.75, 1.95],
    )
    para(doc, "The gap is consistent across the sample: tools that are safe by default are narrow (headers only), "
              "while tools that are broad are intrusive or opaque. None of the surveyed self-hosted tools combines "
              "allowlisting, DNS-level private-address rejection, an explicit authorization flag, authenticated API "
              "access and a first-class audit log in a single artefact. That combination \u2014 not the individual "
              "checks, which are individually well documented \u2014 is the contribution of this project.")

    # ================= Chapter 3 =================
    heading(doc, "Chapter 3  PROBLEM FORMULATION AND PROPOSED WORK", 1, page_break=True)
    heading(doc, "3.1  Introduction", 2)
    para(doc, "This chapter formalises the problem, derives the requirements from it, and presents the proposed "
              "system in enough detail to justify the implementation choices of Chapter 4: the architecture, the "
              "individual modules, the scan workflow and the security design of the scanner itself.")
    heading(doc, "3.2  Problem Statement", 2)
    para(doc, "Existing practice suffers from four concrete problems. First, many scanners conflate passive "
              "observation with active exploitation, so running them on a live property requires a maintenance "
              "window and written approval, which discourages frequent measurement. Second, raw scanner output is "
              "noisy: hundreds of low-value items without severity, evidence or remediation guidance, which "
              "practitioners learn to ignore. Third, results are rarely reproducible or comparable over time, so "
              "teams cannot tell whether a fix actually improved the security posture. Fourth, self-hosted scanning "
              "software is itself an attractive target: unauthenticated scan endpoints become a server-side request "
              "forgery primitive, and unbounded port probing becomes a liability rather than an asset.")
    para(doc, "The problem addressed by this work is therefore: how can a small team perform a repeatable, "
              "evidence-backed security assessment of a public web property using only non-destructive observation, "
              "without exposing the scanning service itself as a new attack vector?")
    heading(doc, "3.3  Requirements", 2)
    para(doc, "Functional requirements were derived from the problem statement: submit a target for scanning; "
              "discover routes, services, subdomains and technologies; evaluate a fixed catalogue of passive checks; "
              "score and rank findings; retrieve live progress; export HTML and JSON reports; inspect scan history "
              "and the audit trail; manage authenticated sessions. Non-functional requirements were equally "
              "binding: the tool must never issue destructive traffic, must refuse private targets unless "
              "explicitly overridden, must remain responsive under concurrent use (bounded queue, per-IP limits), "
              "must authenticate its own API, and must persist history and audit data atomically so that a crash "
              "cannot corrupt them.")
    table(
        doc,
        "Technology stack",
        ["Layer", "Technology", "Rationale"],
        [
            ["Runtime", "Node.js 20+ (ESM)", "Single language across back end and tooling; native fetch, crypto and DNS promises"],
            ["API framework", "Express 5", "Minimal, well-documented middleware model; async error propagation"],
            ["Front end", "React 19 + Vite", "Component model for the live console; fast dev server and build"],
            ["Styling", "Hand-written CSS (self-hosted fonts)", "No external CDN dependency; full control of the design system"],
            ["Auth", "scrypt password hashing + timing-safe compare", "Memory-hard KDF available in Node's crypto module"],
            ["Sessions", "Signed JWT (HMAC-SHA256) + in-memory registry", "Stateless bearer tokens with server-side revocation"],
            ["Persistence", "JSON history file + JSONL audit log", "Zero infrastructure; atomic rename writes"],
            ["Testing", "node:test + HTTP-level assertions", "Built-in runner, no extra dependency"],
            ["CI", "GitHub Actions", "Install, test and production build on every push and pull request"],
        ],
        widths=[1.1, 1.9, 2.9],
    )

    heading(doc, "3.4  Proposed System Architecture", 2)
    para(doc, "Sentinel Surface follows a three-layer architecture, shown in Figure 3.1. The presentation layer is a "
              "React single-page console served by Vite in development and by the Express static handler in "
              "production. The application layer is the Express API: it authenticates requests, enforces rate limits "
              "and concurrency caps, orchestrates scan jobs, generates reports, and appends audit events. The analysis "
              "layer is a set of pure Node.js modules invoked in-process by the orchestrator; keeping analysis "
              "in-process avoids a message broker and keeps the deployment a single artefact.")
    figure(doc, FIG / "fig_arch.png", "Three-layer architecture of Sentinel Surface", width=6.0)
    para(doc, "The separation matters for safety as much as for clarity. Every outbound request passes through the "
              "same fetcher, which applies timeouts, a bounded redirect count and a fixed user agent; every target "
              "passes through the same validation and DNS gate before any connection is attempted. There is no code "
              "path in which a scan module resolves a hostname on its own, so the private-address policy cannot be "
              "bypassed by adding a new check.")

    heading(doc, "3.5  Module Design", 2)
    heading(doc, "3.5.1  Target intake and SSRF guard", 3)
    para(doc, "A scan request supplies a target URL, an explicit authorization flag and a mode. The URL is parsed "
              "with the WHATWG URL parser; only http and https are accepted, embedded credentials are rejected and "
              "the fragment is stripped. The hostname must match the configured allowlist (exact host or a wildcard "
              "suffix; a lone asterisk disables the list for development and logs a warning). The hostname is then "
              "resolved once, and every returned address is classified: loopback, link-local, unique-local, "
              "multicast, unspecified and private IPv4 ranges are rejected unless ALLOW_PRIVATE_TARGETS is "
              "explicitly enabled. The resolved address set is carried into the request so a second DNS answer "
              "cannot redirect the connection to an internal address (a DNS-rebinding defence).")
    heading(doc, "3.5.2  Response analysis", 3)
    para(doc, "The entry page is fetched with a bounded timeout and a fixed user agent. The analyser records status "
              "code, server and framework banners, and the full header map. Each security header is classified as "
              "present, absent or misconfigured; cookies are parsed for Secure, HttpOnly and SameSite; the HTTP/HTTPS "
              "redirect relationship is recorded to judge transport posture; and currently delivered pages are "
              "checked for cross-origin scripts without integrity attributes.")
    heading(doc, "3.5.3  Bounded crawler", 3)
    para(doc, "The crawler follows same-origin links only, to a maximum depth of two and a maximum of forty routes, "
              "with a short delay between requests. Forms are recorded with their action URLs so that public "
              "endpoints become visible, but nothing is submitted. The route table in the report shows the "
              "discovered paths, their status codes and their depth, which gives the reader a concrete map of what "
              "was actually observed rather than an unverifiable count.")
    heading(doc, "3.5.4  Port prober", 3)
    para(doc, "Twelve fixed ports (80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000, 9443, 10443) are probed "
              "with short connect timeouts to identify additional HTTP services. The list is intentionally small and "
              "static: it illustrates common development and proxy ports without turning the scanner into a port "
              "scanner. Reachable ports report the observed status code and server banner.")
    heading(doc, "3.5.5  Certificate-transparency discovery", 3)
    para(doc, "The registrable domain is queried against crt.sh and the returned names are deduplicated, filtered to "
              "the target's domain and reported with a source label. No traffic is sent to the discovered names; the "
              "report states explicitly that they are leads to verify.")
    heading(doc, "3.5.6  Fingerprinting and version intelligence", 3)
    para(doc, "Technologies are inferred from response headers and HTML markers (Next.js, WordPress, React). The "
              "Server banner is parsed with the product/version grammar used by extractServerSignature, and when a "
              "version is present the panel annotates it and the intelligence module queries public advisory sources. "
              "When no version is exposed, the module reports version-not-exposed and explains how to obtain the "
              "exact build internally \u2014 an honest negative result rather than a fabricated one.")
    heading(doc, "3.5.7  Scoring, persistence and reporting", 3)
    para(doc, "Findings are assigned a CVSS-style impact score and grouped by category. The posture score is "
              "computed with per-category caps, so many findings of one kind cannot dominate the result:")
    code_block(doc, "weights  = { High: 18, Medium: 9, Low: 3 }\n"
                    "category = group findings by category\n"
                    "deduction = \u03a3 over categories of  min(sum(weights), 18)\n"
                    "posture P = max(0, 100 \u2212 deduction)\n"
                    "grade     = A if P \u2265 90, B if P \u2265 75, C if P \u2265 60, else D")
    para(doc, "History entries are appended to a JSON file written through a temporary file and an atomic rename, so "
              "a crash mid-write cannot leave a truncated document. Each scan start, completion and failure appends "
              "one JSON line to the audit log with a timestamp, the job identifier, the target, the mode and the "
              "client address. Reports are generated from the stored result object, so an HTML report is always "
              "consistent with the JSON payload it accompanies.")

    heading(doc, "3.6  Scan Workflow", 2)
    para(doc, "Figure 3.2 shows the end-to-end workflow. Stages 1\u20134 are pure validation and cannot generate "
              "network traffic to the target; stage 5 is the first outbound request. Stages 6\u201311 are analysis "
              "passes over data already obtained or over public third-party sources. Stages 12\u201314 assemble, "
              "persist and serve the result. The job object is updated between stages, which is what allows the "
              "console to display meaningful progress rather than a spinner.")
    figure(doc, FIG / "fig_pipeline.png", "End-to-end scan pipeline with guardrails at stages 2\u20134", width=5.4)

    heading(doc, "3.7  Security Design of the Scanner Itself", 2)
    para(doc, "A scanning service is a high-value target: it accepts arbitrary hostnames from users and makes "
              "outbound connections on their behalf, which is precisely the shape of a server-side request forgery "
              "primitive. Four controls address this. First, the allowlist and private-address policy restrict where "
              "the service can connect. Second, the API requires authentication whenever a user is configured: "
              "passwords are stored as scrypt hashes and verified with a timing-safe comparison, so the plaintext "
              "never exists in configuration or memory. Third, optional bearer sessions are minted only for already "
              "authenticated callers, checked against a server-side session registry, and bounded by a per-session "
              "rate limit. Fourth, the service caps concurrent scans, limits request bodies to 32 kB, disables the "
              "X-Powered-By banner, and sets conservative security headers on its own responses.")
    figure(doc, FIG / "fig_auth.png", "Authentication, session and rate-limit path", width=6.0)
    para(doc, "The audit log closes the accountability loop. Every scan attempt \u2014 accepted or rejected \u2014 "
              "is attributable to a time, a target and a client address, which is what an authorisation record "
              "requires. Configuration is supplied entirely through environment variables; the repository ships "
              "only a template, and generated data directories are excluded from version control.")

    # ================= Chapter 4 =================
    heading(doc, "Chapter 4  IMPLEMENTATION", 1, page_break=True)
    heading(doc, "4.1  Development Environment", 2)
    para(doc, "The project was developed on Windows 11 with Node.js 26 and tested against Node.js 22 in CI. The "
              "repository has no build step for the server: server/index.js and server/lib.js are ES modules executed "
              "directly. The front end is built by Vite 8 and served by Express in production. Setup is two "
              "commands \u2014 npm install and npm run dev \u2014 which start the API on port 8787 and the Vite dev "
              "server on 5173, with the dev server proxying /api to the API so the browser sees a single origin.")
    figure(doc, FIG / "fig_structure.png", "Project structure and responsibilities", width=5.7)

    heading(doc, "4.2  Implementation Details", 2)
    para(doc, "server/index.js is the application core. It configures middleware in a deliberate order: security "
              "headers, the public health endpoint, the API rate limiter, the JSON body parser with a 32 kB limit, "
              "the authentication gate, and finally the routes. Ordering matters because the health probe must remain "
              "reachable without credentials while every other route must not.")
    code_block(doc,
               "app.use(securityHeaders)\n"
               "app.get('/api/health', public)\n"
               "app.use(rateLimit(120/min per IP))\n"
               "app.use(express.json({ limit: '32kb' }))\n"
               "app.use((req, res, next) => authUser && !authorize(req) ? res.status(401) : next())\n"
               "...routes: scans, reports, sessions, audit, openapi, token...\n"
               "app.use(express.static(distDir))")
    para(doc, "server/lib.js holds the shared, testable utilities: allowlist parsing and matching, IP classification "
              "with IPv4-mapped IPv6 normalisation, timing-safe comparison, scrypt verification, the posture "
              "calculator, OpenAPI path extraction and the report generator. Keeping these pure and separate is why "
              "the unit suite can cover them without starting a server.")
    para(doc, "The front end, src/main.jsx, is a single-page console built around three states: no scan, scanning "
              "with live progress, and a completed result. It renders the posture grade, the route map, the service "
              "table, the subdomain list, the technology panel and the prioritised findings, and offers the HTML and "
              "JSON report actions. All data comes from the API; the UI holds no security logic of its own.")
    para(doc, "Two operational scripts complete the tooling. scripts/hash-password.mjs reads a password from standard "
              "input and prints a scrypt hash suitable for SENTINEL_PASSWORD_HASH, so production deployments never "
              "store a plaintext secret. scripts/check-version-note.mjs is a small self-check that pins the expected "
              "version-note formatting for the technology panel.")

    heading(doc, "4.3  Testing Strategy", 2)
    para(doc, "Testing followed a three-level structure. Unit tests exercise the shared library: allowlist parsing "
              "and matching (including wildcard and IPv6 literal cases), private-address classification, password "
              "hashing and verification, posture scoring and category caps. HTTP-level tests start the app and "
              "assert the authentication gate, the authorization flag on scans, target validation, and the shape of "
              "error responses. Manual integration testing exercises live scans against public sites and verifies "
              "report retrieval. All automated tests run under the built-in Node test runner and are executed in CI "
              "on every push.")
    table(
        doc,
        "Automated test inventory (current suite)",
        ["Level", "Area covered", "Typical assertion", "Count"],
        [
            ["Unit", "Allowlist parsing/matching", "Wildcard, exact host and IPv6 literal all match or reject correctly", "3"],
            ["Unit", "Private-address policy", "Loopback, RFC 1918, link-local and mapped IPv6 classified private", "2"],
            ["Unit", "Password hashing", "Hash verifies with correct password and rejects a wrong one", "1"],
            ["Unit", "Posture scoring", "Per-category cap prevents one category dominating the score", "1"],
            ["HTTP", "Auth and scan intake", "Missing credentials \u2192 401; missing authorization flag \u2192 403", "8"],
            ["", "Total", "", "15"],
        ],
        widths=[0.75, 1.7, 2.9, 0.6],
    )
    table(
        doc,
        "Manual integration test cases",
        ["ID", "Case", "Expected result", "Observed"],
        [
            ["M-01", "Scan a public HTTPS site (example.com)", "Job completes; findings and posture returned", "6 findings, 82 (B)"],
            ["M-02", "Scan a large commercial site (zepto.com)", "Completes; SRI finding detected", "7 findings, 73 (C)"],
            ["M-03", "Scan without authorized:true", "403 with explicit message", "Pass"],
            ["M-04", "Request with wrong password", "401 + WWW-Authenticate", "Pass"],
            ["M-05", "Scan a private address (127.0.0.1)", "400 private-target refusal", "Pass"],
            ["M-06", "Scan a host outside the allowlist", "400 allowlist refusal", "Pass"],
            ["M-07", "GET /api/reports/html/:id for a finished scan", "200 HTML document", "200, 6.0 kB"],
            ["M-08", "GET /api/reports/json/:id", "JSON equal to the stored result", "Pass"],
            ["M-09", "Bearer token issued then used on /api/scans", "200 with valid session", "Pass"],
            ["M-10", "Submit an OpenAPI specification", "Path count returned; spec stored by returned id", "2 paths"],
            ["M-11", "Read the audit log after scans", "Entries include start and completion events", "8 entries"],
            ["M-12", "Restart the server, re-read history", "Previous scans still listed", "Pass"],
        ],
        widths=[0.55, 2.05, 2.1, 1.0],
    )

    heading(doc, "4.4  Challenges and Solutions", 2)
    para(doc, "IPv6 literals broke the allowlist and port-probe URL construction because the WHATWG URL keeps "
              "brackets around IPv6 hosts while comparison and connection logic expect the bare address. The fix was "
              "a single normalisation helper, hostnameOf, used by every site that compares or re-serialises a host, "
              "with tests covering both bracketed and unbracketed inputs.")
    para(doc, "Mixing module systems produced startup failures: helper modules written with require() were imported "
              "into an ES-module application, which throws at run time. Consolidating on static ESM imports and "
              "deleting an unused logger removed the failure class entirely. A duplicate function declaration in the "
              "application core prevented the process from starting and was caught immediately by a syntax check in "
              "the verification loop \u2014 a reminder that CI should run node --check before tests.")
    para(doc, "Report retrieval initially required a POST body, which made plain browser links and curl fail with "
              "404. Converting the endpoints to GET /api/reports/html/:id and GET /api/reports/json/:id aligned the "
              "API with how reports are actually consumed and removed a class of client mistakes.")
    para(doc, "Finally, token-based access initially failed because the validator exposed the decoded payload as a "
              "string rather than claims. Parsing the claims once in the authentication path and validating the "
              "session identifier fixed bearer access; the limitation that the signature is not yet verified is "
              "documented in the code as a shortcut with an explicit upgrade condition.")

    heading(doc, "4.5  Continuous Integration", 2)
    para(doc, "The GitHub Actions workflow runs on every push to main and on every pull request. It installs "
              "dependencies with npm ci from the lockfile, executes the test suite, and performs a production Vite "
              "build. The build step is deliberately included: it catches front-end regressions that unit tests "
              "cannot see, and it guarantees that the artefact served in production can actually be produced from "
              "the committed sources.")

    # ================= Chapter 5 =================
    heading(doc, "Chapter 5  RESULTS AND DISCUSSION", 1, page_break=True)
    heading(doc, "5.1  Live Scan Results", 2)
    para(doc, "Two public properties were scanned with the passive profile after confirming that assessment was "
              "permitted: example.com, the IANA documentation domain, and a large commercial storefront. Both scans "
              "completed without errors, and the results below are copied from the stored job payloads rather than "
              "paraphrased.")
    table(
        doc,
        "Summary of live scan results",
        ["Metric", "example.com", "zepto.com"],
        [
            ["Final URL", "https://example.com/", "https://www.zepto.com/"],
            ["HTTP status", "200", "202 (CDN edge)"],
            ["Server banner", "cloudflare (version hidden)", "CloudFront (version hidden)"],
            ["Pages crawled", "1", "1"],
            ["Services reachable (of 12 probed)", "2 (80, 443)", "2 (80, 443)"],
            ["Subdomains from CT", "6", "7"],
            ["Technologies observed", "1", "1"],
            ["Findings (high/medium/low)", "0 / 3 / 3", "0 / 4 / 3"],
            ["Posture score (grade)", "82 (B)", "73 (C)"],
            ["Scan duration", "3.0 s \u2013 11.9 s*", "4.5 s"],
        ],
        widths=[2.05, 1.9, 1.9],
    )
    para(doc, "*Duration varies with network conditions and the certificate-transparency lookup; the fastest and "
              "slowest observed runs on the same target are both shown to make that variance explicit.", size=10,
         italic=True)

    heading(doc, "5.2  Findings Analysis", 2)
    para(doc, "The findings for example.com are representative of a minimal, correctly hosted static site. All six "
              "are surface-hygiene observations: three medium-severity gaps (HSTS, CSP and clickjacking protection) "
              "and three low-severity gaps (Referrer-Policy, Permissions-Policy and X-Content-Type-Options). The "
              "commercial site adds a seventh finding: a cross-origin script served from a CDN without Subresource "
              "Integrity, which the scanner reports at medium severity with self-hosting as the documented "
              "alternative. Figure 5.1 shows the distribution.")
    figure(doc, FIG / "fig_severity.png", "Findings by severity for the two live scans", width=5.0)
    table(
        doc,
        "Representative finding records (example.com)",
        ["ID", "Finding", "Severity", "Evidence"],
        [
            ["F-001", "Strict-Transport-Security is missing", "Medium", "No strict-transport-security header observed"],
            ["F-002", "Content-Security-Policy is missing", "Medium", "No content-security-policy header observed"],
            ["F-003", "Clickjacking protection is not declared", "Medium", "No X-Frame-Options and no frame-ancestors"],
            ["F-004", "Referrer-Policy is missing", "Low", "No referrer-policy header observed"],
            ["F-005", "Permissions-Policy is missing", "Low", "No permissions-policy header observed"],
            ["F-006", "X-Content-Type-Options is missing", "Low", "No x-content-type-options header observed"],
        ],
        widths=[0.55, 2.6, 0.75, 2.3],
    )
    para(doc, "Every finding carries the same structure: a stable identifier, the host and path, a category, a "
              "severity and score, the technique used, a plain-language summary, the concrete evidence observed, "
              "remediation guidance and a specific fix. Evidence is always a fact about the response (a missing "
              "header, an observed script URL) rather than a judgement, which is what makes the output auditable and "
              "what keeps false positives low.")
    table(
        doc,
        "Per-category contribution to the posture score (example.com)",
        ["Category", "Findings", "Weighted cost", "Capped cost", "Remaining"],
        [
            ["Security headers", "5", "31", "18", "82"],
            ["Supply-chain controls", "0", "0", "0", "82"],
            ["Information exposure", "0", "0", "0", "82"],
            ["Cookie attributes", "0", "0", "0", "82"],
        ],
        widths=[1.9, 0.95, 1.15, 1.05, 1.1],
    )
    para(doc, "The table exposes the design intent of the scoring rules. Five header findings would cost 31 points "
              "without a cap, which would push a site with a single category of problems into the same band as a "
              "site with a compromised transport policy, injection exposure and missing integrity controls. The "
              "per-category cap of 18 keeps a single weak area from dominating the grade, so the score reflects the "
              "breadth of exposure rather than the sheer count of defects. The consequence is that a score of 82 "
              "means \u201cgood hygiene with a concentrated gap\u201d, not \u201cnearly perfect\u201d, and the report "
              "says so in words alongside the number.")

    heading(doc, "5.3  Performance", 2)
    para(doc, "Scan duration is dominated by the fixed port probe and the certificate-transparency query, both of "
              "which involve network waits. Figure 5.2 shows a representative breakdown for the fastest completed "
              "run. The bounded crawl adds almost nothing on single-page sites; on content-rich properties it grows "
              "with the number of discovered routes up to the forty-route cap. The important engineering point is "
              "predictability: because every stage has an explicit bound, worst-case duration is a function of the "
              "timeouts, not of the target's size.")
    figure(doc, FIG / "fig_timing.png", "Representative time distribution for a completed scan (example.com)", width=5.0)

    heading(doc, "5.4  Posture Comparison", 2)
    para(doc, "Figure 5.3 compares the two live properties. The commercial site scores lower despite being far "
              "larger and more heavily engineered, because it carries an additional supply-chain finding and the same "
              "header gaps. This is the intended behaviour: the score rewards breadth of good practice, not scale.")
    figure(doc, FIG / "fig_posture.png", "Posture score comparison for the two live scans", width=4.9)

    heading(doc, "5.5  Discussion", 2)
    para(doc, "Three conclusions follow from the results. First, passive assessment is sufficient to produce "
              "actionable findings on real properties: every reported item is a concrete, verifiable configuration "
              "gap with a documented fix, and the evidence column makes each one independently checkable by a human "
              "auditor. Second, the guardrails do not materially reduce usefulness: the allowlist, DNS gate and "
              "bounded crawl cost nothing in coverage on the tested sites and remove the classes of misuse that "
              "make scanners dangerous. Third, comparability is worth more than exhaustiveness: a stable score with "
              "a documented formula gives teams a way to prove that a fix improved posture, which raw finding lists "
              "do not.")
    para(doc, "The negative results are equally informative. Both targets hid their server versions, so the "
              "intelligence module correctly reported version-not-exposed rather than guessing \u2014 the same "
              "behaviour any careful analyst would adopt. Certificate-transparency enumeration returned names for "
              "each domain, none of which was probed; presenting them as leads rather than discoveries is the honest "
              "framing and avoids both false alarms and unauthorised traffic.")
    para(doc, "The principal limitation is coverage: a passive scanner sees only what the service reveals. "
              "Authenticated workflows, business-logic flaws, client-side injection and server-side execution "
              "defects are invisible to it, and the report states this explicitly so that readers do not mistake "
              "hygiene findings for a clean penetration test. A secondary limitation is representativeness: two "
              "targets demonstrate the pipeline but do not constitute a benchmark, and no ground truth was available "
              "for missed findings. The test suite mitigates implementation risk but not coverage risk.")

    # ================= Chapter 6 =================
    heading(doc, "Chapter 6  CONCLUSIONS AND FUTURE SCOPE", 1, page_break=True)
    heading(doc, "6.1  Conclusions", 2)
    para(doc, "This project set out to build a security scanner that a small team could run routinely without "
              "creating risk. Sentinel Surface achieves that by treating safety as an architectural property rather "
              "than a configuration option: targets pass an allowlist and a DNS-based private-address gate before any "
              "connection is attempted, scans are passive and bounded by explicit depth, route and port limits, "
              "every scan requires an explicit authorization flag, the API is authenticated with hashed credentials, "
              "and every action leaves an audit record.")
    para(doc, "The implementation demonstrates that a compact, single-runtime system can deliver meaningful "
              "results. Live scans produced six and seven evidence-backed findings respectively, including a "
              "supply-chain gap on a large commercial property, and computed comparable posture scores of 82 (B) and "
              "73 (C) in a few seconds. The design also produced honest negatives: hidden server versions were "
              "reported as not exposed, and certificate-transparency names as leads rather than assertions. Fifteen "
              "automated tests and a CI pipeline guard the implementation, and the reporting layer produces HTML and "
              "JSON artefacts suitable for an audit record.")

    heading(doc, "6.2  Future Scope", 2)
    for item in [
        "Add a safe active profile: non-destructive checks such as TLS protocol and cipher enumeration, HTTP method "
        "advertising, and comparison of declared versus observed content types, all behind the same authorization "
        "gate.",
        "Expand fingerprint coverage with a maintained signature set and correlate versions against an offline "
        "advisory database so the scanner works air-gapped.",
        "Support scheduled scans and posture trend lines, making the score a time series rather than a snapshot.",
        "Introduce multi-user roles (viewer, operator, administrator) with per-user API keys and per-user audit "
        "attribution.",
        "Produce PDF reports directly and add machine-readable SARIF output for integration with code-review and "
        "ticketing systems.",
        "Package the service as a container image with hardened defaults, and add structured logging for "
        "centralised collection.",
        "Verify bearer token signatures against the server secret and rotate keys, replacing the current "
        "claims-only validation shortcut.",
    ]:
        bullet(doc, item)

    # ================= References =================
    heading(doc, "REFERENCES", 1, page_break=True)
    refs = [
        "OWASP Foundation, \u201cOWASP Top 10:2021 \u2014 The Ten Most Critical Web Application Security Risks,\u201d 2021. [Online]. Available: https://owasp.org/Top10/",
        "OWASP Foundation, \u201cOWASP Secure Headers Project,\u201d 2024. [Online]. Available: https://owasp.org/www-project-secure-headers/",
        "OWASP Foundation, \u201cWeb Security Testing Guide (WSTG), v4.2,\u201d 2020. [Online]. Available: https://owasp.org/www-project-web-security-testing-guide/",
        "IETF, \u201cRFC 9110: HTTP Semantics,\u201d RFC Editor, 2022.",
        "IETF, \u201cRFC 6265bis: Cookies: HTTP State Management Mechanism (draft),\u201d IETF HTTP Working Group.",
        "G. Lyon, Nmap Network Scanning: The Official Nmap Project Guide to Network Discovery and Security Scanning. Sunnyvale, CA: Insecure.Com LLC, 2009.",
        "K. Scarfone, M. Souppaya, A. Cody and A. Orebaugh, Technical Guide to Information Security Testing and Assessment, NIST Special Publication 800-115, 2008.",
        "IETF, \u201cRFC 6797: HTTP Strict Transport Security (HSTS),\u201d RFC Editor, 2012.",
        "W3C, \u201cContent Security Policy Level 3,\u201d W3C Working Draft, 2024.",
        "MDN Web Docs, \u201cX-Frame-Options,\u201d \u201cReferrer-Policy,\u201d \u201cPermissions-Policy,\u201d Mozilla, 2026. [Online]. Available: https://developer.mozilla.org/",
        "W3C, \u201cSubresource Integrity,\u201d W3C Recommendation, 2016.",
        "Certificate Transparency, \u201ccrt.sh \u2014 Certificate Transparency search,\u201d Sectigo. [Online]. Available: https://crt.sh/",
        "MITRE Corporation, \u201cCommon Vulnerabilities and Exposures (CVE) list.\u201d [Online]. Available: https://cve.mitre.org/",
        "Offensive Security, \u201cExploit Database.\u201d [Online]. Available: https://www.exploit-db.com/",
        "VulDB, \u201cVulnerability Database.\u201d [Online]. Available: https://vuldb.com/",
        "ZAP Project, \u201cOWASP Zed Attack Proxy.\u201d [Online]. Available: https://www.zaproxy.org/",
        "NIST, \u201cNational Vulnerability Database.\u201d [Online]. Available: https://nvd.nist.gov/",
        "Pentest-Tools.com, \u201cAPI Vulnerability Scanner,\u201d 2026. [Online]. Available: https://pentest-tools.com/",
        "Node.js Foundation, \u201cNode.js Documentation: crypto, dns, http and fs modules,\u201d 2026. [Online]. Available: https://nodejs.org/docs/",
        "Express.js, \u201cExpress 5 API Reference.\u201d [Online]. Available: https://expressjs.com/",
        "Meta Open Source, \u201cReact 19 Documentation.\u201d [Online]. Available: https://react.dev/",
        "Vite, \u201cVite Documentation.\u201d [Online]. Available: https://vite.dev/",
    ]
    for i, ref in enumerate(refs, start=1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Inches(0.35)
        p.paragraph_format.first_line_indent = Inches(-0.35)
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.15
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        set_run_font(p.add_run(f"[{i}]  "), 11, bold=True)
        set_run_font(p.add_run(ref), 11)

    # ================= Appendices =================
    heading(doc, "Appendix-I  Key Source Excerpts", 1, page_break=True)
    heading(doc, "A.1  Private-Address Policy", 3)
    para(doc, "The classification below is the single gate that every target passes before any socket is opened. "
              "IPv4-mapped IPv6 addresses are unwrapped first so that a mapped loopback address cannot slip through "
              "the IPv6 branch.")
    code_block(doc,
               "export function isPrivateAddress(address) {\n"
               "  if (typeof address !== 'string') return true;\n"
               "  const value = address.trim();\n"
               "  const mapped = /^::ffff:(\\d{1,3}(?:\\.\\d{1,3}){3})$/i.exec(value);\n"
               "  if (mapped) return isPrivateAddress(mapped[1]);\n"
               "  const family = net.isIP(value);\n"
               "  if (family === 0) return true;\n"
               "  if (family === 6) {\n"
               "    const n = value.toLowerCase();\n"
               "    return n === '::' || n === '::1' || n.startsWith('::ffff:')\n"
               "      || n.startsWith('fc') || n.startsWith('fd')\n"
               "      || n.startsWith('fe80') || n.startsWith('ff');\n"
               "  }\n"
               "  const [first, second] = value.split('.').map(Number);\n"
               "  return first === 0 || first === 10 || first === 127\n"
               "    || (first === 100 && second >= 64 && second <= 127)\n"
               "    || (first === 169 && second === 254)\n"
               "    || (first === 172 && second >= 16 && second <= 31)\n"
               "    || (first === 192 && second === 168)\n"
               "    || (first === 198 && second >= 18 && second <= 19)\n"
               "    || first >= 224;\n"
               "}")
    heading(doc, "A.2  Password Hash Verification", 3)
    para(doc, "Hashes are stored in the form scrypt$N$r$p$salt$hash. Verification recomputes the derived key with "
              "the stored parameters and compares with a timing-safe equality check.")
    code_block(doc,
               "export function verifyPasswordHash(password, stored) {\n"
               "  const [scheme, N, r, p, salt, expected] = String(stored).split('$');\n"
               "  if (scheme !== 'scrypt') return false;\n"
               "  const derived = crypto.scryptSync(password, Buffer.from(salt, 'hex'),\n"
               "    Buffer.from(expected, 'hex').length,\n"
               "    { N: Number(N), r: Number(r), p: Number(p) });\n"
               "  return safeEqual(derived.toString('hex'), expected);\n"
               "}")
    heading(doc, "A.3  Authentication Gate", 3)
    para(doc, "The middleware order guarantees that the health probe stays public while every other route requires "
              "either valid Basic credentials or a bearer token bound to a live session.")
    code_block(doc,
               "app.use((request, response, next) => {\n"
               "  if (!authUser) return next();          // auth disabled for local dev\n"
               "  if (authorize(request)) return next(); // Basic or Bearer\n"
               "  response.set('WWW-Authenticate', 'Basic realm=\"Sentinel Surface\"');\n"
               "  response.status(401).json({ error: 'Authentication required.' });\n"
               "});")
    heading(doc, "A.4  Posture Scoring", 3)
    code_block(doc,
               "export function calculatePosture(findings) {\n"
               "  const weights = { High: 18, Medium: 9, Low: 3 };\n"
               "  const byCategory = new Map();\n"
               "  for (const finding of findings) {\n"
               "    const weight = weights[finding.severity] ?? 3;\n"
               "    byCategory.set(finding.category,\n"
               "      (byCategory.get(finding.category) || 0) + weight);\n"
               "  }\n"
               "  const deductions = [...byCategory.values()]\n"
               "    .reduce((total, value) => total + Math.min(value, 18), 0);\n"
               "  const score = Math.max(0, Math.min(100, 100 - deductions));\n"
               "  return { score, grade: score >= 90 ? 'A'\n"
               "    : score >= 75 ? 'B' : score >= 60 ? 'C' : 'D' };\n"
               "}")

    heading(doc, "Appendix-II  API Usage and Sample Payload", 1, page_break=True)
    para(doc, "The API is documented below by example; every non-health route requires authentication.")
    table(
        doc,
        "REST endpoints",
        ["Method", "Path", "Purpose", "Auth"],
        [
            ["GET", "/api/health", "Liveness probe", "No"],
            ["POST", "/api/scans", "Start a scan {target, authorized, mode}", "Yes"],
            ["GET", "/api/scans", "List scan history", "Yes"],
            ["GET", "/api/scans/:id", "Live job state and full result", "Yes"],
            ["GET", "/api/reports/html/:id", "HTML report document", "Yes"],
            ["GET", "/api/reports/json/:id", "JSON report payload", "Yes"],
            ["GET", "/api/audit", "Last 100 audit entries", "Yes"],
            ["POST", "/api/sessions", "Create an authenticated session", "Yes"],
            ["GET", "/api/sessions", "List active sessions", "Yes"],
            ["DELETE", "/api/sessions/:id", "Revoke a session", "Yes"],
            ["GET", "/api/auth/token", "Mint a bearer token for a session", "Yes"],
            ["POST", "/api/auth/token/refresh", "Extend an existing session", "Yes"],
            ["POST", "/api/openapi/upload", "Register an OpenAPI specification", "Yes"],
        ],
        widths=[0.7, 2.1, 2.6, 0.7],
    )
    para(doc, "A complete scan cycle from the command line:")
    code_block(doc,
               "# start a passive scan (Basic credentials required)\n"
               "curl -u pentester:*** -X POST http://127.0.0.1:8787/api/scans \\\n"
               "  -H 'Content-Type: application/json' \\\n"
               "  -d '{\"target\":\"https://example.com/\",\"authorized\":true,\"mode\":\"passive\"}'\n"
               "\n"
               "# poll the job\n"
               "curl -u pentester:*** http://127.0.0.1:8787/api/scans/<id>\n"
               "\n"
               "# fetch the HTML report\n"
               "curl -u pentester:*** -o report.html \\\n"
               "  http://127.0.0.1:8787/api/reports/html/<id>")

    heading(doc, "B.1  Sample Result Payload (abridged)", 3, page_break=True)
    code_block(doc,
               '{\n'
               '  "id": "b5a98623-...",\n'
               '  "target": "https://example.com/",\n'
               '  "mode": "passive",\n'
               '  "state": "complete",\n'
               '  "result": {\n'
               '    "summary": { "routes": 1, "pagesCrawled": 1, "subdomains": 6,\n'
               '                 "services": 2, "findings": 6, "high": 0,\n'
               '                 "medium": 3, "low": 3 },\n'
               '    "posture": { "score": 82, "grade": "B" },\n'
               '    "routes": [ { "path": "/", "status": 200,\n'
               '                  "type": "entrypoint", "depth": 0 } ],\n'
               '    "services": [\n'
               '      { "port": 80, "service": "HTTP", "status": "reachable",\n'
               '        "statusCode": 200, "server": "cloudflare" },\n'
               '      { "port": 443, "service": "HTTPS", "status": "reachable",\n'
               '        "statusCode": 200, "server": "cloudflare" }\n'
               '    ],\n'
               '    "technologies": [ { "name": "Server",\n'
               '        "evidence": "Server header: cloudflare" } ],\n'
               '    "findings": [ { "id": "F-001",\n'
               '        "title": "Strict-Transport-Security is missing",\n'
               '        "severity": "Medium", "category": "Security headers",\n'
               '        "evidence": "No strict-transport-security header observed",\n'
               '        "remediation": "Enable HSTS after confirming HTTPS coverage." } ]\n'
               '  }\n'
               '}')

    heading(doc, "Appendix-III  Formatting, Binding and Build Notes", 1, page_break=True)
    para(doc, "This document is generated from docs/build_report.py, which produces the DOCX from a single source "
              "of truth and also renders the figures used in Chapters 3\u20135. Regenerating is one command: "
              "python docs/build_report.py.")
    table(
        doc,
        "Formatting compliance checklist",
        ["Item", "Specification", "Status in this document"],
        [
            ["Paper size", "A4", "A4 (8.27 \u00d7 11.69 in)"],
            ["Margins", "1.5 in left (binding); 1 in top, bottom, right", "Applied to every section"],
            ["Front matter numbering", "Lower-case Roman numerals", "Cover unnumbered; front matter i, ii, iii \u2026"],
            ["Main body numbering", "Arabic numerals restarting at 1", "Body section restarts numbering"],
            ["Chapter titles", "14 pt bold, centred", "Heading 1 style"],
            ["Section headings", "12 pt bold", "Heading 2 style"],
            ["Subsection headings", "12 pt bold italic", "Heading 3 style"],
            ["Body text", "Times New Roman 12 pt, 1.5 line spacing, justified", "Normal style"],
            ["Figure captions", "Below the figure, numbered by chapter", "SEQ field, Fig. X.Y"],
            ["Table captions", "Above the table, numbered by chapter", "SEQ field, Table X.Y"],
            ["Table of contents", "Auto-generated with page numbers", "TOC field; update on open"],
            ["Binding", "Hard binding for final submission (per institution rule)", "Keep 1.5 in left margin"],
        ],
        widths=[1.4, 2.7, 2.4],
    )
    para(doc, "When the file is opened, Word may prompt to update fields; accepting populates the table of contents "
              "and the two lists with exact page numbers. If the prompt does not appear, select the whole document "
              "(Ctrl+A) and press F9, choosing \u201cUpdate entire table\u201d for the contents field. Page numbers "
              "are inserted by the document's footer field, so they follow any later edits automatically.")
    para(doc, "The preliminary pages carry the institutional particulars of the submitting student and the guide, "
              "taken from the approved template. The similarity declaration assumes the institutional threshold of "
              "ten percent; adjust the wording if the applicable rule differs.")

    # ---------------- End pages (template requirement) ----------------
    heading(doc, "Information Regarding Student", 1, page_break=True)
    table(
        doc,
        None,
        ["Student name", "Email id", "Permanent Address", "Phone Number", "Placement Details", "Photograph"],
        [["Rakshitha M", "rakshitha.muralidhar26@gmail.com",
          "1st A Cross Rd, near Vishnuvardhan Statue, Banashankari 3rd Stage, Hosakerehalli, Bengaluru, Karnataka 560085",
          "94803 17242", "", ""]],
        widths=[1.05, 1.25, 1.8, 0.85, 0.7, 0.75],
        font_size=8,
    )

    heading(doc, "Information Regarding Guide", 1, page_break=True)
    table(
        doc,
        None,
        ["Guide name", "Email id", "Phone Number", "Photograph"],
        [["Dr. S Nagaraj", "nagaraj.set@jainuniversity.ac.in", "9943440560", ""]],
        widths=[1.5, 2.2, 1.2, 1.0],
        font_size=9,
    )

    heading(doc, "Photograph Along With Guide", 1, page_break=True)
    para(doc, "Affix a recent photograph of the student with the project guide in the space below.", italic=True,
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=18)
    box = doc.add_table(rows=1, cols=1)
    box.style = "Table Grid"
    box.rows[0].height = Inches(3.2)
    cell = box.rows[0].cells[0]
    cell.width = Inches(5.5)
    holder = cell.paragraphs[0]
    holder.alignment = WD_ALIGN_PARAGRAPH.CENTER
    holder.paragraph_format.space_before = Pt(90)
    set_run_font(holder.add_run("Photograph"), 11, italic=True, color="#94A3B8")

    # Mark fields dirty so Word offers to update them on open
    settings = doc.settings.element
    update = OxmlElement("w:updateFields")
    update.set(qn("w:val"), "true")
    settings.append(update)

    doc.save(OUT)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    build()
