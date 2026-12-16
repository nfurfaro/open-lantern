#!/usr/bin/env python3
"""Build standalone docs/faq/faq.html from single-source-of-truth docs/faq/*.md files.

Zero external dependencies — Python 3 standard library only.

Usage:
    python3 scripts/build-faq-html.py
    python3 scripts/build-faq-html.py --faq-dir docs/faq --output docs/faq/faq.html
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import re
import sys


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FAQ_DIR = REPO_ROOT / "docs" / "faq"
DEFAULT_OUTPUT = DEFAULT_FAQ_DIR / "faq.html"

INDEX_TOPIC_RE = re.compile(r"^###\s+(.+?)\s+[—–-]\s+\[([^\]]+\.md)\]\(([^)]+\.md)\)\s*$")
FILE_H1_RE = re.compile(r"^#\s+(?:FAQ\s*[—–-]\s*)?(.+?)\s*$")
FAQ_HEADING_RE = re.compile(r"^##\s+\[(FAQ-\d+)\]\s+(.+?)\s*$")
TAGS_LINE_RE = re.compile(r"^-\s+\*\*Tags:\*\*\s*(.+?)\s*$")
EVIDENCE_LINE_RE = re.compile(r"^-\s+\*\*Evidence:\*\*\s*(.+?)\s*$")
UPDATED_RE = re.compile(r"\*\*Updated:\*\*\s*(\d{4}-\d{2}-\d{2})")
REFS_LINE_RE = re.compile(r"^-\s+\*\*Refs:\*\*\s*(.+?)\s*$")
SHORT_ANSWER_RE = re.compile(r"^\*\*Short answer:\*\*\s*(.+?)\s*$")
CROSS_FAQ_LINK_RE = re.compile(r"\[([^\]]+)\]\(([a-z0-9-]+\.md#(faq-\d+)[^)]*)\)")


@dataclass(frozen=True)
class FaqEntry:
    faq_id: str
    num: int
    title: str
    topic: str
    source_file: str
    tags: list[str]
    evidence_label: str
    evidence_detail: str
    updated: str
    refs_raw: str
    short_answer_md: str
    details_md: str
    full_body_md: str

    @property
    def anchor_id(self) -> str:
        return self.faq_id.lower()

    @property
    def copy_answer_text(self) -> str:
        """Clean Markdown/plain-text answer for Reddit/chat (metadata stripped)."""
        return clean_markdown_for_paste(self.full_body_md)

    @property
    def copy_short_answer_text(self) -> str:
        """Clean 1–2 sentence short answer for quick replies."""
        return clean_markdown_for_paste(self.short_answer_md)


def clean_markdown_for_paste(text: str) -> str:
    """Replace local relative .md#faq-NNN links with plain text for external pasting."""
    cleaned = CROSS_FAQ_LINK_RE.sub(r"\1", text)
    return cleaned.strip()


def parse_index_topic_order(index_path: Path) -> list[tuple[str, str]]:
    """Return ordered list of (filename, topic_label) from docs/faq/INDEX.md."""
    topics: list[tuple[str, str]] = []
    if not index_path.is_file():
        return topics
    for line in index_path.read_text(encoding="utf-8").splitlines():
        m = INDEX_TOPIC_RE.match(line.strip())
        if m:
            topic_label, _link_text, rel_file = m.groups()
            topics.append((rel_file, topic_label.strip()))
    return topics


def extract_tags(raw: str) -> list[str]:
    """Extract backtick-quoted tags (falling back to comma-separated tokens)."""
    backticked = re.findall(r"`([^`]+)`", raw)
    if backticked:
        return [t.strip() for t in backticked if t.strip()]
    return [t.strip() for t in raw.split(",") if t.strip()]


def parse_evidence_and_updated(raw: str) -> tuple[str, str, str]:
    """Parse evidence label, optional detail, and Updated date from the Evidence line."""
    updated_match = UPDATED_RE.search(raw)
    updated = updated_match.group(1) if updated_match else ""
    before_updated = raw[: updated_match.start()] if updated_match else raw
    before_updated = before_updated.strip().rstrip("·").strip()

    code_match = re.search(r"`([^`]+)`", before_updated)
    if code_match:
        label = code_match.group(1).strip()
        remainder = (before_updated[: code_match.start()] + before_updated[code_match.end() :]).strip()
        detail = remainder.strip("() ").strip()
    else:
        label = before_updated
        detail = ""
    return label, detail, updated


def parse_topic_file(path: Path, fallback_topic: str) -> list[FaqEntry]:
    """Parse all ## [FAQ-NNN] entries from a single topic Markdown file."""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()

    topic_title = fallback_topic
    for line in lines:
        m = FILE_H1_RE.match(line.strip())
        if m:
            topic_title = m.group(1).strip()
            break

    sections: list[tuple[str, str, list[str]]] = []
    cur_id: str | None = None
    cur_title: str = ""
    cur_lines: list[str] = []

    for line in lines:
        m = FAQ_HEADING_RE.match(line)
        if m:
            if cur_id is not None:
                sections.append((cur_id, cur_title, cur_lines))
            cur_id = m.group(1)
            cur_title = m.group(2).strip()
            cur_lines = []
        elif cur_id is not None:
            cur_lines.append(line)

    if cur_id is not None:
        sections.append((cur_id, cur_title, cur_lines))

    entries: list[FaqEntry] = []
    for faq_id, title, sec_lines in sections:
        # Trim trailing horizontal rule separators and blank lines.
        while sec_lines and sec_lines[-1].strip() in ("", "---"):
            sec_lines.pop()

        tags: list[str] = []
        evidence_label = ""
        evidence_detail = ""
        updated = ""
        refs_raw = ""

        idx = 0
        while idx < len(sec_lines):
            stripped = sec_lines[idx].strip()
            if not stripped:
                idx += 1
                if tags or evidence_label or refs_raw:
                    break
                continue
            m_tags = TAGS_LINE_RE.match(stripped)
            if m_tags:
                tags = extract_tags(m_tags.group(1))
                idx += 1
                continue
            m_ev = EVIDENCE_LINE_RE.match(stripped)
            if m_ev:
                evidence_label, evidence_detail, updated = parse_evidence_and_updated(m_ev.group(1))
                idx += 1
                continue
            m_refs = REFS_LINE_RE.match(stripped)
            if m_refs:
                refs_raw = m_refs.group(1).strip()
                idx += 1
                continue
            break

        # Skip leading blank lines before body.
        while idx < len(sec_lines) and not sec_lines[idx].strip():
            idx += 1

        body_lines = sec_lines[idx:]
        if not body_lines:
            raise ValueError(f"{path.name}: {faq_id} has empty body")

        short_match = SHORT_ANSWER_RE.match(body_lines[0].strip())
        if not short_match:
            raise ValueError(f"{path.name}: {faq_id} missing '**Short answer:**' line")

        short_lines = [short_match.group(1).strip()]
        details_start = 1
        while details_start < len(body_lines) and body_lines[details_start].strip():
            short_lines.append(body_lines[details_start].strip())
            details_start += 1

        short_answer_md = " ".join(short_lines)
        while details_start < len(body_lines) and not body_lines[details_start].strip():
            details_start += 1
        details_md = "\n".join(body_lines[details_start:]).strip()
        full_body_md = "\n".join(body_lines).strip()

        if not tags:
            raise ValueError(f"{path.name}: {faq_id} missing Tags metadata")
        if not evidence_label:
            raise ValueError(f"{path.name}: {faq_id} missing Evidence metadata")
        if not updated:
            raise ValueError(f"{path.name}: {faq_id} missing Updated date")

        num = int(faq_id.split("-")[1])
        entries.append(
            FaqEntry(
                faq_id=faq_id,
                num=num,
                title=title,
                topic=topic_title,
                source_file=path.name,
                tags=tags,
                evidence_label=evidence_label,
                evidence_detail=evidence_detail,
                updated=updated,
                refs_raw=refs_raw,
                short_answer_md=short_answer_md,
                details_md=details_md,
                full_body_md=full_body_md,
            )
        )

    return entries


def load_all_faqs(faq_dir: Path) -> list[FaqEntry]:
    """Read INDEX.md and all topic *.md files, returning validated FaqEntry list."""
    index_path = faq_dir / "INDEX.md"
    indexed_topics = parse_index_topic_order(index_path)
    indexed_map = {fname: label for fname, label in indexed_topics}

    ordered_files: list[tuple[Path, str]] = []
    seen_names: set[str] = set()
    for fname, label in indexed_topics:
        p = faq_dir / fname
        if p.is_file():
            ordered_files.append((p, label))
            seen_names.add(fname)

    for p in sorted(faq_dir.glob("*.md")):
        if p.name == "INDEX.md" or p.name in seen_names:
            continue
        fallback = indexed_map.get(p.name, p.stem.replace("-", " ").title())
        ordered_files.append((p, fallback))

    all_entries: list[FaqEntry] = []
    seen_ids: set[str] = set()
    for path, fallback_topic in ordered_files:
        entries = parse_topic_file(path, fallback_topic)
        for entry in entries:
            if entry.faq_id in seen_ids:
                raise ValueError(f"Duplicate FAQ ID {entry.faq_id} in {path.name}")
            seen_ids.add(entry.faq_id)
            all_entries.append(entry)

    return all_entries


# ---------------------------------------------------------------------------
# Lightweight Markdown-to-HTML renderer (Python stdlib only)
# ---------------------------------------------------------------------------

INLINE_CODE_RE = re.compile(r"`([^`]+)`")
MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
ITALIC_RE = re.compile(r"(?<!\*)\*(?!\s)([^*]+?)(?<!\s)\*(?!\*)")
UNORDERED_ITEM_RE = re.compile(r"^(\s*)-\s+(.*)$")
ORDERED_ITEM_RE = re.compile(r"^(\s*)\d+\.\s+(.*)$")
TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$")


def render_inline(text: str) -> str:
    """Render inline code, links, bold, and italic with full HTML escaping."""
    placeholders: list[str] = []

    def stash(fragment: str) -> str:
        token = f"\x00PH{len(placeholders)}\x00"
        placeholders.append(fragment)
        return token

    # 1. Extract inline code spans first so inner chars are untouched.
    def repl_code(m: re.Match[str]) -> str:
        return stash(f"<code>{html.escape(m.group(1))}</code>")

    work = INLINE_CODE_RE.sub(repl_code, text)

    # 2. Extract Markdown links; rewrite local cross-FAQ .md links to #faq-nnn anchors.
    def repl_link(m: re.Match[str]) -> str:
        label_raw, href_raw = m.group(1), m.group(2).strip()
        faq_anchor = re.search(r"#(faq-\d+)", href_raw, flags=re.IGNORECASE)
        if faq_anchor and href_raw.endswith(".md") is False and ".md#" in href_raw:
            href = f"#{faq_anchor.group(1).lower()}"
            attrs = 'class="faq-xref"'
        elif href_raw.startswith(("http://", "https://")):
            href = html.escape(href_raw, quote=True)
            attrs = 'target="_blank" rel="noopener noreferrer"'
        else:
            href = html.escape(href_raw, quote=True)
            attrs = ""
        # Render any inline formatting inside link label safely.
        label_html = render_inline_emphasis(html.escape(label_raw))
        for i, frag in enumerate(placeholders):
            label_html = label_html.replace(f"\x00PH{i}\x00", frag)
        space = f" {attrs}" if attrs else ""
        return stash(f'<a href="{href}"{space}>{label_html}</a>')

    work = MD_LINK_RE.sub(repl_link, work)

    # 3. Escape remaining raw text and apply bold / italic.
    work = html.escape(work)
    work = render_inline_emphasis(work)

    # 4. Restore stashed fragments.
    for i, frag in enumerate(placeholders):
        work = work.replace(f"\x00PH{i}\x00", frag)
    return work


def render_inline_emphasis(escaped_text: str) -> str:
    out = BOLD_RE.sub(r"<strong>\1</strong>", escaped_text)
    out = ITALIC_RE.sub(r"<em>\1</em>", out)
    return out


def split_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def parse_list_block(lines: list[str], start: int) -> tuple[str, int]:
    """Parse nested unordered/ordered Markdown lists starting at lines[start]."""
    first_ul = UNORDERED_ITEM_RE.match(lines[start])
    first_ol = ORDERED_ITEM_RE.match(lines[start])
    if first_ul:
        tag = "ul"
        base_indent = len(first_ul.group(1))
    elif first_ol:
        tag = "ol"
        base_indent = len(first_ol.group(1))
    else:
        raise ValueError(f"Expected list item at line: {lines[start]}")

    items_html: list[str] = []
    i = start
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            break
        m_ul = UNORDERED_ITEM_RE.match(line)
        m_ol = ORDERED_ITEM_RE.match(line)
        m = m_ul if tag == "ul" else m_ol
        other_m = m_ol if tag == "ul" else m_ul

        if m and len(m.group(1)) == base_indent:
            item_parts = [render_inline(m.group(2).strip())]
            i += 1
            # Consume continuation lines or nested sublists with greater indent.
            while i < len(lines) and lines[i].strip():
                next_line = lines[i]
                next_ul = UNORDERED_ITEM_RE.match(next_line)
                next_ol = ORDERED_ITEM_RE.match(next_line)
                if next_ul and len(next_ul.group(1)) > base_indent:
                    sub_html, i = parse_list_block(lines, i)
                    item_parts.append(sub_html)
                    continue
                if next_ol and len(next_ol.group(1)) > base_indent:
                    sub_html, i = parse_list_block(lines, i)
                    item_parts.append(sub_html)
                    continue
                if (next_ul and len(next_ul.group(1)) <= base_indent) or (
                    next_ol and len(next_ol.group(1)) <= base_indent
                ):
                    break
                # Indented continuation text
                if len(next_line) - len(next_line.lstrip(" ")) > base_indent:
                    item_parts.append(" " + render_inline(next_line.strip()))
                    i += 1
                    continue
                break
            items_html.append(f"<li>{''.join(item_parts)}</li>")
        elif other_m and len(other_m.group(1)) > base_indent:
            # Nested list directly under previous item (defensive)
            sub_html, i = parse_list_block(lines, i)
            if items_html:
                items_html[-1] = items_html[-1][:-5] + sub_html + "</li>"
            else:
                items_html.append(f"<li>{sub_html}</li>")
        else:
            break

    return f"<{tag}>{''.join(items_html)}</{tag}>", i


def render_markdown(md: str) -> str:
    """Render block-level Markdown (headings, code fences, tables, lists, paragraphs)."""
    if not md.strip():
        return ""

    lines = md.splitlines()
    blocks: list[str] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue

        # Fenced code block
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            i += 1
            code_lines: list[str] = []
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n and lines[i].strip().startswith("```"):
                i += 1
            lang_attr = f' class="lang-{html.escape(lang)}"' if lang else ""
            code_body = html.escape("\n".join(code_lines))
            blocks.append(f"<pre><code{lang_attr}>{code_body}</code></pre>")
            continue

        # Subheading (### or ####)
        h_match = re.match(r"^(#{3,4})\s+(.+?)\s*$", stripped)
        if h_match:
            level = len(h_match.group(1))
            tag = "h3" if level == 3 else "h4"
            blocks.append(f"<{tag}>{render_inline(h_match.group(2))}</{tag}>")
            i += 1
            continue

        # Pipe table
        if "|" in stripped and i + 1 < n and TABLE_SEP_RE.match(lines[i + 1]):
            headers = split_table_row(lines[i])
            i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                rows.append(split_table_row(lines[i]))
                i += 1
            thead = "".join(f"<th>{render_inline(h)}</th>" for h in headers)
            tbody_rows = []
            for row in rows:
                cells = "".join(f"<td>{render_inline(c)}</td>" for c in row)
                tbody_rows.append(f"<tr>{cells}</tr>")
            blocks.append(
                '<div class="table-wrap"><table>'
                f"<thead><tr>{thead}</tr></thead>"
                f"<tbody>{''.join(tbody_rows)}</tbody>"
                "</table></div>"
            )
            continue

        # Unordered or ordered list
        if UNORDERED_ITEM_RE.match(line) or ORDERED_ITEM_RE.match(line):
            list_html, i = parse_list_block(lines, i)
            blocks.append(list_html)
            continue

        # Paragraph (collect consecutive plain lines)
        para_lines = [stripped]
        i += 1
        while i < n:
            nxt = lines[i]
            nxt_s = nxt.strip()
            if (
                not nxt_s
                or nxt_s.startswith("```")
                or re.match(r"^#{3,4}\s+", nxt_s)
                or UNORDERED_ITEM_RE.match(nxt)
                or ORDERED_ITEM_RE.match(nxt)
                or ("|" in nxt_s and i + 1 < n and TABLE_SEP_RE.match(lines[i + 1]))
            ):
                break
            para_lines.append(nxt_s)
            i += 1
        blocks.append(f"<p>{render_inline(' '.join(para_lines))}</p>")

    return "\n".join(blocks)


def evidence_badge_class(label: str) -> str:
    low = label.lower()
    if "verified" in low:
        return "ev-verified"
    if "code-traced" in low:
        return "ev-traced"
    return "ev-estimated"


def render_faq_card(entry: FaqEntry) -> str:
    ev_cls = evidence_badge_class(entry.evidence_label)
    ev_title_attr = f' title="{html.escape(entry.evidence_detail, quote=True)}"' if entry.evidence_detail else ""
    ev_suffix = (
        f' <span class="ev-note">({html.escape(entry.evidence_detail)})</span>'
        if entry.evidence_detail
        else ""
    )

    tags_html = "".join(
        f'<button type="button" class="card-tag" data-tag="{html.escape(tag, quote=True)}">'
        f"#{html.escape(tag)}</button>"
        for tag in entry.tags
    )

    refs_html = (
        f'<div class="faq-refs"><span class="refs-label">Refs:</span> {render_inline(entry.refs_raw)}</div>'
        if entry.refs_raw
        else ""
    )

    short_html = render_inline(entry.short_answer_md)
    details_html = render_markdown(entry.details_md) if entry.details_md else ""

    search_blob = " ".join(
        [
            entry.faq_id,
            entry.title,
            entry.topic,
            " ".join(entry.tags),
            entry.evidence_label,
            entry.evidence_detail,
            entry.refs_raw,
            entry.full_body_md,
        ]
    ).lower()

    return f"""    <article class="faq-card" id="{entry.anchor_id}" data-faq-id="{html.escape(entry.faq_id, quote=True)}" data-topic="{html.escape(entry.topic, quote=True)}" data-tags="{html.escape(','.join(entry.tags), quote=True)}" data-search="{html.escape(search_blob, quote=True)}">
      <div class="card-meta">
        <a class="faq-id" href="#{entry.anchor_id}" title="Direct link to {html.escape(entry.faq_id, quote=True)}">{html.escape(entry.faq_id)}</a>
        <span class="topic-pill">{html.escape(entry.topic)}</span>
        <span class="ev-badge {ev_cls}"{ev_title_attr}>{html.escape(entry.evidence_label)}</span>{ev_suffix}
        <span class="updated-date">Updated {html.escape(entry.updated)}</span>
      </div>

      <h2 class="faq-question">{render_inline(entry.title)}</h2>

      <div class="short-answer">
        <div class="short-label">Short answer</div>
        <p>{short_html}</p>
      </div>

      <div class="card-actions">
        <button type="button" class="copy-btn copy-full" data-copy-id="{html.escape(entry.faq_id, quote=True)}" data-copy-kind="full">
          <span class="btn-icon" aria-hidden="true">&#x2398;</span>
          <span class="btn-label">Copy Answer</span>
        </button>
        <button type="button" class="copy-btn copy-short" data-copy-id="{html.escape(entry.faq_id, quote=True)}" data-copy-kind="short">
          <span class="btn-icon" aria-hidden="true">&#x2702;</span>
          <span class="btn-label">Copy Short Answer</span>
        </button>
      </div>

      <div class="faq-details">
        {details_html}
      </div>

      <footer class="card-footer">
        <div class="card-tags">{tags_html}</div>
        {refs_html}
      </footer>
    </article>"""


def build_html(entries: list[FaqEntry]) -> str:
    topic_counts: dict[str, int] = {}
    for e in entries:
        topic_counts[e.topic] = topic_counts.get(e.topic, 0) + 1

    tag_counter = Counter(tag for e in entries for tag in e.tags)
    sorted_tags = sorted(tag_counter.items(), key=lambda kv: (-kv[1], kv[0]))

    topic_chips = [
        f'<button type="button" class="chip chip-topic active" data-topic="">'
        f'All Topics <span class="chip-count">{len(entries)}</span></button>'
    ]
    for topic, count in topic_counts.items():
        topic_chips.append(
            f'<button type="button" class="chip chip-topic" data-topic="{html.escape(topic, quote=True)}">'
            f'{html.escape(topic)} <span class="chip-count">{count}</span></button>'
        )

    tag_chips = [
        f'<button type="button" class="chip chip-tag" data-tag="{html.escape(tag, quote=True)}">'
        f'#{html.escape(tag)} <span class="chip-count">{count}</span></button>'
        for tag, count in sorted_tags
    ]

    cards_html = "\n".join(render_faq_card(e) for e in entries)

    copy_payload = {
        e.faq_id: {
            "full": e.copy_answer_text,
            "short": e.copy_short_answer_text,
        }
        for e in entries
    }
    # Escape </ to prevent closing the surrounding <script> element.
    copy_json = json.dumps(copy_payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

    latest_updated = max((e.updated for e in entries), default="")
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Open Lantern — Frequently Asked Questions</title>
<meta name="description" content="Searchable offline FAQ for Open Lantern — hubs, syncing, scaling, fleets, hardware power, and threat model.">
<style>
  :root {{
    --bg: #070a12;
    --bg-elev: #0e1424;
    --bg-card: rgba(17, 24, 42, 0.78);
    --ink: #f8fafc;
    --ink-soft: #cbd5e1;
    --ink-mute: #94a3b8;
    --line: rgba(148, 163, 184, 0.17);
    --line-bright: rgba(251, 191, 36, 0.42);

    --amber: #f59e0b;
    --amber-hi: #fbbf24;
    --orange: #ea580c;
    --glacier: #38bdf8;
    --emerald: #34d399;
    --violet: #a78bfa;

    --font-display: "Iowan Old Style", "Palatino Linotype", "Book Antiqua", Georgia, serif;
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif;
    --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;

    --radius-lg: 20px;
    --radius-md: 14px;
    --radius-sm: 9px;
  }}

  *, *::before, *::after {{ box-sizing: border-box; }}

  html {{
    background: var(--bg);
    color: var(--ink);
    font-family: var(--font-sans);
    scroll-behavior: smooth;
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
  }}

  body {{
    margin: 0;
    line-height: 1.65;
    background:
      radial-gradient(880px 520px at 14% -4%, rgba(245, 158, 11, 0.18), transparent 62%),
      radial-gradient(800px 500px at 88% 6%, rgba(56, 189, 248, 0.16), transparent 60%),
      radial-gradient(720px 520px at 50% 60%, rgba(167, 139, 250, 0.08), transparent 65%),
      var(--bg);
    min-height: 100vh;
  }}

  body::before {{
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background-image: radial-gradient(rgba(226, 232, 240, 0.055) 1px, transparent 1px);
    background-size: 28px 28px;
    mask-image: radial-gradient(ellipse 85% 75% at 50% 20%, #000 35%, transparent 100%);
    z-index: -1;
  }}

  a {{ color: var(--glacier); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  code {{
    font-family: var(--font-mono);
    font-size: 0.87em;
    color: #fde68a;
    background: rgba(15, 23, 42, 0.85);
    padding: 1px 6px;
    border-radius: 6px;
    border: 1px solid rgba(148, 163, 184, 0.2);
    word-break: break-word;
  }}

  pre {{
    margin: 14px 0;
    padding: 14px 16px;
    border-radius: var(--radius-sm);
    background: rgba(7, 10, 18, 0.9);
    border: 1px solid rgba(148, 163, 184, 0.2);
    overflow-x: auto;
    line-height: 1.5;
  }}

  pre code {{
    background: none;
    border: none;
    padding: 0;
    color: #e2e8f0;
    font-size: 0.84rem;
    word-break: normal;
  }}

  .wrap {{
    max-width: 1020px;
    margin: 0 auto;
    padding: 0 22px 64px;
  }}

  /* Top Bar */
  .topbar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
    padding: 20px 0;
    border-bottom: 1px solid var(--line);
  }}

  .brand {{
    display: inline-flex;
    align-items: center;
    gap: 12px;
    color: var(--ink);
    text-decoration: none;
  }}
  .brand:hover {{ text-decoration: none; }}

  .brand-badge {{
    width: 42px;
    height: 42px;
    border-radius: 12px;
    display: grid;
    place-items: center;
    background: radial-gradient(circle at 50% 55%, rgba(245, 158, 11, 0.2), transparent 72%), var(--bg-card);
    border: 1px solid rgba(251, 191, 36, 0.34);
    box-shadow: 0 0 22px rgba(245, 158, 11, 0.2);
    flex-shrink: 0;
  }}

  .brand-name {{
    font-family: var(--font-display);
    font-size: 1.35rem;
    font-weight: 700;
    letter-spacing: -0.015em;
    display: block;
    line-height: 1.15;
  }}

  .brand-sub {{
    font-family: var(--font-mono);
    font-size: 0.68rem;
    font-weight: 600;
    color: var(--ink-mute);
    letter-spacing: 0.11em;
    text-transform: uppercase;
    display: block;
    margin-top: 2px;
  }}

  .top-meta {{
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    font-size: 0.82rem;
    color: var(--ink-soft);
  }}

  .meta-pill {{
    font-family: var(--font-mono);
    font-size: 0.74rem;
    padding: 5px 11px;
    border-radius: 999px;
    background: rgba(15, 23, 42, 0.65);
    border: 1px solid var(--line);
    color: var(--ink-soft);
  }}

  /* Hero */
  .hero {{
    padding: 36px 0 24px;
  }}

  .hero h1 {{
    margin: 0 0 10px;
    font-family: var(--font-display);
    font-size: clamp(2rem, 4.2vw, 3rem);
    line-height: 1.08;
    letter-spacing: -0.025em;
  }}

  .grad-text {{
    background: linear-gradient(110deg, #fde68a 0%, #fbbf24 42%, #38bdf8 100%);
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
  }}

  .hero p {{
    margin: 0;
    max-width: 68ch;
    color: var(--ink-soft);
    font-size: 0.98rem;
  }}

  /* Search & Filters */
  .controls {{
    background: var(--bg-card);
    border: 1px solid var(--line);
    border-radius: var(--radius-lg);
    padding: 18px 20px;
    margin-bottom: 24px;
    backdrop-filter: blur(12px);
  }}

  .search-row {{
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 14px;
  }}

  .search-wrap {{
    position: relative;
    flex: 1;
  }}

  .search-input {{
    width: 100%;
    padding: 11px 40px 11px 15px;
    border-radius: var(--radius-sm);
    border: 1px solid rgba(148, 163, 184, 0.28);
    background: rgba(7, 10, 18, 0.82);
    color: var(--ink);
    font-family: var(--font-sans);
    font-size: 0.96rem;
    outline: none;
    transition: border-color 0.18s, box-shadow 0.18s;
  }}
  .search-input::placeholder {{ color: var(--ink-mute); }}
  .search-input:focus {{
    border-color: var(--amber-hi);
    box-shadow: 0 0 0 3px rgba(245, 158, 11, 0.16);
  }}

  .search-clear {{
    position: absolute;
    right: 8px;
    top: 50%;
    transform: translateY(-50%);
    background: rgba(148, 163, 184, 0.15);
    color: var(--ink-soft);
    border: none;
    border-radius: 6px;
    padding: 3px 8px;
    font-size: 0.78rem;
    cursor: pointer;
    display: none;
  }}
  .search-clear.visible {{ display: inline-block; }}
  .search-clear:hover {{ background: rgba(148, 163, 184, 0.28); color: var(--ink); }}

  .filter-group {{
    margin-top: 10px;
  }}

  .filter-label {{
    font-family: var(--font-mono);
    font-size: 0.7rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--ink-mute);
    margin-bottom: 7px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }}

  .chip-row {{
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
  }}

  .chip {{
    appearance: none;
    border: 1px solid var(--line);
    background: rgba(15, 23, 42, 0.65);
    color: var(--ink-soft);
    font-family: var(--font-sans);
    font-size: 0.8rem;
    font-weight: 600;
    padding: 5px 11px;
    border-radius: 999px;
    cursor: pointer;
    transition: border-color 0.16s, background 0.16s, color 0.16s, transform 0.14s;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }}
  .chip:hover {{
    border-color: var(--line-bright);
    color: var(--ink);
    transform: translateY(-1px);
  }}
  .chip-topic.active {{
    background: linear-gradient(135deg, rgba(245, 158, 11, 0.25), rgba(234, 88, 12, 0.22));
    border-color: var(--amber-hi);
    color: #fef3c7;
  }}
  .chip-tag {{
    font-family: var(--font-mono);
    font-size: 0.74rem;
    font-weight: 500;
    padding: 4px 9px;
  }}
  .chip-tag.active {{
    background: rgba(56, 189, 248, 0.2);
    border-color: var(--glacier);
    color: #e0f2fe;
  }}

  .chip-count {{
    font-family: var(--font-mono);
    font-size: 0.7rem;
    opacity: 0.72;
  }}

  .results-bar {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin: 14px 0 16px;
    font-size: 0.85rem;
    color: var(--ink-mute);
  }}

  .reset-btn {{
    background: transparent;
    border: 1px solid var(--line);
    color: var(--amber-hi);
    font-family: var(--font-mono);
    font-size: 0.74rem;
    padding: 4px 10px;
    border-radius: 999px;
    cursor: pointer;
    display: none;
  }}
  .reset-btn.visible {{ display: inline-block; }}
  .reset-btn:hover {{ border-color: var(--amber-hi); }}

  /* FAQ Cards */
  .faq-list {{
    display: flex;
    flex-direction: column;
    gap: 20px;
  }}

  .faq-card {{
    background: var(--bg-card);
    border: 1px solid var(--line);
    border-radius: var(--radius-lg);
    padding: 22px 24px;
    transition: border-color 0.2s;
    scroll-margin-top: 20px;
  }}
  .faq-card:target {{
    border-color: var(--amber-hi);
    box-shadow: 0 0 0 2px rgba(245, 158, 11, 0.22);
  }}
  .faq-card.hidden {{ display: none; }}

  .card-meta {{
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 10px;
    font-size: 0.76rem;
  }}

  .faq-id {{
    font-family: var(--font-mono);
    font-weight: 700;
    color: var(--amber-hi);
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(251, 191, 36, 0.34);
    padding: 2px 9px;
    border-radius: 999px;
    text-decoration: none;
  }}
  .faq-id:hover {{ background: rgba(245, 158, 11, 0.24); text-decoration: none; }}

  .topic-pill {{
    font-weight: 600;
    color: var(--ink-soft);
    background: rgba(148, 163, 184, 0.12);
    border: 1px solid var(--line);
    padding: 2px 9px;
    border-radius: 999px;
  }}

  .ev-badge {{
    font-family: var(--font-mono);
    font-size: 0.72rem;
    font-weight: 600;
    padding: 2px 9px;
    border-radius: 999px;
  }}
  .ev-verified {{
    color: #a7f3d0;
    background: rgba(52, 211, 153, 0.14);
    border: 1px solid rgba(52, 211, 153, 0.34);
  }}
  .ev-traced {{
    color: #bae6fd;
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.34);
  }}
  .ev-estimated {{
    color: #fde68a;
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.34);
  }}

  .ev-note {{
    color: var(--ink-mute);
    font-size: 0.74rem;
  }}

  .updated-date {{
    margin-left: auto;
    font-family: var(--font-mono);
    font-size: 0.72rem;
    color: var(--ink-mute);
  }}

  .faq-question {{
    margin: 0 0 14px;
    font-family: var(--font-display);
    font-size: clamp(1.22rem, 2.2vw, 1.48rem);
    line-height: 1.25;
    letter-spacing: -0.015em;
    color: var(--ink);
  }}

  .short-answer {{
    background: linear-gradient(90deg, rgba(245, 158, 11, 0.11), rgba(56, 189, 248, 0.06));
    border: 1px solid rgba(251, 191, 36, 0.26);
    border-left: 3px solid var(--amber-hi);
    border-radius: var(--radius-sm);
    padding: 12px 15px;
    margin-bottom: 14px;
  }}

  .short-label {{
    font-family: var(--font-mono);
    font-size: 0.69rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--amber-hi);
    margin-bottom: 4px;
  }}

  .short-answer p {{
    margin: 0;
    color: var(--ink);
    font-size: 0.96rem;
  }}

  /* Copy Action Buttons */
  .card-actions {{
    display: flex;
    align-items: center;
    gap: 9px;
    flex-wrap: wrap;
    margin-bottom: 14px;
  }}

  .copy-btn {{
    appearance: none;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 7px 13px;
    border-radius: 999px;
    font-family: var(--font-sans);
    font-size: 0.8rem;
    font-weight: 700;
    cursor: pointer;
    transition: transform 0.14s, background 0.16s, border-color 0.16s, color 0.16s;
  }}
  .copy-btn:hover {{ transform: translateY(-1px); }}
  .copy-btn:active {{ transform: translateY(0); }}

  .copy-full {{
    background: linear-gradient(135deg, rgba(245, 158, 11, 0.2), rgba(234, 88, 12, 0.18));
    border: 1px solid rgba(251, 191, 36, 0.45);
    color: #fef3c7;
  }}
  .copy-full:hover {{
    background: linear-gradient(135deg, rgba(245, 158, 11, 0.32), rgba(234, 88, 12, 0.28));
  }}

  .copy-short {{
    background: rgba(15, 23, 42, 0.72);
    border: 1px solid rgba(56, 189, 248, 0.36);
    color: #bae6fd;
  }}
  .copy-short:hover {{
    background: rgba(56, 189, 248, 0.16);
    border-color: var(--glacier);
  }}

  .copy-btn.copied {{
    background: rgba(52, 211, 153, 0.22);
    border-color: var(--emerald);
    color: #a7f3d0;
  }}

  /* Details Body */
  .faq-details {{
    color: var(--ink-soft);
    font-size: 0.94rem;
  }}
  .faq-details > :first-child {{ margin-top: 0; }}
  .faq-details > :last-child {{ margin-bottom: 0; }}
  .faq-details strong {{ color: var(--ink); }}
  .faq-details h3 {{
    margin: 16px 0 8px;
    font-family: var(--font-display);
    font-size: 1.08rem;
    color: var(--ink);
  }}
  .faq-details p {{ margin: 10px 0; }}
  .faq-details ul, .faq-details ol {{
    margin: 8px 0 12px;
    padding-left: 22px;
  }}
  .faq-details li {{ margin: 5px 0; }}
  .faq-details li > ul, .faq-details li > ol {{ margin: 4px 0 6px; }}

  .table-wrap {{
    overflow-x: auto;
    margin: 14px 0;
    border-radius: var(--radius-sm);
    border: 1px solid var(--line);
  }}

  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.87rem;
    background: rgba(7, 10, 18, 0.55);
  }}
  th, td {{
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid var(--line);
    vertical-align: top;
  }}
  th {{
    background: rgba(15, 23, 42, 0.9);
    color: var(--amber-hi);
    font-weight: 700;
    font-size: 0.82rem;
  }}
  tr:last-child td {{ border-bottom: none; }}

  /* Card Footer */
  .card-footer {{
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }}

  .card-tags {{
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }}

  .card-tag {{
    appearance: none;
    font-family: var(--font-mono);
    font-size: 0.72rem;
    color: var(--ink-mute);
    background: rgba(15, 23, 42, 0.75);
    border: 1px solid var(--line);
    border-radius: 999px;
    padding: 2px 9px;
    cursor: pointer;
    transition: color 0.15s, border-color 0.15s;
  }}
  .card-tag:hover {{
    color: var(--glacier);
    border-color: rgba(56, 189, 248, 0.45);
  }}

  .faq-refs {{
    font-size: 0.78rem;
    color: var(--ink-mute);
    line-height: 1.5;
  }}
  .refs-label {{
    font-family: var(--font-mono);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-right: 4px;
  }}

  .empty-state {{
    display: none;
    text-align: center;
    padding: 40px 20px;
    background: var(--bg-card);
    border: 1px dashed var(--line);
    border-radius: var(--radius-lg);
    color: var(--ink-soft);
  }}
  .empty-state.visible {{ display: block; }}

  .page-footer {{
    margin-top: 40px;
    padding-top: 18px;
    border-top: 1px solid var(--line);
    font-size: 0.8rem;
    color: var(--ink-mute);
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
  }}

  @media (max-width: 680px) {{
    .faq-card {{ padding: 18px 16px; }}
    .updated-date {{ margin-left: 0; }}
  }}

  /* Print-friendly stylesheet */
  @media print {{
    :root {{
      --bg: #ffffff;
      --ink: #0f172a;
      --ink-soft: #334155;
      --ink-mute: #64748b;
      --line: #cbd5e1;
    }}
    html, body {{
      background: #ffffff !important;
      color: #0f172a !important;
      font-size: 10.5pt;
    }}
    body::before,
    .controls,
    .results-bar,
    .card-actions,
    .search-clear,
    .reset-btn {{
      display: none !important;
    }}
    .wrap {{
      max-width: 100%;
      padding: 0;
    }}
    .grad-text {{
      background: none !important;
      color: #0f172a !important;
      -webkit-text-fill-color: #0f172a !important;
    }}
    .faq-card {{
      background: #ffffff !important;
      border: 1px solid #cbd5e1 !important;
      border-radius: 8px;
      padding: 14px 16px;
      margin-bottom: 12px;
      break-inside: avoid;
      page-break-inside: avoid;
    }}
    .faq-card.hidden {{ display: block !important; }}
    .short-answer {{
      background: #f8fafc !important;
      border: 1px solid #cbd5e1 !important;
      border-left: 3px solid #b45309 !important;
    }}
    .short-label, .faq-id, th {{ color: #92400e !important; }}
    .faq-id, .topic-pill, .ev-badge, .card-tag {{
      background: #f1f5f9 !important;
      color: #1e293b !important;
      border-color: #cbd5e1 !important;
    }}
    code, pre {{
      background: #f8fafc !important;
      color: #0f172a !important;
      border: 1px solid #cbd5e1 !important;
    }}
    pre code {{ border: none !important; color: #0f172a !important; }}
    table {{ background: #ffffff !important; }}
    a {{ color: #0369a1 !important; }}
  }}
</style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <span class="brand-badge" aria-hidden="true">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M9 3h6M10 3v2.2c-2.3.8-4 3-4 5.6V16c0 1.7 1.3 3 3 3h6c1.7 0 3-1.3 3-3v-5.2c0-2.6-1.7-4.8-4-5.6V3" stroke="#fbbf24" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            <path d="M12 9.2c1.2 1.4 1.8 2.4 1.8 3.4a1.8 1.8 0 1 1-3.6 0c0-1 .6-2 1.8-3.4Z" fill="#f59e0b"/>
            <path d="M8 21h8" stroke="#38bdf8" stroke-width="1.8" stroke-linecap="round"/>
          </svg>
        </span>
        <span>
          <span class="brand-name">Open Lantern</span>
          <span class="brand-sub">Offline Knowledge Base &amp; FAQ</span>
        </span>
      </div>
      <div class="top-meta">
        <span class="meta-pill">{len(entries)} entries</span>
        <span class="meta-pill">{len(topic_counts)} topics</span>
        <span class="meta-pill">Updated {html.escape(latest_updated)}</span>
      </div>
    </header>

    <section class="hero">
      <h1><span class="grad-text">Frequently Asked Questions</span></h1>
      <p>Generated directly from <code>docs/faq/*.md</code> with honest evidence labels, code pointers, and one-click Reddit/chat copy buttons. Works 100% offline with zero external dependencies.</p>
    </section>

    <section class="controls" aria-label="Search and filter FAQs">
      <div class="search-row">
        <div class="search-wrap">
          <input type="search" id="faq-search" class="search-input" placeholder="Search FAQs by keyword, ID (e.g. FAQ-005), hardware, config, or tag…  (press / to focus)" autocomplete="off" aria-label="Search FAQs">
          <button type="button" id="search-clear" class="search-clear" aria-label="Clear search">Clear</button>
        </div>
      </div>

      <div class="filter-group">
        <div class="filter-label"><span>Topics</span></div>
        <div class="chip-row" id="topic-chips">
          {' '.join(topic_chips)}
        </div>
      </div>

      <div class="filter-group">
        <div class="filter-label"><span>Tags</span></div>
        <div class="chip-row" id="tag-chips">
          {' '.join(tag_chips)}
        </div>
      </div>
    </section>

    <div class="results-bar">
      <span id="results-count">Showing {len(entries)} of {len(entries)} FAQs</span>
      <button type="button" id="reset-filters" class="reset-btn">Reset filters</button>
    </div>

    <main class="faq-list" id="faq-list">
{cards_html}
    </main>

    <div class="empty-state" id="empty-state">
      No FAQ entries match the current search or filters.
    </div>

    <footer class="page-footer">
      <span>Single source of truth: <code>docs/faq/*.md</code> · Regenerate with <code>python3 scripts/build-faq-html.py</code></span>
      <span>Built {generated_utc}</span>
    </footer>
  </div>

  <script type="application/json" id="faq-copy-data">{copy_json}</script>
  <script>
  (function () {{
    "use strict";

    var copyDataEl = document.getElementById("faq-copy-data");
    var copyData = copyDataEl ? JSON.parse(copyDataEl.textContent) : {{}};

    var searchInput = document.getElementById("faq-search");
    var searchClear = document.getElementById("search-clear");
    var resetBtn = document.getElementById("reset-filters");
    var resultsCount = document.getElementById("results-count");
    var emptyState = document.getElementById("empty-state");
    var cards = Array.prototype.slice.call(document.querySelectorAll(".faq-card"));
    var topicButtons = Array.prototype.slice.call(document.querySelectorAll(".chip-topic"));
    var tagButtons = Array.prototype.slice.call(document.querySelectorAll(".chip-tag"));
    var cardTagButtons = Array.prototype.slice.call(document.querySelectorAll(".card-tag"));

    var activeTopic = "";
    var activeTag = "";

    function applyFilters() {{
      var query = (searchInput.value || "").trim().toLowerCase();
      var tokens = query ? query.split(/\\s+/) : [];
      var visible = 0;

      cards.forEach(function (card) {{
        var topic = card.getAttribute("data-topic") || "";
        var tags = (card.getAttribute("data-tags") || "").split(",");
        var haystack = card.getAttribute("data-search") || "";

        var topicOk = !activeTopic || topic === activeTopic;
        var tagOk = !activeTag || tags.indexOf(activeTag) !== -1;
        var queryOk = true;
        for (var i = 0; i < tokens.length; i++) {{
          if (haystack.indexOf(tokens[i]) === -1) {{
            queryOk = false;
            break;
          }}
        }}

        var show = topicOk && tagOk && queryOk;
        card.classList.toggle("hidden", !show);
        if (show) visible++;
      }});

      resultsCount.textContent = "Showing " + visible + " of " + cards.length + " FAQs";
      emptyState.classList.toggle("visible", visible === 0);
      searchClear.classList.toggle("visible", query.length > 0);
      resetBtn.classList.toggle("visible", Boolean(query || activeTopic || activeTag));
    }}

    function setActiveTopic(topic) {{
      activeTopic = topic;
      topicButtons.forEach(function (btn) {{
        btn.classList.toggle("active", (btn.getAttribute("data-topic") || "") === activeTopic);
      }});
      applyFilters();
    }}

    function setActiveTag(tag) {{
      activeTag = activeTag === tag ? "" : tag;
      tagButtons.forEach(function (btn) {{
        btn.classList.toggle("active", (btn.getAttribute("data-tag") || "") === activeTag);
      }});
      applyFilters();
    }}

    searchInput.addEventListener("input", applyFilters);
    searchClear.addEventListener("click", function () {{
      searchInput.value = "";
      searchInput.focus();
      applyFilters();
    }});

    resetBtn.addEventListener("click", function () {{
      searchInput.value = "";
      activeTopic = "";
      activeTag = "";
      topicButtons.forEach(function (btn) {{
        btn.classList.toggle("active", (btn.getAttribute("data-topic") || "") === "");
      }});
      tagButtons.forEach(function (btn) {{
        btn.classList.remove("active");
      }});
      applyFilters();
    }});

    topicButtons.forEach(function (btn) {{
      btn.addEventListener("click", function () {{
        setActiveTopic(btn.getAttribute("data-topic") || "");
      }});
    }});

    tagButtons.forEach(function (btn) {{
      btn.addEventListener("click", function () {{
        setActiveTag(btn.getAttribute("data-tag") || "");
      }});
    }});

    cardTagButtons.forEach(function (btn) {{
      btn.addEventListener("click", function () {{
        setActiveTag(btn.getAttribute("data-tag") || "");
        window.scrollTo({{ top: 0, behavior: "smooth" }});
      }});
    }});

    document.addEventListener("keydown", function (e) {{
      if (e.key === "/" && document.activeElement !== searchInput && !e.ctrlKey && !e.metaKey && !e.altKey) {{
        e.preventDefault();
        searchInput.focus();
      }} else if (e.key === "Escape" && document.activeElement === searchInput) {{
        searchInput.value = "";
        searchInput.blur();
        applyFilters();
      }}
    }});

    function copyText(text) {{
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {{
        return navigator.clipboard.writeText(text).catch(function () {{
          return fallbackCopy(text);
        }});
      }}
      return fallbackCopy(text);
    }}

    function fallbackCopy(text) {{
      return new Promise(function (resolve, reject) {{
        var ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.top = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        try {{
          var ok = document.execCommand("copy");
          document.body.removeChild(ta);
          if (ok) resolve(); else reject(new Error("execCommand copy failed"));
        }} catch (err) {{
          document.body.removeChild(ta);
          reject(err);
        }}
      }});
    }}

    document.querySelectorAll(".copy-btn").forEach(function (btn) {{
      var labelEl = btn.querySelector(".btn-label");
      var originalLabel = labelEl ? labelEl.textContent : btn.textContent;
      var timer = null;

      btn.addEventListener("click", function () {{
        var id = btn.getAttribute("data-copy-id");
        var kind = btn.getAttribute("data-copy-kind");
        var entry = copyData[id];
        if (!entry || !entry[kind]) return;

        copyText(entry[kind]).then(function () {{
          btn.classList.add("copied");
          if (labelEl) labelEl.textContent = "Copied!";
          if (timer) clearTimeout(timer);
          timer = setTimeout(function () {{
            btn.classList.remove("copied");
            if (labelEl) labelEl.textContent = originalLabel;
          }}, 1800);
        }});
      }});
    }});

    // Ensure direct anchor links (#faq-002) remain visible even if filters were set.
    window.addEventListener("hashchange", function () {{
      var id = (location.hash || "").slice(1);
      if (!id) return;
      var target = document.getElementById(id);
      if (target && target.classList.contains("hidden")) {{
        resetBtn.click();
        target.scrollIntoView({{ behavior: "smooth" }});
      }}
    }});
  }})();
  </script>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate standalone docs/faq/faq.html from docs/faq/*.md"
    )
    parser.add_argument(
        "--faq-dir",
        type=Path,
        default=DEFAULT_FAQ_DIR,
        help=f"Directory containing FAQ Markdown files (default: {DEFAULT_FAQ_DIR})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output HTML path (default: <faq-dir>/faq.html)",
    )
    args = parser.parse_args(argv)

    faq_dir: Path = args.faq_dir.resolve()
    output_path: Path = args.output.resolve() if args.output else (faq_dir / "faq.html")

    if not faq_dir.is_dir():
        print(f"error: FAQ directory does not exist: {faq_dir}", file=sys.stderr)
        return 1

    entries = load_all_faqs(faq_dir)
    if not entries:
        print(f"error: no FAQ entries found in {faq_dir}", file=sys.stderr)
        return 1

    html_doc = build_html(entries)
    output_path.write_text(html_doc, encoding="utf-8")

    ids_sorted = sorted(e.faq_id for e in entries)
    print(
        f"Built {output_path} ({len(entries)} entries: {ids_sorted[0]}..{ids_sorted[-1]}, "
        f"{len(html_doc.encode('utf-8')):,} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
