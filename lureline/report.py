"""Terminal, JSON and HTML output."""

from __future__ import annotations

import html
import json
import os
import sys

from . import checks
from .mail import Mail

COLORS = {"phish": "31", "suspicious": "33", "low": "32"}


def _paint(on: bool, code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


def _clean(text: str) -> str:
    # mail headers are attacker controlled: drop control characters before printing
    return "".join(ch for ch in str(text) if ch == "\n" or (ord(ch) >= 32 and ch != "\x7f" and not 0x80 <= ord(ch) < 0xA0))


def auth_line(m: Mail, t: dict) -> str:
    parts = []
    for mech in ("spf", "dkim", "dmarc"):
        parts.append(f"{mech}={checks.auth_result(m, mech) or t['missing']}")
    return "  ".join(parts)


def text_report(m: Mail, findings, t: dict, color: bool = False) -> str:
    points = checks.score(findings)
    v = checks.verdict(points)
    lines = [
        _paint(color, "1;" + COLORS[v], f"{t['verdict'][v]}  ({t['score']}: {points}/100)"),
        t["advice"][v],
        "",
        f"{t['from']}: {_clean(m.from_name)} <{_clean(m.from_addr)}>",
        f"{t['subject']}: {_clean(m.subject)}",
    ]
    if m.reply_to:
        lines.append(f"{t['reply_to']}: {_clean(', '.join(m.reply_to))}")
    lines += [f"{t['auth']}: {auth_line(m, t)}", ""]
    if not findings:
        lines.append(t["none"])
    else:
        lines.append(_paint(color, "1", t["findings"]))
        for f in sorted(findings, key=lambda f: -f.points):
            title, why = t["codes"][f.code]
            lines.append(f"  +{f.points:<3} {title}")
            lines.append(f"       {why}")
            if f.detail:
                lines.append(f"       {_clean(f.detail)}")
            for item in f.items[:5]:
                lines.append(f"       - {_clean(item)}")
            if len(f.items) > 5:
                lines.append(f"       ... +{len(f.items) - 5}")
    return "\n".join(lines)


def json_report(m: Mail, findings) -> str:
    points = checks.score(findings)
    return json.dumps({
        "verdict": checks.verdict(points),
        "score": points,
        "from": {"name": m.from_name, "address": m.from_addr},
        "subject": m.subject,
        "reply_to": m.reply_to,
        "auth": {mech: checks.auth_result(m, mech) or None for mech in ("spf", "dkim", "dmarc")},
        "findings": [{"code": f.code, "points": f.points, "detail": f.detail, "items": f.items} for f in findings],
        "links": [{"href": l.href, "text": l.text} for l in m.links],
        "attachments": [{"name": a.filename, "type": a.content_type, "size": a.size, "sha256": a.sha256}
                        for a in m.attachments],
    }, ensure_ascii=False, indent=2)


HTML_PAGE = """<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{ --bg:#f5f3ee; --card:#fdfcf9; --text:#24221e; --muted:#6f6a61; --line:#e3dfd6;
          --phish:#b4402e; --suspicious:#b07a12; --low:#3f7a52; }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --bg:#1c1b19; --card:#242320; --text:#ebe7df; --muted:#a29d93; --line:#363430;
            --phish:#e0745f; --suspicious:#d9a441; --low:#7fb894; }}
  }}
  body {{ margin:0; background:var(--bg); color:var(--text); font:15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }}
  main {{ max-width:820px; margin:0 auto; padding:40px 20px 60px; }}
  h1 {{ font-size:26px; margin:0 0 6px; color:var(--{verdict}); }}
  h2 {{ font-size:16px; margin:32px 0 10px; }}
  .advice {{ margin:0 0 24px; }}
  .meta {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px 16px; }}
  .meta div {{ margin:2px 0; overflow-wrap:anywhere; }}
  .meta b {{ display:inline-block; min-width:170px; color:var(--muted); font-weight:500; }}
  .f {{ border-top:1px solid var(--line); padding:12px 0; }}
  .f .pts {{ font-family:ui-monospace, Consolas, monospace; color:var(--{verdict}); margin-right:8px; }}
  .f p {{ margin:4px 0 0; color:var(--muted); }}
  ul {{ margin:6px 0 0; padding-left:18px; }}
  li, code {{ font-family:ui-monospace, Consolas, monospace; font-size:13px; overflow-wrap:anywhere; }}
  footer {{ margin-top:40px; color:var(--muted); font-size:13px; }}
</style>
</head>
<body><main>
<h1>{verdict_text}</h1>
<div>{score_label}: {score}/100</div>
<p class="advice">{advice}</p>
<div class="meta">{meta}</div>
<h2>{findings_label}</h2>
{findings}
{links}
{attachments}
<footer>lureline</footer>
</main></body></html>
"""


def html_report(m: Mail, findings, t: dict, lang: str) -> str:
    e = html.escape
    points = checks.score(findings)
    v = checks.verdict(points)
    meta = [(t["from"], f"{m.from_name} <{m.from_addr}>"), (t["subject"], m.subject)]
    if m.reply_to:
        meta.append((t["reply_to"], ", ".join(m.reply_to)))
    meta.append((t["auth"], auth_line(m, t)))
    meta_html = "".join(f"<div><b>{e(k)}</b> {e(_clean(val))}</div>" for k, val in meta)

    if findings:
        blocks = []
        for f in sorted(findings, key=lambda f: -f.points):
            title, why = t["codes"][f.code]
            items = ([f.detail] if f.detail else []) + f.items
            lis = "".join(f"<li>{e(_clean(i))}</li>" for i in items)
            blocks.append(f'<div class="f"><span class="pts">+{f.points}</span><b>{e(title)}</b>'
                          f"<p>{e(why)}</p>{'<ul>' + lis + '</ul>' if lis else ''}</div>")
        findings_html = "".join(blocks)
    else:
        findings_html = f"<p>{e(t['none'])}</p>"

    links_html = ""
    if m.links:
        lis = "".join(f"<li>{e(_clean(l.href))}{(' <span>(' + e(_clean(l.text)) + ')</span>') if l.text else ''}</li>"
                      for l in m.links[:100])
        links_html = f"<h2>{e(t['links'])} ({len(m.links)})</h2><ul>{lis}</ul>"
    att_html = ""
    if m.attachments:
        lis = "".join(f"<li>{e(_clean(a.filename))}, {a.size} B<br>sha256 {a.sha256}</li>" for a in m.attachments)
        att_html = f"<h2>{e(t['attachments'])}</h2><ul>{lis}</ul>"

    return HTML_PAGE.format(
        lang=lang, title=e(f"lureline: {_clean(m.subject)[:60]}"), verdict=v, verdict_text=e(t["verdict"][v]),
        score_label=e(t["score"]), score=points, advice=e(t["advice"][v]), meta=meta_html,
        findings_label=e(t["findings"]), findings=findings_html, links=links_html, attachments=att_html,
    )


def use_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if sys.platform == "win32":
        os.system("")  # turns on ANSI colors in the Windows console
    return True
