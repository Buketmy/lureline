"""lureline: look at a suspicious e-mail and say how likely it is to be phishing."""

from __future__ import annotations

import argparse
import locale
import os
import sys

from . import __version__, checks, mail, report
from .texts import TEXTS


def pick_lang(flag: str | None) -> str:
    if flag:
        return flag
    for key in ("LURELINE_LANG", "LC_ALL", "LANG"):
        val = os.environ.get(key, "").lower()
        if val:
            return "tr" if val.startswith("tr") else "en"
    try:
        loc = (locale.getlocale()[0] or "").lower()
    except ValueError:
        loc = ""
    return "tr" if loc.startswith("tr") else "en"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="lureline",
        description="Checks a saved e-mail (.eml) for phishing signs and gives it a score.",
    )
    p.add_argument("files", nargs="+", help=".eml file(s)")
    p.add_argument("--html", metavar="FILE", help="also write an HTML report (one input file only)")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--lang", choices=["tr", "en"], help="report language (default: system language)")
    p.add_argument("--no-color", action="store_true", help="plain output")
    p.add_argument("--version", action="version", version=f"lureline {__version__}")
    args = p.parse_args(argv)

    if args.html and len(args.files) > 1:
        p.error("--html works with one file at a time")
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    lang = pick_lang(args.lang)
    t = TEXTS[lang]
    color = not args.no_color and report.use_color(sys.stdout)
    worst = 0
    for i, path in enumerate(args.files):
        try:
            m = mail.load(path)
        except OSError as e:
            print(f"lureline: {path}: {e.strerror}", file=sys.stderr)
            return 2
        found = checks.run(m)
        worst = max(worst, checks.score(found))
        if args.json:
            print(report.json_report(m, found))
        else:
            if len(args.files) > 1:
                print(("\n" if i else "") + f"== {path}")
            print(report.text_report(m, found, t, color))
        if args.html:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(report.html_report(m, found, t, lang))
            print(f"\n{t['report_saved']}: {args.html}", file=sys.stderr)
    # 1 when something looks like phishing, handy in scripts
    return 1 if worst >= 60 else 0


if __name__ == "__main__":
    sys.exit(main())
