#!/usr/bin/env python3
"""Command-line interface for phish-zero offline URL phishing forensics."""

import argparse
import csv
import json
import os
import sys
from pathlib import Path

from url_features import analyze_security_signals, dissect_url


class _Palette:
    """ANSI color helper that respects TTY, NO_COLOR, and --no-color/--color."""

    def __init__(self, enabled=True):
        self.enabled = enabled

    def _wrap(self, code, text):
        return f"\033[{code}m{text}\033[0m" if self.enabled else str(text)

    def bold(self, text): return self._wrap("1", text)
    def dim(self, text): return self._wrap("2", text)
    def red(self, text): return self._wrap("1;31", text)
    def yellow(self, text): return self._wrap("1;33", text)
    def blue(self, text): return self._wrap("1;36", text)
    def green(self, text): return self._wrap("1;32", text)
    def magenta(self, text): return self._wrap("1;35", text)
    def white_on_red(self, text): return self._wrap("1;97;41", text)
    def black_on_yellow(self, text): return self._wrap("1;30;43", text)
    def white_on_blue(self, text): return self._wrap("1;97;44", text)
    def black_on_green(self, text): return self._wrap("1;30;42", text)

    def level_color(self, level, text):
        fn = {
            "danger": self.red,
            "warning": self.yellow,
            "caution": self.blue,
            "safe": self.green,
        }.get(str(level).lower(), self.bold)
        return fn(text)

    def level_badge(self, level, text=None):
        lvl = str(level).lower()
        label = f" {text or lvl.upper()} "
        fn = {
            "danger": self.white_on_red,
            "warning": self.black_on_yellow,
            "caution": self.white_on_blue,
            "safe": self.black_on_green,
        }.get(lvl, self.bold)
        return fn(label)

    def severity_tag(self, sev):
        s = str(sev).upper()
        if s in ("CRITICAL", "HIGH"):
            return self.red(f"[{s}]")
        if s == "MEDIUM":
            return self.yellow(f"[{s}]")
        if s == "LOW":
            return self.blue(f"[{s}]")
        if s == "CLEAN":
            return self.green(f"[{s}]")
        return self.dim(f"[{s}]")


def _get_palette(args):
    if getattr(args, "no_color", False):
        return _Palette(False)
    if getattr(args, "color", False):
        return _Palette(True)
    if os.environ.get("NO_COLOR") is not None:
        return _Palette(False)
    return _Palette(sys.stdout.isatty())


def _risk_bar(score, level, pal, width=20):
    filled = max(0, min(width, round((float(score) / 100.0) * width)))
    bar_filled = pal.level_color(level, "█" * filled)
    bar_empty = pal.dim("░" * (width - filled))
    return f"[{bar_filled}{bar_empty}]"


def _format_findings(findings, pal):
    if not findings:
        return f"  {pal.dim('(none)')}"
    lines = []
    for item in findings:
        sev = str(item.get("severity", "info")).upper()
        title = item.get("name") or item.get("title") or item.get("label") or item.get("message") or "Signal"
        detail = item.get("detail") or item.get("description") or ""
        tag = pal.severity_tag(sev)
        if detail and detail != title:
            lines.append(f"  - {tag} {pal.bold(title)}: {detail}")
        else:
            lines.append(f"  - {tag} {pal.bold(title)}")
    return "\n".join(lines)


def _heuristics_only_scan(raw_url):
    from urllib.parse import urlparse
    import re

    value = raw_url.strip()
    if not value:
        raise ValueError("Enter a URL or domain.")
    if re.search(r"\s", value):
        raise ValueError("URLs cannot contain spaces.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", value):
        value = "https://" + value

    parsed = urlparse(value)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL.")

    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    sec = analyze_security_signals(value, host)
    dissection = dissect_url(value, host, sec)
    risk = sec["heuristic_risk"]

    if sec["is_top_authority"] and risk < 0.35:
        level, label = "safe", "SAFE // VERIFIED (HEURISTICS)"
    elif risk >= 0.70 or any(f.get("severity") == "critical" for f in sec["findings"]):
        level, label = "danger", "DANGEROUS (HEURISTICS)"
    elif risk >= 0.35:
        level, label = "warning", "POTENTIALLY DANGEROUS (HEURISTICS)"
    elif not sec["is_top_authority"] or risk >= 0.10:
        level, label = "caution", "POTENTIALLY SAFE (HEURISTICS)"
    else:
        level, label = "safe", "SAFE (HEURISTICS)"

    return {
        "url": value,
        "hostname": host,
        "registered_domain": sec["reg_domain"],
        "threat_level": level,
        "threat_label": label,
        "phishing_score": round(risk * 100, 1),
        "heuristic_score": round(risk * 100, 1),
        "ml_score": None,
        "is_top_authority": sec["is_top_authority"],
        "findings": sec["findings"],
        "dissection": dissection,
        "mode": "heuristics_only",
    }


def _evaluate_url(url, heuristics_only=False, bundle=None):
    if heuristics_only:
        return _heuristics_only_scan(url), 200

    from app import evaluate_single_url
    return evaluate_single_url(url, vector="cli", bundle=bundle)


def _print_scan_report(data, pal, show_xai=False):
    level = data.get("threat_level", "caution")
    score = data.get("phishing_score", 0.0)
    bar = _risk_bar(score, level, pal)
    badge = pal.level_badge(level)
    verdict_text = pal.level_color(level, data.get("threat_label", ""))

    reg_domain = data.get("registered_domain")
    heur_score = data.get("heuristic_score")
    print(pal.bold("PHISH-ZERO // LINK FORENSICS"))
    print(pal.dim("-" * 64))
    print(f"{pal.dim('URL        :')} {pal.bold(data.get('url'))}")
    print(f"{pal.dim('Host       :')} {data.get('hostname')} {pal.dim(f'(root: {reg_domain})')}")
    print(f"{pal.dim('Verdict    :')} {badge} {verdict_text}")
    ml_part = f", ML: {data['ml_score']}%" if data.get("ml_score") is not None else ", ML: N/A"
    score_str = pal.level_color(level, f"{score}%")
    print(f"{pal.dim('Risk Score :')} {bar} {score_str} {pal.dim(f'(Heuristics: {heur_score}%{ml_part})')}")
    print(pal.dim("Findings   :"))
    print(_format_findings(data.get("findings", []), pal))

    if show_xai and isinstance(data.get("xai"), dict):
        xai = data["xai"]
        if xai.get("status") == "ready":
            print(f"\n{pal.magenta('XAI Explanation:')}")
            print(f"  {xai.get('narrative', '')}")
            top_risk = xai.get("top_risk_tokens") or []
            if top_risk:
                tokens = ", ".join(
                    pal.red(f"{t.get('ngram', t.get('token', ''))} (+{t.get('contrib', t.get('contribution', 0)):.3f})")
                    for t in top_risk[:5]
                )
                print(f"  {pal.dim('Top risk n-grams:')} {tokens}")


def cmd_scan(args):
    pal = _get_palette(args)
    try:
        data, status = _evaluate_url(args.url, heuristics_only=args.heuristics_only)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except ModuleNotFoundError as exc:
        print(f"Missing dependency ({exc.name}). Install requirements or use --heuristics-only.", file=sys.stderr)
        return 1

    if status != 200:
        print(f"Error: {data.get('error', 'Analysis failed')}", file=sys.stderr)
        if data.get("next_step"):
            print(f"Hint : {data['next_step']}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        _print_scan_report(data, pal, show_xai=args.xai)

    if args.strict and data.get("threat_level") in ("warning", "danger"):
        return 2
    return 0


def cmd_batch(args):
    input_path = Path(args.file)
    if not input_path.exists():
        print(f"Error: File not found: {input_path}", file=sys.stderr)
        return 1

    urls = [
        line.strip()
        for line in input_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not urls:
        print("Error: No URLs found in input file.", file=sys.stderr)
        return 1

    bundle = None
    if not args.heuristics_only:
        try:
            from app import load_model
            bundle = load_model()
        except ModuleNotFoundError as exc:
            print(f"Missing dependency ({exc.name}). Install requirements or use --heuristics-only.", file=sys.stderr)
            return 1
        if bundle is None:
            print("Error: Model not trained yet. Run 'python cli.py train' or pass --heuristics-only.", file=sys.stderr)
            return 1

    results = []
    summary = {"danger": 0, "warning": 0, "caution": 0, "safe": 0, "error": 0}

    for u in urls:
        try:
            data, status = _evaluate_url(u, heuristics_only=args.heuristics_only, bundle=bundle)
            if status == 200:
                results.append(data)
                lvl = data.get("threat_level", "caution")
                summary[lvl] = summary.get(lvl, 0) + 1
            else:
                results.append({"url": u, "error": data.get("error", "Failed")})
                summary["error"] += 1
        except Exception as exc:
            results.append({"url": u, "error": str(exc)})
            summary["error"] += 1

    payload = {"total": len(results), "summary": summary, "results": results}

    if args.output:
        out_path = Path(args.output)
        if out_path.suffix.lower() == ".csv":
            with out_path.open("w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["url", "hostname", "threat_level", "phishing_score", "error"])
                for r in results:
                    writer.writerow([
                        r.get("url", ""),
                        r.get("hostname", ""),
                        r.get("threat_level", ""),
                        r.get("phishing_score", ""),
                        r.get("error", ""),
                    ])
        else:
            out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        pal = _get_palette(args)
        print(pal.bold(f"PHISH-ZERO // BATCH AUDIT ({len(results)} URLs)"))
        print(
            "Summary: "
            + pal.red(f"danger={summary['danger']}") + "  "
            + pal.yellow(f"warning={summary['warning']}") + "  "
            + pal.blue(f"caution={summary['caution']}") + "  "
            + pal.green(f"safe={summary['safe']}") + "  "
            + pal.dim(f"error={summary['error']}")
        )
        print(pal.dim("-" * 78))
        for r in results:
            if "error" in r:
                print(f"{pal.red('[ERROR  ]')} {r['url']} -> {r['error']}")
            else:
                raw_lvl = r.get("threat_level", "unknown")
                lvl_tag = pal.level_color(raw_lvl, f"[{raw_lvl.upper().ljust(7)}]")
                score = pal.level_color(raw_lvl, f"{r.get('phishing_score', 0):5.1f}%")
                print(f"{lvl_tag} {score}  {r.get('url')}")

    if args.strict and (summary["danger"] > 0 or summary["warning"] > 0):
        return 2
    return 0


def cmd_train(_args):
    try:
        import train
    except ModuleNotFoundError as exc:
        print(f"Missing dependency ({exc.name}). Run: pip install -r requirements.txt", file=sys.stderr)
        return 1
    train.main()
    return 0


def cmd_health(_args):
    try:
        from app import load_model, MODEL_PATH
        bundle = load_model()
    except ModuleNotFoundError as exc:
        print(f"Missing dependency ({exc.name}). Run: pip install -r requirements.txt", file=sys.stderr)
        return 1

    if bundle is None:
        print(f"Status: model missing ({MODEL_PATH}). Run: python cli.py train")
        return 1
    print(f"Status: ready | Model: {bundle.get('model_name', 'unknown')} | Path: {MODEL_PATH}")
    return 0


def cmd_serve(args):
    try:
        from app import app
    except ModuleNotFoundError as exc:
        print(f"Missing dependency ({exc.name}). Run: pip install -r requirements.txt", file=sys.stderr)
        return 1
    app.run(debug=False, host=args.host, port=args.port)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="phish-zero",
        description="Offline URL phishing forensics CLI.",
    )
    color_group = parser.add_mutually_exclusive_group()
    color_group.add_argument("--color", action="store_true", help="Force ANSI colors in output")
    color_group.add_argument("--no-color", action="store_true", help="Disable ANSI colors in output")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Analyze a single URL")
    p_scan.add_argument("url", help="Target URL or domain to inspect")
    p_scan.add_argument("--json", action="store_true", help="Output full JSON report")
    p_scan.add_argument("--xai", action="store_true", help="Include XAI token attributions")
    p_scan.add_argument("--heuristics-only", action="store_true", help="Run without trained ML model")
    p_scan.add_argument("--strict", action="store_true", help="Exit with code 2 on warning/danger")
    p_scan.set_defaults(func=cmd_scan)

    p_batch = sub.add_parser("batch", help="Analyze a file of URLs (one per line)")
    p_batch.add_argument("file", help="Path to text file containing URLs")
    p_batch.add_argument("--json", action="store_true", help="Output full JSON report")
    p_batch.add_argument("--output", "-o", help="Write results to .json or .csv file")
    p_batch.add_argument("--heuristics-only", action="store_true", help="Run without trained ML model")
    p_batch.add_argument("--strict", action="store_true", help="Exit with code 2 if any warning/danger found")
    p_batch.set_defaults(func=cmd_batch)

    p_train = sub.add_parser("train", help="Train the ML model from data/urls.csv")
    p_train.set_defaults(func=cmd_train)

    p_health = sub.add_parser("health", help="Check trained model status")
    p_health.set_defaults(func=cmd_health)

    p_serve = sub.add_parser("serve", help="Start the local Flask web server")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=5000, help="Bind port (default: 5000)")
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
