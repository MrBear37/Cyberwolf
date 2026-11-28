import json
import html
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from cyberwolf.core.unified_analysis import run_unified_analysis
from cyberwolf.core.html_report import generate_html_report
from cyberwolf.core.risk_comparison import compare_reports


HOST = "127.0.0.1"
PORT = 8765
REPORT_DIR = Path("reports")


def esc(value):
    return html.escape(str(value if value is not None else "Unknown"))


def get_history():
    REPORT_DIR.mkdir(exist_ok=True)

    files = sorted(
        REPORT_DIR.glob("unified_*.json"),
        key=lambda item: item.stat().st_mtime,
        reverse=True
    )

    history = []

    for filename in files:
        try:
            with filename.open("r", encoding="utf-8") as file:
                report = json.load(file)

            if report.get("report_type") != "Unified Security Analysis":
                continue

            target = report.get("target", {})
            analysis = report.get("analysis", {})
            risk = analysis.get("risk_assessment", {})

            history.append({
                "filename": filename.name,
                "domain": target.get("domain", "Unknown"),
                "date": report.get("created_at", "Unknown"),
                "score": risk.get("score", 0),
                "level": risk.get("level", "UNKNOWN"),
                "findings": risk.get("finding_count", 0),
                "report": report
            })

        except (OSError, json.JSONDecodeError):
            continue

    return history


def dashboard_page(message=""):
    history = get_history()
    latest = history[0] if history else None

    target = latest["domain"] if latest else "No analysis yet"
    score = latest["score"] if latest else "—"
    level = latest["level"] if latest else "No analysis"
    findings = latest["findings"] if latest else "—"

    notice = ""
    if message:
        notice = f'<div class="notice">{esc(message)}</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cyberwolf Dashboard</title>
<style>
:root {{
    --bg:#080e1b;--panel:#111b2e;--panel2:#18253b;
    --text:#edf4ff;--muted:#9aaac2;--cyan:#32d5e8;
    --border:#293b55;
}}
* {{box-sizing:border-box}}
body {{margin:0;padding:18px;background:var(--bg);color:var(--text);font-family:Arial,sans-serif}}
.container {{max-width:950px;margin:auto}}
header {{padding:25px;border:1px solid var(--border);border-radius:17px;background:linear-gradient(130deg,#142c49,#10192b);margin-bottom:20px}}
.brand {{color:var(--cyan);letter-spacing:4px;font-weight:bold}}
h1 {{margin:9px 0;font-size:30px}}
h2 {{font-size:19px;margin-top:0}}
.muted,.subtitle {{color:var(--muted)}}
.panel {{background:var(--panel);border:1px solid var(--border);border-radius:15px;padding:20px;margin-bottom:18px}}
input {{display:block;width:100%;padding:15px;margin:12px 0;background:#0b1425;color:white;border:1px solid var(--border);border-radius:9px;font-size:16px}}
button,.link-button {{display:inline-block;border:0;border-radius:9px;padding:13px 18px;background:var(--cyan);color:#06121b;font-weight:bold;text-decoration:none;font-size:14px;cursor:pointer}}
.secondary {{background:var(--panel2);color:var(--cyan);border:1px solid var(--border)}}
nav {{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}}
.grid {{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}}
.metric {{background:var(--panel2);padding:16px;border-radius:10px;overflow-wrap:anywhere}}
.metric strong {{display:block;font-size:24px;margin-top:8px}}
.score {{color:var(--cyan)}}
.notice {{background:#173a35;border:1px solid #276c5b;padding:13px;border-radius:9px;margin-bottom:18px}}
.warning {{color:#ffd27a;font-size:13px;margin-top:12px}}
footer {{text-align:center;color:var(--muted);font-size:12px;padding:20px}}
@media(max-width:650px) {{body {{padding:11px}}.grid {{grid-template-columns:1fr}}h1 {{font-size:25px}}.panel {{padding:15px}}}}
</style>
</head>
<body>
<div class="container">
<header>
    <div class="brand">CYBERWOLF</div>
    <h1>Security Dashboard</h1>
    <p class="subtitle">Cybersecurity Analysis Platform · Version 1.1.0</p>
    <nav>
        <a class="link-button secondary" href="/">Dashboard</a>
        <a class="link-button secondary" href="/history">Scan History</a>
        <a class="link-button secondary" href="/compare">Risk Comparison</a>
    </nav>
</header>
{notice}
<section class="panel">
    <h2>Start Security Analysis</h2>
    <form method="POST" action="/analyze">
        <label for="target">Authorized target domain</label>
        <input id="target" name="target" type="text" placeholder="example.com" maxlength="253" required>
        <button type="submit">Start Unified Analysis</button>
    </form>
    <p class="warning">Only analyze systems you own or have explicit permission to test.</p>
</section>
<section class="panel">
    <h2>Latest Analysis</h2>
    <div class="grid">
        <div class="metric"><span class="muted">Target</span><strong>{esc(target)}</strong></div>
        <div class="metric"><span class="muted">Risk Score</span><strong class="score">{esc(score)}/100</strong></div>
        <div class="metric"><span class="muted">Risk Level</span><strong>{esc(level)}</strong></div>
    </div>
    <p class="muted">Findings: {esc(findings)}</p>
    <a class="link-button secondary" href="/report">Open Latest HTML Report</a>
</section>
<footer>CYBERWOLF · Local Dashboard</footer>
</div>
</body>
</html>
"""


def history_page():
    history = get_history()
    rows = []

    for item in history:
        level = str(item["level"]).upper()
        if level not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            level = "INFO"

        rows.append(f"""
        <tr>
            <td>{esc(item["domain"])}</td>
            <td>{esc(item["date"])}</td>
            <td>{esc(item["score"])}/100</td>
            <td><span class="badge {level.lower()}">{level}</span></td>
            <td>{esc(item["findings"])}</td>
            <td><a href="/history/report?name={esc(item["filename"])}">View report</a></td>
        </tr>
        """)

    content = (
        '<p class="muted">No previous scans found.</p>'
        if not rows else
        f"""
        <div style="overflow-x:auto">
        <table>
            <thead><tr><th>Target</th><th>Date</th><th>Score</th><th>Level</th><th>Findings</th><th>Report</th></tr></thead>
            <tbody>{"".join(rows)}</tbody>
        </table>
        </div>
        """
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cyberwolf Scan History</title>
<style>
body {{margin:0;padding:18px;background:#080e1b;color:#edf4ff;font-family:Arial,sans-serif}}
.container {{max-width:1000px;margin:auto}}
.panel {{background:#111b2e;border:1px solid #293b55;border-radius:15px;padding:20px}}
a {{color:#32d5e8}}
.muted {{color:#9aaac2}}
table {{width:100%;border-collapse:collapse}}
th,td {{text-align:left;padding:12px 8px;border-bottom:1px solid #293b55;overflow-wrap:anywhere}}
th {{color:#9aaac2;font-size:12px}}
td {{font-size:13px}}
.badge {{display:inline-block;padding:4px 9px;border-radius:20px;font-size:11px;font-weight:bold}}
.info {{background:#263a55;color:#b7d5ff}}
.low {{background:#174c3c;color:#8ef0c0}}
.medium {{background:#5a4318;color:#ffd27a}}
.high,.critical {{background:#632d27;color:#ffaaa0}}
@media(max-width:650px) {{body {{padding:10px}}.panel {{padding:12px}}}}
</style>
</head>
<body>
<div class="container">
<h1>CYBERWOLF / Scan History</h1>
<p class="muted">Saved unified security analyses</p>
<p><a href="/">← Dashboard</a> | <a href="/compare">Risk Comparison</a></p>
<section class="panel">{content}</section>
</div>
</body>
</html>
"""


def compare_page(domain=""):
    history = get_history()

    grouped = {}
    for item in history:
        key = str(item["domain"]).lower().rstrip(".")
        grouped.setdefault(key, []).append(item)

    if domain:
        domain = domain.lower().strip().rstrip(".")

    options = []
    for key, items in grouped.items():
        if len(items) >= 2:
            selected = "selected" if key == domain else ""
            options.append(
                f'<option value="{esc(key)}" {selected}>{esc(key)} ({len(items)} scans)</option>'
            )

    if not options:
        body = """
        <p class="muted">
            At least two saved scans of the same domain are required.
            Run another unified analysis to enable comparison.
        </p>
        """
    else:
        body = f"""
        <form method="GET" action="/compare">
            <label for="domain">Choose a domain with at least two scans</label>
            <select id="domain" name="domain">
                {"".join(options)}
            </select>
            <button type="submit">Compare Latest Scans</button>
        </form>
        """

        if domain in grouped and len(grouped[domain]) >= 2:
            items = grouped[domain]
            previous = items[1]["report"]
            current = items[0]["report"]

            try:
                result = compare_reports(previous, current)
                old = result["previous_scan"]
                new = result["current_scan"]
                trend = result["trend"]
                delta = result["score_change"]

                trend_text = {
                    "IMPROVED": "Risk score improved",
                    "WORSENED": "Risk score increased",
                    "UNCHANGED": "Risk score unchanged"
                }.get(trend, trend)

                def finding_list(items, empty_text):
                    if not items:
                        return f'<p class="muted">{empty_text}</p>'

                    output = []
                    for finding in items:
                        output.append(
                            "<li><strong>" + esc(finding.get("title")) +
                            "</strong><br><span class='muted'>" +
                            esc(finding.get("category")) +
                            " · " + esc(finding.get("severity")) +
                            "</span></li>"
                        )
                    return "<ul>" + "".join(output) + "</ul>"

                body += f"""
                <section class="result">
                    <h2>{esc(result["domain"])}</h2>
                    <p class="trend">{esc(trend_text)}</p>
                    <div class="grid">
                        <div class="metric">
                            <span>Previous score</span>
                            <strong>{old["score"]}/100</strong>
                            <small>{esc(old["level"])}</small>
                        </div>
                        <div class="metric">
                            <span>Current score</span>
                            <strong>{new["score"]}/100</strong>
                            <small>{esc(new["level"])}</small>
                        </div>
                        <div class="metric">
                            <span>Score change</span>
                            <strong>{delta:+d}</strong>
                            <small>Current minus previous</small>
                        </div>
                    </div>
                    <p class="muted">Previous scan: {esc(old["date"])}</p>
                    <p class="muted">Current scan: {esc(new["date"])}</p>
                    <h3>Resolved findings ({result["summary"]["resolved_count"]})</h3>
                    {finding_list(result["resolved_findings"], "No findings disappeared.")}
                    <h3>New findings ({result["summary"]["new_count"]})</h3>
                    {finding_list(result["new_findings"], "No new findings detected.")}
                    <h3>Ongoing findings ({result["summary"]["ongoing_count"]})</h3>
                    {finding_list(result["ongoing_findings"], "No ongoing findings.")}
                    <p class="muted">{esc(result["method"])}</p>
                </section>
                """
            except (ValueError, TypeError, KeyError) as error:
                body += f'<p class="error">Comparison error: {esc(error)}</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cyberwolf Risk Comparison</title>
<style>
body {{margin:0;padding:18px;background:#080e1b;color:#edf4ff;font-family:Arial,sans-serif}}
.container {{max-width:950px;margin:auto}}
.panel,.result {{background:#111b2e;border:1px solid #293b55;border-radius:15px;padding:20px;margin:16px 0}}
a {{color:#32d5e8}}
.muted,small {{color:#9aaac2}}
select {{width:100%;padding:14px;margin:12px 0;background:#0b1425;color:white;border:1px solid #293b55;border-radius:9px;font-size:16px}}
button {{padding:13px 18px;border:0;border-radius:9px;background:#32d5e8;color:#06121b;font-weight:bold}}
.grid {{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}}
.metric {{background:#18253b;padding:16px;border-radius:10px;overflow-wrap:anywhere}}
.metric strong {{display:block;font-size:25px;margin:8px 0}}
.trend {{color:#32d5e8;font-weight:bold}}
li {{margin:12px 0;overflow-wrap:anywhere}}
.error {{color:#ffaaa0}}
@media(max-width:650px) {{body {{padding:10px}}.grid {{grid-template-columns:1fr}}.panel,.result {{padding:14px}}}}
</style>
</head>
<body>
<div class="container">
<h1>CYBERWOLF / Risk Comparison</h1>
<p><a href="/">Dashboard</a> | <a href="/history">Scan History</a></p>
<section class="panel">
<h2>Compare scans</h2>
{body}
</section>
</div>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):

    def send_html(self, content, status=200):
        data = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/":
            self.send_html(dashboard_page())
            return

        if path == "/history":
            self.send_html(history_page())
            return

        if path == "/compare":
            domain = params.get("domain", [""])[0]
            self.send_html(compare_page(domain))
            return

        if path == "/report":
            report_file = REPORT_DIR / "cyberwolf_report.html"

            if not report_file.is_file():
                self.send_html("No HTML report available.", 404)
                return

            try:
                self.send_html(report_file.read_text(encoding="utf-8"))
            except OSError:
                self.send_html("Could not read report.", 500)
            return

        if path == "/history/report":
            name = params.get("name", [""])[0]

            if (
                Path(name).name != name
                or not name.startswith("unified_")
                or not name.endswith(".json")
            ):
                self.send_html("Invalid report name.", 400)
                return

            source = REPORT_DIR / name

            if not source.is_file():
                self.send_html("Report not found.", 404)
                return

            try:
                with source.open("r", encoding="utf-8") as file:
                    report = json.load(file)

                if report.get("report_type") != "Unified Security Analysis":
                    self.send_html("Unsupported report.", 400)
                    return

                output = generate_html_report(report)

                if output is None:
                    self.send_html("Could not generate HTML report.", 500)
                    return

                self.send_html(output.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self.send_html("Could not load report.", 500)
            return

        self.send_html("Page not found.", 404)

    def do_POST(self):
        if urlparse(self.path).path != "/analyze":
            self.send_html("Page not found.", 404)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))

            if length <= 0 or length > 4096:
                self.send_html(dashboard_page("Invalid request size."), 400)
                return

            body = self.rfile.read(length).decode("utf-8")
            form = parse_qs(body)
            target = form.get("target", [""])[0].strip()

            if not target or len(target) > 253:
                self.send_html(dashboard_page("Please enter a valid target."), 400)
                return

            print(f"\n[+] Dashboard analysis requested: {target}")

            report = run_unified_analysis(target)

            if not isinstance(report, dict):
                self.send_html(dashboard_page("Analysis could not be completed."), 400)
                return

            output = generate_html_report(report)

            if output is None:
                self.send_html(dashboard_page("HTML report generation failed."), 500)
                return

            self.send_html(dashboard_page("Analysis completed successfully."))

        except Exception as error:
            print(f"[!] Dashboard error: {error}")
            self.send_html(dashboard_page("An internal error occurred."), 500)

    def log_message(self, format_string, *args):
        print("[Dashboard]", format_string % args)


def main():
    REPORT_DIR.mkdir(exist_ok=True)
    server = ThreadingHTTPServer((HOST, PORT), DashboardHandler)

    print("\n" + "=" * 48)
    print("CYBERWOLF WEB DASHBOARD 1.1.0")
    print("=" * 48)
    print(f"[+] Local address: http://{HOST}:{PORT}")
    print("[+] Scan History: http://127.0.0.1:8765/history")
    print("[+] Risk Comparison: http://127.0.0.1:8765/compare")
    print("[+] Press CTRL+C to stop.")
    print("=" * 48)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Dashboard shutting down...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
