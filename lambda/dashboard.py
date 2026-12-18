import hmac
import html
import os

import boto3

TOKEN = os.environ["DASHBOARD_TOKEN"]
table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])

COLORS = {"HIGH": "#c0392b", "MEDIUM": "#e67e22", "LOW": "#2980b9"}


def load_items():
    resp = table.scan()
    items = resp["Items"]
    while "LastEvaluatedKey" in resp:
        resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
        items += resp["Items"]
    return items


def lambda_handler(event, context):
    params = event.get("queryStringParameters") or {}
    if not hmac.compare_digest(params.get("token", ""), TOKEN):
        return {"statusCode": 403, "body": "Forbidden"}

    items = load_items()
    if not items:
        body = "<p>No scans yet. Run the scanner first.</p>"
    else:
        latest = max(i["scan_id"] for i in items)
        rows = sorted((i for i in items if i["scan_id"] == latest), key=lambda i: i["severity"])
        body = f"<p>Latest scan: <b>{html.escape(latest)}</b> &mdash; {len(rows)} finding(s)</p>"
        body += "<table><tr><th>Severity</th><th>Check</th><th>Resource</th><th>Detail</th></tr>"
        for r in rows:
            color = COLORS.get(r["severity"], "#555")
            body += (
                f"<tr><td style='color:{color};font-weight:bold'>{html.escape(r['severity'])}</td>"
                f"<td>{html.escape(r['check'])}</td><td>{html.escape(r['resource'])}</td>"
                f"<td>{html.escape(r['detail'])}</td></tr>"
            )
        body += "</table>"

    page = f"""<!doctype html><html><head><meta charset="utf-8"><title>AWS Watchdog</title>
<style>body{{font-family:sans-serif;margin:2rem}}table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left}}th{{background:#f4f4f4}}</style></head>
<body><h1>AWS Cost &amp; Security Watchdog</h1>{body}</body></html>"""
    return {"statusCode": 200, "headers": {"Content-Type": "text/html"}, "body": page}
