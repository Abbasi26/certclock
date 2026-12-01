"""Optional webhook notification. Nothing is sent unless ``send`` is called."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from certclock import __version__
from certclock.dates import format_datetime
from certclock.models import Report, ReportCert
from certclock.notify_state import NotificationChange

_FORMATS = ("generic", "slack", "teams")


def certificates_in_window(report: Report) -> list[ReportCert]:
    return [
        cert
        for cert in report.certificates
        if cert.days_remaining <= report.notify_within_days
    ]


def generic_payload(
    report: Report, *, changes: list[NotificationChange] | None = None
) -> dict:
    chosen = certificates_in_window(report)
    counts = report.summary()
    payload = {
        "tool": "certclock",
        "version": __version__,
        "generated_at": format_datetime(report.generated_at),
        "notify_within_days": report.notify_within_days,
        "summary": counts,
        "gaps": [
            {"source": gap.source, "detail": gap.detail, "message": gap.message}
            for gap in report.gaps
        ],
        "certificates": [
            {
                "fingerprint": cert.fingerprint,
                "common_name": cert.subject_cn,
                "not_after": format_datetime(cert.not_after),
                "days_remaining": cert.days_remaining,
                "bucket": cert.bucket,
                "owner": cert.owner,
                "service": cert.service,
                "dependency_note": cert.dependency_note,
                "problems": [problem.message for problem in cert.problems],
            }
            for cert in chosen
        ],
    }
    if changes is not None:
        payload["changes"] = [change.to_dict() for change in changes]
    return payload


def slack_payload(
    report: Report, *, changes: list[NotificationChange] | None = None
) -> dict:
    return {"text": _text(report, changes=changes)}


def teams_payload(
    report: Report, *, changes: list[NotificationChange] | None = None
) -> dict:
    counts = report.summary()
    urgent = len(certificates_in_window(report))
    color = "9d2c2c" if counts["expired"] or urgent else "0f6e6b"
    return {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "themeColor": color,
        "summary": "CertClock certificate expiries",
        "title": f"CertClock: {urgent} certificate(s) inside {report.notify_within_days} days",
        "text": _text(report, changes=changes),
    }


def preview_document(
    report: Report, *, changes: list[NotificationChange] | None = None
) -> dict:
    return {
        "sent": False,
        "note": "Preview only. CertClock does not send a webhook unless you pass --send.",
        "generic": generic_payload(report, changes=changes),
        "slack": slack_payload(report, changes=changes),
        "teams": teams_payload(report, changes=changes),
    }


def payload_for(
    report: Report, fmt: str, *, changes: list[NotificationChange] | None = None
) -> dict:
    if fmt not in _FORMATS:
        raise ValueError(f"webhook format must be one of: {', '.join(_FORMATS)}")
    if fmt == "slack":
        return slack_payload(report, changes=changes)
    if fmt == "teams":
        return teams_payload(report, changes=changes)
    return generic_payload(report, changes=changes)


def send_webhook(url: str, payload: dict, timeout: float = 15.0) -> int:
    """POST JSON. Returns the HTTP status. Refuses non-HTTP URLs."""

    if not url.lower().startswith(("https://", "http://")):
        raise ValueError("webhook URL must start with http:// or https://")
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"CertClock/{__version__}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read()
            return int(response.status)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"webhook returned HTTP {exc.code}: {detail}") from exc


def _text(
    report: Report, *, changes: list[NotificationChange] | None = None
) -> str:
    chosen = certificates_in_window(report)
    counts = report.summary()
    lines = [
        f"CertClock {__version__}: {counts['expired']} expired, "
        f"{len(chosen)} inside {report.notify_within_days} days "
        f"({counts['total']} in inventory)."
    ]
    for cert in chosen[:20]:
        owner = cert.owner or "unassigned"
        if cert.days_remaining < 0:
            when = f"expired {abs(cert.days_remaining)} days ago"
        elif cert.days_remaining == 0:
            when = "expires in less than 1 day"
        else:
            when = f"expires in {cert.days_remaining} days"
        lines.append(f"- {cert.subject_cn} {when} ({owner})")
    remaining = len(chosen) - 20
    if remaining > 0:
        lines.append(f"- … and {remaining} more")
    if report.gaps:
        lines.append(f"{len(report.gaps)} source(s) could not be read.")
    if changes is not None:
        lines.append("Changes:")
        lines.extend(
            f"- {change.fingerprint}: {change.previous or 'new'} → {change.current}"
            for change in changes
        )
    return "\n".join(lines)
