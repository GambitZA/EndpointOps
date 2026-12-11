"""Data-flow and architecture diagrams, drawn from the live configuration.

Generated rather than hand-drawn, on purpose. A checked-in diagram is wrong the
first time the architecture changes and nothing flags it; one built from the
config that is actually loaded cannot drift, and it shows *this* deployment --
whether mTLS is required, which TLS mode is in use, whether the proxy-cache tier
and Conform are enabled -- rather than a generic picture of the product.

Output is SVG, plus a self-contained HTML wrapper with print CSS so an operator
gets a PDF through Ctrl-P. Deliberately not a real PDF: the only PDF writer in
this codebase hand-assembles `%PDF-1.4` bytes and has text operators only -- no
lines, no rectangles, no images -- so vector output would mean hand-writing PDF
path operators. A reportlab/weasyprint dependency was rejected separately: the
server is stdlib-plus-four by design (see `Server/requirements.txt`).

Everything is inline. The Core is served under `default-src 'self'`, so an
external stylesheet or font in the HTML wrapper would simply not load.
"""
from __future__ import annotations

from html import escape
from typing import Any, Callable, Dict, List, Optional, Tuple

# Matches the Core's own palette so an exported diagram does not look like it
# came from somewhere else.
INK = "#e8e8ea"
MUTED = "#a1a1a6"
LINE = "#38383c"
SURFACE = "#232326"
BG = "#19191b"
ACCENT = "#3b82f6"
GOOD = "#10b981"
WARN = "#f59e0b"
OFF = "#6b7280"

FONT = ("Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,"
        "'Helvetica Neue',Arial,sans-serif")


def _text(x: int, y: int, body: str, *, size: int = 12, fill: str = INK,
          weight: int = 400, anchor: str = "middle") -> str:
    return (f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" '
            f'font-weight="{weight}" text-anchor="{anchor}" '
            f'font-family="{FONT}">{escape(body)}</text>')


def _box(x: int, y: int, w: int, h: int, title: str, lines: List[str], *,
         accent: str = ACCENT) -> str:
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" '
           f'fill="{SURFACE}" stroke="{LINE}"/>',
           f'<rect x="{x}" y="{y}" width="4" height="{h}" rx="2" fill="{accent}"/>',
           _text(x + w // 2, y + 22, title, size=13, weight=700)]
    for i, line in enumerate(lines):
        out.append(_text(x + w // 2, y + 42 + i * 15, line, size=11, fill=MUTED))
    return "".join(out)


def _arrow(x1: int, y1: int, x2: int, y2: int, label: str = "",
           *, dashed: bool = False, colour: str = LINE) -> str:
    dash = ' stroke-dasharray="5 4"' if dashed else ""
    out = [f'<path d="M{x1} {y1} L{x2} {y2}" stroke="{colour}" stroke-width="1.5" '
           f'fill="none" marker-end="url(#arrowhead)"{dash}/>']
    if label:
        mx, my = (x1 + x2) // 2, (y1 + y2) // 2
        pad = 4 + len(label) * 3
        out.append(f'<rect x="{mx - pad}" y="{my - 9}" width="{pad * 2}" height="16" '
                   f'rx="4" fill="{BG}"/>')
        out.append(_text(mx, my + 3, label, size=10, fill=MUTED))
    return "".join(out)


def _frame(width: int, height: int, title: str, subtitle: str, body: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" '
        f'aria-label="{escape(title)}">'
        f'<defs><marker id="arrowhead" viewBox="0 0 10 10" refX="9" refY="5" '
        f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        f'<path d="M0 0 L10 5 L0 10 z" fill="{LINE}"/></marker></defs>'
        f'<rect width="{width}" height="{height}" fill="{BG}"/>'
        + _text(32, 36, title, size=18, weight=700, anchor="start")
        + _text(32, 56, subtitle, size=11, fill=MUTED, anchor="start")
        + body
        + "</svg>"
    )


def _nested(config: Dict[str, Any], name: str) -> Dict[str, Any]:
    value = config.get(name)
    return value if isinstance(value, dict) else {}


def _truthy(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def deployment_facts(config: Dict[str, Any], counts: Optional[Dict[str, int]] = None
                     ) -> Dict[str, Any]:
    """The handful of live values both diagrams are drawn from."""
    counts = counts or {}
    deployment = _nested(config, "Deployment")
    agent_api = _nested(config, "AgentApi")
    web = _nested(config, "WebServer")
    conform = _nested(config, "Conform")
    proxy = _nested(config, "UpdateProxyCache")
    return {
        "mode": str(deployment.get("Mode") or "Enterprise"),
        "tls_mode": str(web.get("TlsMode") or "manual"),
        "agent_api": _truthy(agent_api.get("Enabled"), False),
        "mtls": _truthy(agent_api.get("RequireClientCertificate"), False),
        "conform": _truthy(conform.get("Enabled"), False),
        "proxy": _truthy(proxy.get("Enabled"), False),
        "endpoints": int(counts.get("Endpoints") or 0),
        "policies": int(counts.get("Policies") or 0),
    }


def _state(label: str, on: bool, off_label: str = "disabled") -> Tuple[str, str]:
    return (f"{label}: enabled" if on else f"{label}: {off_label}",
            GOOD if on else OFF)


def data_flow_svg(config: Dict[str, Any], counts: Optional[Dict[str, int]] = None) -> str:
    """What moves between the endpoint, the Core and the privileged tier."""
    f = deployment_facts(config, counts)
    tls_note = {"letsencrypt": "TLS: Let's Encrypt (CA-trusted)",
                "selfsigned": "TLS: self-signed, agent-pinned",
                "manual": "TLS: operator-supplied certificate"}.get(
                    f["tls_mode"], f"TLS: {f['tls_mode']}")
    auth = "AgentId + AgentSecret" + (" + client cert" if f["mtls"] else "")

    body = [
        _box(32, 92, 230, 118, "Endpoint agent",
             [f"{f['endpoints']} enrolled" if f["endpoints"] else "none enrolled yet",
              "pulls work, is never pushed to",
              "secret sealed at rest"]),
        _box(336, 92, 250, 118, "Core (unprivileged)",
             [tls_note, "verifies, never signs",
              "datastore encrypted (SQLCipher)"], accent=ACCENT),
        _box(660, 92, 230, 118, "Privileged broker",
             ["separate systemd unit, root",
              "HMAC-signed queue requests",
              "the only tier that can change OS state"], accent=WARN),
        _arrow(262, 128, 336, 128, "check-in"),
        _arrow(336, 176, 262, 176, "jobs + policy"),
        _arrow(586, 151, 660, 151, "queued request"),
        _text(449, 232, auth, size=10, fill=MUTED),
    ]

    y = 272
    body.append(_text(32, y, "What crosses the wire", size=13,
                      weight=700, anchor="start"))
    rows = [
        ("Endpoint to Core", "inventory, compliance, Conform results -- plaintext JSON inside TLS"),
        ("Core to endpoint",
         "signed policy + execution ticket, as opaque base64 of the exact signed bytes"
         if f["conform"] else
         "jobs and agent updates. Conform is disabled, so no policy or ticket is served"),
        ("Update path",
         "agent updates fetched via the LAN proxy / cache tier"
         if f["proxy"] else
         "agent updates fetched from the Core directly -- no proxy tier deployed"),
        ("Sealed on the endpoint", "BitLocker recovery passwords, RSA-4096 OAEP -- the Core stores only ciphertext"),
        ("Never on the wire", "no signing key of any kind ever reaches the server or an endpoint"),
    ]
    for i, (label, detail) in enumerate(rows):
        ry = y + 26 + i * 26
        body.append(_text(40, ry, label, size=11, weight=700, anchor="start"))
        body.append(_text(220, ry, detail, size=11, fill=MUTED, anchor="start"))

    subtitle = (f"{f['mode']} mode"
                + (" - Agent API enabled" if f["agent_api"] else " - Agent API disabled")
                + (" - mTLS required" if f["mtls"] else " - mTLS not required"))
    return _frame(940, 426, "EndpointOps - data flow", subtitle, "".join(body))


def architecture_svg(config: Dict[str, Any], counts: Optional[Dict[str, int]] = None) -> str:
    """Which components this deployment actually runs."""
    f = deployment_facts(config, counts)
    conform_label, conform_colour = _state("Conform", f["conform"])
    proxy_label, proxy_colour = _state("Proxy / cache tier", f["proxy"], "not deployed")

    body = [
        _text(32, 86, "Application host", size=12, weight=700, anchor="start"),
        _box(32, 100, 270, 96, "Core web app",
             ["unprivileged 'endpointops' account",
              "Core UI + Agent API over HTTPS"]),
        _box(330, 100, 250, 96, "Privileged helper",
             ["root, separate unit", "applies queued operations"], accent=WARN),
        _box(608, 100, 282, 96, "Queue signer",
             ["dedicated account, Unix socket",
              "web app never sees the key"], accent=WARN),

        _text(32, 232, "Managed endpoints", size=12, weight=700, anchor="start"),
        _box(32, 246, 270, 96, "Standard agent",
             ["Windows / Linux / macOS",
              f"{f['endpoints']} enrolled" if f["endpoints"] else "none enrolled yet"]),
        _box(330, 246, 250, 96, "Conform broker",
             [conform_label,
              "verifies policy + ticket itself"], accent=conform_colour),
        _box(608, 246, 282, 96, "Update proxy / cache",
             [proxy_label, "optional LAN tier"], accent=proxy_colour),

        _text(32, 378, "Separate trust domain", size=12, weight=700, anchor="start"),
        _box(32, 392, 270, 96, "Licensing Authority",
             ["vendor-operated, its own repo",
              "signs entitlements and tickets"], accent=GOOD),
        _box(330, 392, 560, 96, "Release workstation",
             ["every private signing key lives here and nowhere else",
              "the server only ever verifies"], accent=GOOD),

        _arrow(167, 196, 167, 246, dashed=True),
        _arrow(455, 196, 455, 246, dashed=True),
        # Placed to the right of the section heading so it does not overlap it.
        _arrow(272, 392, 272, 342, "tickets", dashed=True),
    ]

    subtitle = (f"{f['mode']} mode - TLS: {f['tls_mode']}"
                + (" - client certificates required" if f["mtls"] else " - no client certificates")
                + (f" - {f['policies']} Conform policies" if f["policies"] else ""))
    return _frame(940, 520, "EndpointOps - architecture", subtitle, "".join(body))


DIAGRAMS: Dict[str, Tuple[str, Callable[..., str]]] = {
    "dataflow": ("Data flow", data_flow_svg),
    "architecture": ("Architecture", architecture_svg),
}


def render(kind: str, config: Dict[str, Any],
           counts: Optional[Dict[str, int]] = None) -> str:
    entry = DIAGRAMS.get(kind)
    if not entry:
        raise ValueError(f"Unknown diagram '{kind}'. Valid: {', '.join(sorted(DIAGRAMS))}")
    return entry[1](config, counts)


def render_html(kind: str, config: Dict[str, Any], version: str = "",
                counts: Optional[Dict[str, int]] = None) -> str:
    """Self-contained print-ready page. Ctrl-P gives the operator a PDF.

    Everything inline -- no external stylesheet, font or image -- because the
    Core serves this under `default-src 'self'`.
    """
    title, _ = DIAGRAMS.get(kind, ("Diagram", None))
    svg = render(kind, config, counts)
    stamp = f"EndpointOps {version}".strip()
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>EndpointOps - {escape(title)}</title><style>"
        f"body{{margin:0;background:{BG};color:{INK};font-family:{FONT}}}"
        "main{max-width:1000px;margin:0 auto;padding:24px}"
        "svg{width:100%;height:auto;display:block}"
        f"p.note{{color:{MUTED};font-size:12px;line-height:1.5}}"
        "@media print{"
        "  body{background:#fff;color:#000}"
        "  main{max-width:none;padding:0}"
        "  @page{size:A4 landscape;margin:12mm}"
        "}"
        "</style></head><body><main>"
        f"{svg}"
        f"<p class=\"note\">Generated from this server's live configuration on "
        f"{escape(stamp)}. It reflects what this deployment is actually running, "
        f"not a generic picture of the product. Print to PDF with Ctrl-P.</p>"
        "</main></body></html>"
    )
