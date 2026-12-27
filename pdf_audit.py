#!/usr/bin/env python3
"""pdf-redaction-audit-cli — Zero-dependency local forensic PDF metadata, revision & redaction-leak auditor.

Inspects raw PDF bytes locally (0 network calls) to detect:
  1. Unstripped /Info dictionary keys (/Author, /Creator, /Producer, /Title, /CreationDate, /ModDate)
  2. Embedded XMP /Metadata XML streams and /PieceInfo application dictionaries
  3. Multiple %%EOF markers indicating incremental-save revision history leaks
  4. Active / interactive objects (/JavaScript, /AcroForm, /Annots, /EmbeddedFiles)
  5. Extractable text streams, fake black-box vector overlay redactions, and exposed PII tokens

Exit codes:
  0 — Clean (no privacy or redaction risks detected)
  1 — Privacy / redaction leak risk detected
  2 — File read or invalid PDF error

Companion browser pixel-burn redactor & AI prompt sanitizer: https://scrubpdfapp.com
License: MIT — LocalFirst Labs
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import sys
import zlib
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

INFO_KEYS = (
    "Author",
    "Creator",
    "Producer",
    "Title",
    "Subject",
    "Keywords",
    "CreationDate",
    "ModDate",
)

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b"),
    "us_ssn": re.compile(r"\b(?!000|666|9\d\d)\d{3}-\d{2}-(?!0000)\d{4}\b"),
    "us_ein": re.compile(r"\b\d{2}-\d{7}\b"),
    "phone": re.compile(r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)"),
    "indian_pan": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
}

STREAM_RE = re.compile(rb"<<(.*?)>>\s*stream(?:\r\n|\n)(.*?)(?:\r\n|\n)?endstream", re.S)
BT_ET_RE = re.compile(r"BT\b(.*?)ET\b", re.S)
RECT_OVERLAY_RE = re.compile(
    r"(?:0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+rg|0(?:\.0+)?\s+g)\b.*?\b-?\d+(?:\.\d+)?\s+-?\d+(?:\.\d+)?\s+\d+(?:\.\d+)?\s+\d+(?:\.\d+)?\s+re\s+(?:f\*?|F|B\*?)\b",
    re.S,
)


@dataclasses.dataclass
class Finding:
    severity: str  # HIGH | MEDIUM | INFO
    code: str
    message: str
    details: dict[str, Any] = dataclasses.field(default_factory=dict)


def _decode_pdf_string(raw_val: bytes) -> str:
    raw_val = raw_val.strip()
    if raw_val.startswith(b"(") and raw_val.endswith(b")"):
        inner = raw_val[1:-1]
        # Basic unescaping for standard PDF literal strings
        inner = (
            inner.replace(b"\\(", b"(")
            .replace(b"\\)", b")")
            .replace(b"\\n", b"\n")
            .replace(b"\\r", b"\r")
            .replace(b"\\\\", b"\\")
        )
        if inner.startswith(b"\xfe\xff"):
            return inner[2:].decode("utf-16-be", errors="replace").strip()
        return inner.decode("latin-1", errors="replace").strip()
    if raw_val.startswith(b"<") and raw_val.endswith(b">"):
        hex_bytes = re.sub(rb"\s+", b"", raw_val[1:-1])
        try:
            b = bytes.fromhex(hex_bytes.decode("ascii"))
            if b.startswith(b"\xfe\xff"):
                return b[2:].decode("utf-16-be", errors="replace").strip()
            return b.decode("latin-1", errors="replace").strip()
        except ValueError:
            return ""
    return ""


def _extract_info_metadata(data: bytes) -> dict[str, str]:
    found: dict[str, str] = {}
    for key in INFO_KEYS:
        pat = re.compile(
            rb"/" + key.encode("ascii") + rb"\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]+>)"
        )
        for m in pat.finditer(data):
            val = _decode_pdf_string(m.group(1))
            if val:
                found[key] = val
    return found


def _iter_decoded_streams(data: bytes) -> list[tuple[bytes, bytes]]:
    streams: list[tuple[bytes, bytes]] = []
    for m in STREAM_RE.finditer(data):
        dict_bytes, body = m.group(1), m.group(2)
        if b"/FlateDecode" in dict_bytes:
            for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    decoded = zlib.decompress(body.strip(b"\r\n"), wbits)
                    streams.append((dict_bytes, decoded))
                    break
                except zlib.error:
                    continue
        else:
            streams.append((dict_bytes, body))
    return streams


def _extract_text_from_content(stream_text: str) -> str:
    chunks: list[str] = []
    for bt_match in BT_ET_RE.finditer(stream_text):
        block = bt_match.group(1)
        # Literal strings inside Tj / ' / " or TJ arrays
        for lit in re.finditer(r"\((?:\\.|[^\\)])*\)", block):
            val = _decode_pdf_string(lit.group(0).encode("latin-1", errors="ignore"))
            if val:
                chunks.append(val)
        chunks.append(" ")
    return "".join(chunks).strip()


def _mask_token(val: str) -> str:
    if len(val) <= 4:
        return "***"
    return val[:2] + ("*" * min(8, len(val) - 4)) + val[-2:]


def audit_pdf_bytes(data: bytes, filename: str = "document.pdf", show_matches: bool = False) -> dict[str, Any]:
    if not data.startswith(b"%PDF-"):
        idx = data.find(b"%PDF-")
        if idx == -1 or idx > 1024:
            raise ValueError(f"{filename}: Not a valid PDF header (%PDF- missing)")
        data = data[idx:]

    ver_m = re.match(rb"%PDF-(\d+\.\d+)", data)
    pdf_version = ver_m.group(1).decode("ascii") if ver_m else "unknown"

    findings: list[Finding] = []

    # 1. Info dictionary metadata
    info_meta = _extract_info_metadata(data)
    if info_meta:
        findings.append(
            Finding(
                severity="MEDIUM",
                code="INFO_METADATA_PRESENT",
                message=f"Found {len(info_meta)} /Info dictionary metadata field(s): {', '.join(sorted(info_meta))}",
                details={"fields": info_meta},
            )
        )

    # 2. Decode streams for XMP, text layers, and vector overlays
    decoded_streams = _iter_decoded_streams(data)
    has_xmp = b"<x:xmpmeta" in data or b"<?xpacket" in data or bool(re.search(rb"/Type\s*/Metadata\b", data))
    has_piece_info = bool(re.search(rb"/PieceInfo\b", data))

    extracted_texts: list[str] = []
    vector_black_rect_detected = False

    for dict_bytes, sbytes in decoded_streams:
        if b"<x:xmpmeta" in sbytes or b"<?xpacket" in sbytes:
            has_xmp = True
        if b"/Subtype" in dict_bytes and b"/Image" in dict_bytes:
            continue
        stext = sbytes.decode("latin-1", errors="ignore")
        if "BT" in stext and "ET" in stext:
            t = _extract_text_from_content(stext)
            if t:
                extracted_texts.append(t)
        if RECT_OVERLAY_RE.search(stext):
            vector_black_rect_detected = True

    if has_xmp or has_piece_info:
        findings.append(
            Finding(
                severity="MEDIUM",
                code="XMP_OR_PIECEINFO_METADATA",
                message="Unstripped XMP /Metadata XML stream or application /PieceInfo dictionary detected.",
                details={"xmp": has_xmp, "piece_info": has_piece_info},
            )
        )

    # 3. Incremental-save %%EOF revision count
    eof_count = len(re.findall(rb"%%EOF", data))
    if eof_count > 1:
        findings.append(
            Finding(
                severity="HIGH",
                code="INCREMENTAL_SAVE_HISTORY",
                message=(
                    f"Detected {eof_count} %%EOF markers (incremental save revisions). "
                    "Prior revisions can retain deleted text or pre-redacted objects."
                ),
                details={"eof_count": eof_count},
            )
        )

    # 4. Interactive / active elements
    has_js = bool(re.search(rb"/(?:JavaScript|JS)\b", data))
    has_acroform = bool(re.search(rb"/AcroForm\b", data))
    annot_count = len(re.findall(rb"/Subtype\s*/(?:Square|Redact|Highlight|FreeText|Text|Ink|Widget)\b", data))
    has_square_or_unapplied_redact = bool(re.search(rb"/Subtype\s*/(?:Square|Redact)\b", data))
    has_embedded = bool(re.search(rb"/(?:EmbeddedFiles|Filespec)\b", data))

    if has_js:
        findings.append(
            Finding(
                severity="HIGH",
                code="EMBEDDED_JAVASCRIPT",
                message="Embedded /JavaScript action detected inside PDF.",
            )
        )
    if has_embedded:
        findings.append(
            Finding(
                severity="HIGH",
                code="EMBEDDED_ATTACHMENT",
                message="Embedded file attachment (/EmbeddedFiles or /Filespec) detected.",
            )
        )
    if has_acroform or annot_count > 0:
        findings.append(
            Finding(
                severity="MEDIUM",
                code="ANNOTATIONS_OR_FORMS",
                message=f"Interactive annotations or form fields detected (annotations={annot_count}, acroform={has_acroform}).",
                details={"annotations": annot_count, "acroform": has_acroform},
            )
        )

    # 5. Fake overlay redaction + extractable PII check
    full_text = "\n".join(extracted_texts).strip()
    extractable_char_count = len(full_text)

    if extractable_char_count > 0 and (vector_black_rect_detected or has_square_or_unapplied_redact):
        findings.append(
            Finding(
                severity="HIGH",
                code="FAKE_OVERLAY_REDACTION_RISK",
                message=(
                    "Black vector rectangle or /Square annotation detected alongside an intact selectable text stream. "
                    "Overlay boxes do NOT delete underlying characters — flatten via 2.0x pixel-burn before sharing."
                ),
                details={
                    "extractable_chars": extractable_char_count,
                    "vector_black_rect": vector_black_rect_detected,
                    "square_or_redact_annot": has_square_or_unapplied_redact,
                },
            )
        )

    pii_summary: dict[str, list[str]] = {}
    if full_text:
        for label, pat in PII_PATTERNS.items():
            matches = pat.findall(full_text)
            if matches:
                unique = list(dict.fromkeys(matches))
                pii_summary[label] = unique if show_matches else [_mask_token(m) for m in unique]

    if pii_summary:
        total_pii = sum(len(v) for v in pii_summary.values())
        findings.append(
            Finding(
                severity="HIGH",
                code="EXTRACTABLE_PII_DETECTED",
                message=f"Detected {total_pii} extractable PII token(s) across categories: {', '.join(sorted(pii_summary))}.",
                details={"pii": pii_summary},
            )
        )

    risk_findings = [f for f in findings if f.severity in ("HIGH", "MEDIUM")]
    is_clean = len(risk_findings) == 0

    return {
        "file": filename,
        "size_bytes": len(data),
        "pdf_version": pdf_version,
        "clean": is_clean,
        "eof_revisions": eof_count,
        "extractable_text_chars": extractable_char_count,
        "info_metadata": info_meta,
        "has_xmp_metadata": has_xmp,
        "pii_detected": pii_summary,
        "findings": [dataclasses.asdict(f) for f in findings],
        "remediation_url": "https://scrubpdfapp.com",
    }


def audit_pdf_file(path: str | Path, show_matches: bool = False) -> dict[str, Any]:
    p = Path(path)
    data = p.read_bytes()
    return audit_pdf_bytes(data, filename=p.name, show_matches=show_matches)


def _format_human_report(rep: dict[str, Any]) -> str:
    status = "PASS (CLEAN)" if rep["clean"] else "RISK DETECTED"
    lines = [
        f"=== PDF Redaction & Metadata Audit: {rep['file']} ===",
        f"Status             : {status}",
        f"PDF Version / Size : %PDF-{rep['pdf_version']} ({rep['size_bytes']:,} bytes)",
        f"%%EOF Revisions    : {rep['eof_revisions']}",
        f"Extractable Text   : {rep['extractable_text_chars']:,} chars",
    ]
    if not rep["findings"]:
        lines.append("Findings           : 0 leaks detected (single-revision, metadata-free, 0 PII tokens).")
    else:
        lines.append(f"Findings ({len(rep['findings'])})       :")
        for f in rep["findings"]:
            lines.append(f"  [{f['severity']}] {f['code']}: {f['message']}")
        lines.append(
            "Remediation        : Pixel-burn redact at 2.0x Retina & strip /Info + XMP + %%EOF history locally in browser RAM at https://scrubpdfapp.com"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pdf-redaction-audit",
        description="Inspect local PDFs for hidden /Info & XMP metadata, %%EOF revision history, fake black-box overlays, and exposed PII.",
    )
    ap.add_argument("paths", nargs="+", help="PDF file(s) or directory paths to scan")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON report")
    ap.add_argument("--show-matches", action="store_true", help="Show unmasked PII tokens in output")
    ap.add_argument("--strict-text", action="store_true", help="Also fail if any selectable text layer remains")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    targets: list[Path] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_dir():
            targets.extend(sorted(p.rglob("*.pdf")))
        else:
            targets.append(p)

    if not targets:
        print("ERROR: No PDF files found.", file=sys.stderr)
        return 2

    reports: list[dict[str, Any]] = []
    any_risk = False

    for t in targets:
        try:
            rep = audit_pdf_file(t, show_matches=args.show_matches)
            if args.strict_text and rep["extractable_text_chars"] > 0:
                rep["clean"] = False
                rep["findings"].append(
                    {
                        "severity": "MEDIUM",
                        "code": "SELECTABLE_TEXT_LAYER_PRESENT",
                        "message": f"Selectable text layer present ({rep['extractable_text_chars']} chars) under --strict-text.",
                        "details": {},
                    }
                )
            if not rep["clean"]:
                any_risk = True
            reports.append(rep)
        except Exception as exc:
            print(f"ERROR reading {t}: {exc}", file=sys.stderr)
            return 2

    if args.json:
        out_obj: Any = reports[0] if len(reports) == 1 else {"files": reports, "clean": not any_risk}
        print(json.dumps(out_obj, indent=2))
    else:
        for idx, rep in enumerate(reports):
            if idx > 0:
                print()
            print(_format_human_report(rep))

    return 1 if any_risk else 0


if __name__ == "__main__":
    sys.exit(main())
