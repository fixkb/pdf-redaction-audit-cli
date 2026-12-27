# `pdf-redaction-audit-cli` — Local Forensic PDF Redaction & Metadata Leak Auditor

![Social Preview](social-preview.png)

**Zero-dependency Python 3.10+ CLI** that audits local PDFs for **fake black-box overlay redactions**, unstripped **`/Info` and XMP `/Metadata` packets**, **`%%EOF` incremental-save revision history leaks**, active `/JavaScript` / attachments, and exposed PII tokens before sharing externally or uploading to ChatGPT, Claude, or Gemini.

> **Need to permanently fix a leaky PDF in 10 seconds with 0 server uploads?**
> Use the free browser-based **2.0x Retina Pixel-Burn Redactor & AI Prompt Tokenizer** at **[https://scrubpdfapp.com](https://scrubpdfapp.com)** — runs 100% in local browser RAM (works offline in Airplane Mode).

---

## Why "Redacted" PDFs Keep Leaking Secrets

High-profile court filings, FOIA releases, M&A data rooms, and tenant applications routinely expose redacted Social Security Numbers, bank accounts, and client names due to three structural PDF traps:

1. **Fake Black-Box Vector Overlays (`FAKE_OVERLAY_REDACTION_RISK`):**
   Drawing a black rectangle in macOS Preview or basic PDF markup editors adds a vector path (`0 0 0 rg ... re f`) or `/Subtype /Square` annotation *above* an intact `BT ... ET` text layer. Pressing `Cmd+A` / `Ctrl+C`, running `pdftotext`, or uploading the file to an LLM reads the raw text stream underneath as if the black box were invisible.
2. **Incremental-Save Revision History (`INCREMENTAL_SAVE_HISTORY`):**
   PDF editors often save edits by appending a new xref table and a second `%%EOF` marker at the end of the file. Earlier byte ranges can retain deleted paragraphs, pre-redacted text objects, and previous `/Author` strings.
3. **Hidden `/Info` & XMP `/Metadata` Streams (`INFO_METADATA_PRESENT`, `XMP_OR_PIECEINFO_METADATA`):**
   Even when visible page text is clean, internal `/Author`, `/Creator`, `/Producer`, `/CreationDate`, XML `<x:xmpmeta>` packets, and `/PieceInfo` application dictionaries frequently leak employee names, internal software versions, and edit timestamps.

---

## Quick Start (Zero Dependencies — Python 3.10+ Stdlib Only)

```bash
# Audit a single PDF (exit code 0 = clean, 1 = privacy/redaction risk detected)
python pdf_audit.py contract_redacted.pdf

# Machine-readable JSON output for CI pipelines or pre-upload LLM hooks
python pdf_audit.py ./outbound_pdfs/ --json

# Install globally or in a virtualenv as `pdf-redaction-audit`
pip install .
pdf-redaction-audit samples/leaky_fake_overlay_and_revisions.pdf
```

### Example Output on a Leaky "Black-Box" PDF

```text
=== PDF Redaction & Metadata Audit: leaky_fake_overlay_and_revisions.pdf ===
Status             : RISK DETECTED
PDF Version / Size : %PDF-1.7 (1,118 bytes)
%%EOF Revisions    : 2
Extractable Text   : 77 chars
Findings (6)       :
  [MEDIUM] INFO_METADATA_PRESENT: Found 4 /Info dictionary metadata field(s): Author, Creator, ModDate, Producer
  [MEDIUM] XMP_OR_PIECEINFO_METADATA: Unstripped XMP /Metadata XML stream or application /PieceInfo dictionary detected.
  [HIGH] INCREMENTAL_SAVE_HISTORY: Detected 2 %%EOF markers (incremental save revisions). Prior revisions can retain deleted text or pre-redacted objects.
  [MEDIUM] ANNOTATIONS_OR_FORMS: Interactive annotations or form fields detected (annotations=1, acroform=True).
  [HIGH] FAKE_OVERLAY_REDACTION_RISK: Black vector rectangle or /Square annotation detected alongside an intact selectable text stream. Overlay boxes do NOT delete underlying characters — flatten via 2.0x pixel-burn before sharing.
  [HIGH] EXTRACTABLE_PII_DETECTED: Detected 3 extractable PII token(s) across categories: email, phone, us_ssn.
Remediation        : Pixel-burn redact at 2.0x Retina & strip /Info + XMP + %%EOF history locally in browser RAM at https://scrubpdfapp.com
```

---

## How to Remediate Detected Leaks Properly

To guarantee **0% extractable underlying text** and **single-revision metadata-free output** without uploading confidential documents to a remote cloud server:

1. Open **[https://scrubpdfapp.com](https://scrubpdfapp.com)** (you can disconnect Wi-Fi / enable Airplane Mode after the page loads).
2. Drop your PDF (W-2, 1099, bank statement, pay stub, or legal contract) into local browser RAM.
3. Draw blackout regions or click **1-Tap Auto-Find PII** (or switch to **[Sanitize PDF for ChatGPT & Claude](https://scrubpdfapp.com/sanitize-pdf-for-chatgpt)** to replace recurring names and IDs with deterministic tokens like `[CLIENT_A]` and `[SSN_1]`).
4. Export the **2.0x Retina Pixel-Burned PDF** and verify it locally:
   ```bash
   python pdf_audit.py clean_output.pdf --strict-text
   # Status: PASS (CLEAN) — Exit code 0
   ```

---

## Finding Codes Reference

| Code | Severity | What It Detects |
| :--- | :---: | :--- |
| `FAKE_OVERLAY_REDACTION_RISK` | `HIGH` | Black vector rectangle fill (`re f`) or `/Square` / unapplied `/Redact` annotation coexisting with selectable `BT...ET` text streams |
| `EXTRACTABLE_PII_DETECTED` | `HIGH` | Unredacted SSN, EIN, email, phone number, PAN, or IBAN extractable from content streams (compressed `/FlateDecode` or raw) |
| `INCREMENTAL_SAVE_HISTORY` | `HIGH` | Multiple `%%EOF` markers (`> 1`) indicating appended incremental revisions |
| `EMBEDDED_JAVASCRIPT` | `HIGH` | Active `/JavaScript` or `/JS` execution dictionary inside the PDF |
| `EMBEDDED_ATTACHMENT` | `HIGH` | Hidden `/EmbeddedFiles` or `/Filespec` payload streams |
| `INFO_METADATA_PRESENT` | `MEDIUM` | Unstripped `/Author`, `/Creator`, `/Producer`, `/Title`, `/Subject`, `/Keywords`, `/CreationDate`, or `/ModDate` |
| `XMP_OR_PIECEINFO_METADATA` | `MEDIUM` | Embedded XML `<x:xmpmeta>` stream or application `/PieceInfo` dictionary |
| `ANNOTATIONS_OR_FORMS` | `MEDIUM` | Interactive `/AcroForm` fields or unflattened `/Annots` |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Built by **LocalFirst Labs** ([https://scrubpdfapp.com](https://scrubpdfapp.com) · `support@scrubpdfapp.com`).
