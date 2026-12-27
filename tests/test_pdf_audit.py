import json
import os
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import pdf_audit  # noqa: E402


def build_clean_flattened_pdf() -> bytes:
    """Synthetic single-revision raster-only PDF with zero /Info, zero XMP, zero text layer."""
    pixel_stream = zlib.compress(b"\xff\xff\xff" * 16)
    parts = [
        b"%PDF-1.7\n",
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        (
            b"4 0 obj\n<< /Type /XObject /Subtype /Image /Width 4 /Height 4 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length "
            + str(len(pixel_stream)).encode("ascii")
            + b" >>\nstream\n"
            + pixel_stream
            + b"\nendstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Length 27 >>\nstream\nq 200 0 0 200 0 0 cm /Im0 Do Q\nendstream\nendobj\n",
        b"xref\n0 6\n0000000000 65535 f \n",
        b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n420\n%%EOF\n",
    ]
    return b"".join(parts)


def build_leaky_overlay_and_multi_revision_pdf() -> bytes:
    """Synthetic multi-revision PDF containing /Info, XMP metadata, fake black vector box over SSN/email, and 2 %%EOF blocks."""
    content = (
        b"BT /F1 12 Tf 40 700 Td (Applicant SSN: 419-00-8842 Email: legal.demo@example.org Phone: 415-555-0199) Tj ET\n"
        b"0 0 0 rg 38 696 220 18 re f\n"
    )
    comp_content = zlib.compress(content)
    xmp_packet = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF></rdf:RDF></x:xmpmeta>'
        b'<?xpacket end="w"?>'
    )
    rev1 = (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R /AcroForm << /Fields [] >> >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [7 0 R] /Contents 4 0 R >>\nendobj\n"
        b"4 0 obj\n<< /Filter /FlateDecode /Length "
        + str(len(comp_content)).encode("ascii")
        + b" >>\nstream\n"
        + comp_content
        + b"\nendstream\nendobj\n"
        b"5 0 obj\n<< /Author (Jane Corp Counsel) /Creator (macOS Preview) /Producer (Quartz PDFContext) >>\nendobj\n"
        b"6 0 obj\n<< /Type /Metadata /Subtype /XML /Length "
        + str(len(xmp_packet)).encode("ascii")
        + b" >>\nstream\n"
        + xmp_packet
        + b"\nendstream\nendobj\n"
        b"7 0 obj\n<< /Type /Annot /Subtype /Square /Rect [38 696 258 714] >>\nendobj\n"
        b"trailer\n<< /Size 8 /Root 1 0 R /Info 5 0 R >>\nstartxref\n500\n%%EOF\n"
    )
    # Append incremental revision #2
    rev2 = (
        b"5 0 obj\n<< /Author (Updated Author) /ModDate (D:20261227100000Z) >>\nendobj\n"
        b"trailer\n<< /Size 8 /Root 1 0 R /Info 5 0 R /Prev 500 >>\nstartxref\n780\n%%EOF\n"
    )
    return rev1 + rev2


class TestPdfRedactionAudit(unittest.TestCase):
    def test_clean_flattened_pdf_passes_with_exit_zero(self) -> None:
        raw = build_clean_flattened_pdf()
        rep = pdf_audit.audit_pdf_bytes(raw, filename="clean_burned.pdf")
        self.assertTrue(rep["clean"], f"Expected clean report, got: {rep}")
        self.assertEqual(rep["eof_revisions"], 1)
        self.assertEqual(rep["extractable_text_chars"], 0)
        self.assertEqual(rep["info_metadata"], {})
        self.assertFalse(rep["has_xmp_metadata"])
        self.assertEqual(rep["findings"], [])

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.pdf"
            p.write_bytes(raw)
            rc = pdf_audit.main([str(p), "--json"])
            self.assertEqual(rc, 0)

    def test_leaky_multi_revision_overlay_pdf_flags_all_hazards(self) -> None:
        raw = build_leaky_overlay_and_multi_revision_pdf()
        rep = pdf_audit.audit_pdf_bytes(raw, filename="leaky_overlay.pdf")
        self.assertFalse(rep["clean"])
        self.assertEqual(rep["eof_revisions"], 2)
        self.assertTrue(rep["has_xmp_metadata"])
        self.assertIn("Creator", rep["info_metadata"])
        self.assertGreater(rep["extractable_text_chars"], 20)

        codes = {f["code"] for f in rep["findings"]}
        self.assertIn("INFO_METADATA_PRESENT", codes)
        self.assertIn("XMP_OR_PIECEINFO_METADATA", codes)
        self.assertIn("INCREMENTAL_SAVE_HISTORY", codes)
        self.assertIn("ANNOTATIONS_OR_FORMS", codes)
        self.assertIn("FAKE_OVERLAY_REDACTION_RISK", codes)
        self.assertIn("EXTRACTABLE_PII_DETECTED", codes)

        self.assertIn("us_ssn", rep["pii_detected"])
        self.assertIn("email", rep["pii_detected"])
        self.assertIn("phone", rep["pii_detected"])
        # Default mode masks PII tokens
        self.assertNotIn("419-00-8842", json.dumps(rep["pii_detected"]))

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "leaky.pdf"
            p.write_bytes(raw)
            rc = pdf_audit.main([str(p), "--json"])
            self.assertEqual(rc, 1)

    def test_invalid_file_returns_exit_two(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "not_a_pdf.pdf"
            p.write_bytes(b"hello plain text")
            rc = pdf_audit.main([str(p)])
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
