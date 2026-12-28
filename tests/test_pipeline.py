"""End-to-end automated tests for ShieldMask detection, masking, PDF, and security verification."""

from __future__ import annotations

import io
import os
import sys
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from PIL import Image

from redactor import detector
from redactor import ocr_worker
from redactor.detector import HAS_OCR, HAS_WINOCR, detect_sensitive_regions, extract_ocr_lines, verify_redacted_image
from redactor.masker import apply_redactions, encode_clean_image, extract_metadata_summary
from redactor.pdf_utils import images_to_pdf_bytes, render_pdf_page
from redactor.sample_gen import generate_sample_image
from app import app


def run_suite() -> None:
    print(f"OCR available: {HAS_OCR}; WinOCR available: {HAS_WINOCR}")
    if HAS_OCR:
        ocr_lines, engine = extract_ocr_lines(generate_sample_image("document"), thorough=False)
        assert engine != "unavailable"
        assert ocr_lines, "OCR engine should recognize text in the synthetic document"
        for line in ocr_lines:
            assert line["w"] > 0 and line["h"] > 0
            assert line["words"] and all(w["w"] > 0 and w["h"] > 0 for w in line["words"])
            assert line.get("lang")
    else:
        print("SKIP: OCR text extraction and OCR-dependent PII checks (no engine installed).")

    sample_for_fallback = Image.new("RGB", (32, 32), "white")
    rapid_item = ([[10, 20], [110, 20], [110, 50], [10, 50]], "ABCDE1234F", 0.98)
    with (
        patch.object(detector, "HAS_RAPIDOCR", True),
        patch.object(detector, "_get_rapidocr_engine", return_value=lambda _image: ([rapid_item], {})),
    ):
        rapid_lines = detector._rapidocr_lines(sample_for_fallback, "auto")
    assert rapid_lines[0]["text"] == "ABCDE1234F"
    assert rapid_lines[0]["x"] == 10 and rapid_lines[0]["y"] == 20
    assert rapid_lines[0]["confidence"] == 0.98 and rapid_lines[0]["lang"] == "en"

    fallback_line = {"text": "fallback", "words": [], "x": 0, "y": 0, "w": 1, "h": 1}
    with (
        patch.object(detector, "HAS_WINOCR", False),
        patch.object(detector, "HAS_RAPIDOCR", True),
        patch.object(detector, "HAS_TESSERACT", True),
        patch.object(detector, "_rapidocr_lines", return_value=[]),
        patch.object(detector, "_tesseract_lines", return_value=[fallback_line]),
    ):
        fallback_lines = detector._run_ocr_sync(sample_for_fallback)
        assert fallback_lines[0]["text"] == "fallback"
        assert fallback_lines[0]["raw_text"] == "fallback"
    with (
        patch.object(detector, "HAS_OCR", False),
        patch.object(detector, "HAS_WINOCR", False),
        patch.object(detector, "HAS_RAPIDOCR", False),
        patch.object(detector, "HAS_TESSERACT", False),
    ):
        lines, engine = extract_ocr_lines(sample_for_fallback)
        assert lines == [] and engine == "unavailable"
    with (
        patch.object(sys, "platform", "linux"),
        patch.dict(sys.modules, {"winocr": None, "winrt": None}),
    ):
        assert ocr_worker._get_available_winrt_langs() == []
        assert ocr_worker._recognize_winrt_single(sample_for_fallback, "en") == []

    expectations = {
        "classic": {"pan", "name", "father_name", "dob", "photo", "qr", "signature"},
        "epan": {"pan", "name", "father_name", "dob", "photo", "qr", "signature"},
        "aadhaar": {"aadhaar", "name", "dob", "photo", "qr"},
        "document": {"pan", "name", "father_name", "dob", "aadhaar", "phone", "email", "photo", "qr"},
    }

    all_ok = True
    for kind, expected_cats in expectations.items():
        img = generate_sample_image(kind)  # type: ignore[arg-type]
        result = detect_sensitive_regions(img)
        found_cats = {r["category"] for r in result["regions"]}

        print(f"\n=== Sample: {kind} (ocr_lines={result['ocr_line_count']}, qr_decoded={result['qr_decoded_count']}) ===")
        for r in result["regions"]:
            print(f"  - [{r['category']:11s}] {r['label']:18s} | box=({r['x']},{r['y']},{r['w']},{r['h']}) | conf={r['confidence']}")

        if HAS_OCR:
            missing = expected_cats - found_cats
            if missing:
                print(f"  MISSING CATEGORIES: {sorted(missing)}")
                all_ok = False
            else:
                print(f"  ALL expected categories detected: {sorted(expected_cats)}")
        else:
            print("  SKIP: OCR-dependent category expectations.")

        # Apply solid blackout redaction and verify
        masked = apply_redactions(img, result["regions"], style="blackout", show_labels=True, force_qr_blackout=True)
        audit = verify_redacted_image(masked, result["regions"])
        print(f"  AUDIT: passed={audit['passed']}, qr_readable={audit['qr_readable']}, leaked_count={len(audit['leaked_text_items'])}")
        if not audit["passed"]:
            all_ok = False

        # Test EXIF/metadata stripping
        clean_bytes, mime = encode_clean_image(masked, fmt="PNG")
        meta = extract_metadata_summary(clean_bytes)
        assert not meta["has_exif"], f"Expected no EXIF metadata in exported {kind}"

        # Test pixelate mode with force_qr_blackout=True
        pix = apply_redactions(img, result["regions"], style="pixelate", show_labels=True, force_qr_blackout=True)
        pix_audit = verify_redacted_image(pix, result["regions"])
        print(f"  PIXELATE+QR_BLACKOUT AUDIT: passed={pix_audit['passed']}, qr_readable={pix_audit['qr_readable']}")
        assert not pix_audit["qr_readable"], f"QR must NOT be readable in pixelate mode for {kind}"

        # Test flattened PDF roundtrip
        pdf_bytes = images_to_pdf_bytes([masked])
        roundtrip_img, total_pages = render_pdf_page(pdf_bytes, page_index=0, dpi=150)
        assert total_pages == 1
        assert roundtrip_img.size[0] > 100
        pdf_audit = verify_redacted_image(roundtrip_img, result["regions"])
        print(f"  PDF ROUNDTRIP AUDIT: passed={pdf_audit['passed']}, qr_readable={pdf_audit['qr_readable']}")
        assert not pdf_audit["qr_readable"], f"QR must NOT be readable after PDF export for {kind}"

    # Verify partial PAN masking leaves NO QR readable and only masks first portion of PAN
    classic = generate_sample_image("classic")
    res = detect_sensitive_regions(classic)
    partial = apply_redactions(classic, res["regions"], style="blackout", show_labels=True, partial_pan=True)
    p_audit = verify_redacted_image(partial, res["regions"])
    print(f"\n=== Partial PAN Audit: qr_readable={p_audit['qr_readable']}, leaked_count={len(p_audit['leaked_text_items'])} ===")
    assert not p_audit["qr_readable"], "QR must be hidden even in partial PAN mode"

    # Edge-case test: minimal card with no Aadhaar header, leading 0/1 Aadhaar, stray numeric IDs, and words like GOOD/BOLD
    from PIL import ImageDraw
    edge = Image.new("RGB", (1000, 420), (255, 255, 255))
    ed = ImageDraw.Draw(edge)
    ed.text((60, 50), "GOOD BOLD SOLD", fill=(20, 20, 20))
    # Use a crisp font
    from redactor.sample_gen import _load_font
    f_big = _load_font(44, bold=True)
    f_med = _load_font(28, bold=False)
    edge = Image.new("RGB", (1000, 420), (255, 255, 255))
    ed = ImageDraw.Draw(edge)
    ed.text((60, 40), "GOOD BOLD SOLD CARD", fill=(15, 23, 42), font=f_med)
    ed.text((60, 120), "0123  4567  8901", fill=(15, 23, 42), font=f_big)
    ed.text((60, 220), "PIN 560001   REF 9842   CODE 1947", fill=(15, 23, 42), font=f_med)
    edge_res = detect_sensitive_regions(edge, mask_all_numbers=True)
    print("\n=== Edge-case numeric test ===")
    if HAS_OCR:
        assert any(r["category"] == "aadhaar" for r in edge_res["regions"]), "Leading-0 Aadhaar with wide spaces must be detected"
        found_texts = " ".join(r["text"] for r in edge_res["regions"])
        for must_hide in ("560001", "9842", "1947"):
            assert must_hide in found_texts, f"Expected numeric token {must_hide} to be masked"
        for must_keep in ("GOOD", "BOLD", "SOLD"):
            assert must_keep not in found_texts.upper(), f"Word {must_keep} must NOT be falsely masked as a number"
    else:
        print("SKIP: OCR-dependent Aadhaar/numeric token assertions.")
    edge_masked = apply_redactions(edge, edge_res["regions"], style="blackout", show_labels=True)
    edge_audit = verify_redacted_image(edge_masked, edge_res["regions"])
    print(f"  EDGE AUDIT: passed={edge_audit['passed']}, leaked_count={len(edge_audit['leaked_text_items'])}")
    assert edge_audit["passed"], "All numeric IDs must be unreadable after masking"

    # Stress test 2: Split 2-digit chunks + low-contrast tinted bottom Aadhaar strip
    hard = Image.new("RGB", (1600, 950), (246, 232, 224))
    hd = ImageDraw.Draw(hard)
    hd.text((90, 90), "Priya Sharma", fill=(55, 50, 50), font=_load_font(44, bold=True))
    hd.text((90, 170), "DOB: 09/11/1994", fill=(55, 50, 50), font=_load_font(34, bold=False))
    hd.line([(40, 620), (1560, 620)], fill=(195, 42, 42), width=6)
    hd.text((220, 680), "48 21   90 34   77 12", fill=(48, 48, 52), font=_load_font(86, bold=True))
    hd.text((90, 845), "Issue: 03 2021   VID: 9123 4567 8901 2345", fill=(55, 55, 60), font=_load_font(30, bold=False))
    hard_res = detect_sensitive_regions(hard, mask_all_numbers=True)
    print("\n=== Hard Aadhaar stress test (giant bold + split 2-digit + tinted bg + VID) ===")
    hard_masked = apply_redactions(hard, hard_res["regions"], style="blackout", show_labels=True)
    hard_audit = verify_redacted_image(hard_masked, hard_res["regions"])
    print(f"  HARD AUDIT: passed={hard_audit['passed']}, leaked_count={len(hard_audit['leaked_text_items'])}")
    if HAS_OCR:
        assert hard_audit["passed"], "Hard Aadhaar stress test must leave zero readable numbers"
        joined_digits = "".join(ch for r in hard_res["regions"] if ch_ok(r) for ch in r["text"] if ch.isdigit())
        for must in ("4821", "9034", "7712", "9123", "2345", "2021"):
            assert must in joined_digits, f"Expected digits {must} in masked regions, got {joined_digits}"
    else:
        print("SKIP: OCR-dependent hard Aadhaar recognition and leak assertions.")

    _test_flask_upload_and_export()

    if not all_ok:
        sys.exit(1)
    print("\nALL END-TO-END TESTS PASSED!")


def ch_ok(r: dict) -> bool:
    return r.get("enabled", True) and r.get("category") in ("aadhaar", "number", "dob", "phone", "pan")


def _test_flask_upload_and_export() -> None:
    client = app.test_client()
    image = generate_sample_image("classic")
    image_bytes, _ = encode_clean_image(image, fmt="PNG")

    image_response = client.post(
        "/api/detect",
        data={"file": (io.BytesIO(image_bytes), "..\\unsafe.png")},
        content_type="multipart/form-data",
    )
    assert image_response.status_code == 200, image_response.get_json()
    image_data = image_response.get_json()
    assert image_data["filename"] == "unsafe.png"
    assert image_data["image_data_url"].startswith("data:image/png;base64,")
    assert "SAMPLE_PAN" not in str(image_data)

    qr_regions = [region for region in image_data["regions"] if region["category"] == "qr"]
    assert qr_regions, "OpenCV QR detector should identify the sample QR code."
    verify_response = client.post(
        "/api/verify",
        json={
            "image_data_url": image_data["image_data_url"],
            "regions": image_data["regions"],
            "style": "pixelate",
            "force_qr_blackout": True,
        },
    )
    assert verify_response.status_code == 200
    verify_data = verify_response.get_json()
    assert verify_data["passed"] and not verify_data["qr_readable"]

    export_response = client.post(
        "/api/export",
        json={
            "image_data_url": image_data["image_data_url"],
            "regions": image_data["regions"],
            "format": "pdf",
            "style": "pixelate",
            "force_qr_blackout": True,
        },
    )
    assert export_response.status_code == 200
    assert export_response.mimetype == "application/pdf"
    pdf_image, page_count = render_pdf_page(export_response.data, dpi=120)
    assert page_count == 1
    assert not verify_redacted_image(pdf_image, image_data["regions"])["qr_readable"]

    pdf_bytes = images_to_pdf_bytes([image])
    try:
        render_pdf_page(pdf_bytes, max_pixels=1)
    except ValueError:
        pass
    else:
        raise AssertionError("Oversized rendered PDF pages must be rejected before allocation.")
    pdf_response = client.post(
        "/api/detect",
        data={"file": (io.BytesIO(pdf_bytes), "sample.pdf"), "page": "0"},
        content_type="multipart/form-data",
    )
    assert pdf_response.status_code == 200, pdf_response.get_json()
    assert pdf_response.get_json()["is_pdf"] is True

    exif_image = Image.new("RGB", (96, 64), "white")
    exif = Image.Exif()
    exif[271] = "ShieldMask synthetic test"
    exif_buffer = io.BytesIO()
    exif_image.save(exif_buffer, format="JPEG", exif=exif)
    raw_jpeg = exif_buffer.getvalue()
    assert extract_metadata_summary(raw_jpeg)["has_exif"]
    metadata_response = client.post(
        "/api/detect",
        data={"file": (io.BytesIO(raw_jpeg), "photo.jpg")},
        content_type="multipart/form-data",
    )
    assert metadata_response.status_code == 200
    clean_export = client.post(
        "/api/export",
        json={
            "image_data_url": metadata_response.get_json()["image_data_url"],
            "regions": [],
            "format": "png",
        },
    )
    assert clean_export.status_code == 200
    assert not extract_metadata_summary(clean_export.data)["has_exif"]

    invalid_response = client.post(
        "/api/detect",
        data={"file": (io.BytesIO(b"not an image or PDF"), "invalid.exe")},
        content_type="multipart/form-data",
    )
    assert invalid_response.status_code == 400


if __name__ == "__main__":
    run_suite()
