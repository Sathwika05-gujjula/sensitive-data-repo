"""End-to-end automated tests for ShieldMask detection, masking, PDF, and security verification."""

from __future__ import annotations

import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from PIL import Image

from redactor.detector import HAS_WINOCR, detect_sensitive_regions, verify_redacted_image
from redactor.masker import apply_redactions, encode_clean_image, extract_metadata_summary
from redactor.pdf_utils import images_to_pdf_bytes, render_pdf_page
from redactor.sample_gen import generate_sample_image


def run_suite() -> None:
    print(f"HAS_WINOCR = {HAS_WINOCR}")
    assert HAS_WINOCR, "Expected winocr to be available on Windows"

    out_dir = os.path.join(ROOT, "tests", "artifacts")
    os.makedirs(out_dir, exist_ok=True)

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
            print(f"  - [{r['category']:11s}] {r['label']:18s} | text={r['text']!r:28s} | box=({r['x']},{r['y']},{r['w']},{r['h']}) | conf={r['confidence']}")

        missing = expected_cats - found_cats
        if missing:
            print(f"  MISSING CATEGORIES: {sorted(missing)}")
            all_ok = False
        else:
            print(f"  ALL expected categories detected: {sorted(expected_cats)}")

        # Apply solid blackout redaction and verify
        masked = apply_redactions(img, result["regions"], style="blackout", show_labels=True, force_qr_blackout=True)
        audit = verify_redacted_image(masked, result["regions"])
        print(f"  AUDIT: passed={audit['passed']}, qr_readable={audit['qr_readable']}, leaked={audit['leaked_text_items']}")
        if not audit["passed"]:
            all_ok = False

        # Save visual inspection images
        img.save(os.path.join(out_dir, f"{kind}_orig.png"))
        masked.save(os.path.join(out_dir, f"{kind}_masked.png"))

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
    partial.save(os.path.join(out_dir, "classic_partial_pan.png"))
    p_audit = verify_redacted_image(partial, res["regions"])
    print(f"\n=== Partial PAN Audit: qr_readable={p_audit['qr_readable']}, leaked={p_audit['leaked_text_items']} ===")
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
    for r in edge_res["regions"]:
        print(f"  - [{r['category']:11s}] {r['text']!r}")
    assert any(r["category"] == "aadhaar" for r in edge_res["regions"]), "Leading-0 Aadhaar with wide spaces must be detected"
    found_texts = " ".join(r["text"] for r in edge_res["regions"])
    for must_hide in ("560001", "9842", "1947"):
        assert must_hide in found_texts, f"Expected numeric token {must_hide} to be masked"
    for must_keep in ("GOOD", "BOLD", "SOLD"):
        assert must_keep not in found_texts.upper(), f"Word {must_keep} must NOT be falsely masked as a number"
    edge_masked = apply_redactions(edge, edge_res["regions"], style="blackout", show_labels=True)
    edge_masked.save(os.path.join(out_dir, "edge_numeric_masked.png"))
    edge_audit = verify_redacted_image(edge_masked, edge_res["regions"])
    print(f"  EDGE AUDIT: passed={edge_audit['passed']}, leaked={edge_audit['leaked_text_items']}")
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
    for r in hard_res["regions"]:
        print(f"  - [{r['category']:11s}] {r['text']!r:30s} | box=({r['x']},{r['y']},{r['w']},{r['h']})")
    hard_masked = apply_redactions(hard, hard_res["regions"], style="blackout", show_labels=True)
    hard_masked.save(os.path.join(out_dir, "hard_aadhaar_masked.png"))
    hard_audit = verify_redacted_image(hard_masked, hard_res["regions"])
    print(f"  HARD AUDIT: passed={hard_audit['passed']}, leaked={hard_audit['leaked_text_items']}")
    assert hard_audit["passed"], "Hard Aadhaar stress test must leave zero readable numbers"
    joined_digits = "".join(ch for r in hard_res["regions"] if ch_ok(r) for ch in r["text"] if ch.isdigit())
    for must in ("4821", "9034", "7712", "9123", "2345", "2021"):
        assert must in joined_digits, f"Expected digits {must} in masked regions, got {joined_digits}"

    if not all_ok:
        sys.exit(1)
    print("\nALL END-TO-END TESTS PASSED!")


def ch_ok(r: dict) -> bool:
    return r.get("enabled", True) and r.get("category") in ("aadhaar", "number", "dob", "phone", "pan")


if __name__ == "__main__":
    run_suite()
