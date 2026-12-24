"""Tests for QR code extraction wrapper."""

import cv2
import numpy as np

from optimus.hashing import qr_extract
from optimus.hashing.qr_extract import extract_qr_urls, qr_from_image


def test_no_qr_returns_empty():
    arr = np.random.randint(0, 255, (200, 200, 3), dtype=np.uint8)
    ok, buf = cv2.imencode(".png", arr)
    assert ok
    urls = extract_qr_urls(buf.tobytes())
    assert urls == []


def test_invalid_bytes_returns_empty():
    urls = extract_qr_urls(b"not an image")
    assert urls == []


def test_empty_bytes_returns_empty():
    urls = extract_qr_urls(b"")
    assert urls == []


def test_corrupt_png_returns_empty():
    urls = extract_qr_urls(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
    assert urls == []


def test_ssrf_style_qr_payload_is_decoded_without_network_access():
    payload = "http://169.254.169.254/latest/meta-data/"
    encoded = cv2.QRCodeEncoder_create().encode(payload)
    encoded = cv2.copyMakeBorder(encoded, 16, 16, 16, 16, cv2.BORDER_CONSTANT, value=255)
    encoded = cv2.resize(encoded, (0, 0), fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    ok, buf = cv2.imencode(".png", encoded)
    assert ok
    assert extract_qr_urls(buf.tobytes()) == [payload]


def test_single_threaded_pass_decodes_on_one_thread_and_restores_the_pool(monkeypatch):
    code = cv2.QRCodeEncoder_create().encode("https://example.com/a")
    code = cv2.copyMakeBorder(code, 8, 8, 8, 8, cv2.BORDER_CONSTANT, value=255)
    img = cv2.cvtColor(
        cv2.resize(code, (0, 0), fx=8, fy=8, interpolation=cv2.INTER_NEAREST), cv2.COLOR_GRAY2BGR
    )
    before = cv2.getNumThreads()
    during = []
    real = qr_extract._qr_from_image

    def _spy(image):
        during.append(cv2.getNumThreads())
        return real(image)

    monkeypatch.setattr(qr_extract, "_qr_from_image", _spy)
    assert qr_from_image(img, single_threaded=True) == ["https://example.com/a"]
    assert during == [1]
    assert cv2.getNumThreads() == before


def test_still_scan_keeps_the_default_thread_pool(monkeypatch):
    code = cv2.QRCodeEncoder_create().encode("https://example.com/b")
    code = cv2.copyMakeBorder(code, 8, 8, 8, 8, cv2.BORDER_CONSTANT, value=255)
    code = cv2.resize(code, (0, 0), fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    ok, buf = cv2.imencode(".png", code)
    assert ok
    before = cv2.getNumThreads()
    during = []
    real = qr_extract._qr_from_image

    def _spy(image):
        during.append(cv2.getNumThreads())
        return real(image)

    monkeypatch.setattr(qr_extract, "_qr_from_image", _spy)
    assert extract_qr_urls(buf.tobytes()) == ["https://example.com/b"]
    assert during == [before]
    assert cv2.getNumThreads() == before
