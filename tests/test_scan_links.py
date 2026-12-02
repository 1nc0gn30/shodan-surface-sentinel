"""Tests for Shareable Scan Links (?target=).

Pins the ?target= contract between the copy control, the one-shot applier
(prefill only, never auto-scans a replayed target), the target character
allowlist + 253-char cap, the direct click wiring (no new inline handlers),
and the real control IDs in public/index.html.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HTML = (REPO / "public" / "index.html").read_text()


def test_share_button_present_and_wired():
    assert 'id="copyScanLinkBtn"' in HTML
    assert 'aria-label="Copy shareable scan link"' in HTML
    assert "getElementById('copyScanLinkBtn')" in HTML
    assert "addEventListener('click'" in HTML
    assert 'id="targetInput"' in HTML
    assert 'id="scanBtn"' in HTML


def test_oneshot_applier_prefill_only():
    assert "function applyScanFromURL()" in HTML
    assert "function copyScanLink(" in HTML
    assert "function buildScanLink()" in HTML
    assert "function validReplayTarget(" in HTML
    assert "__scanConsumed" in HTML
    assert "if (!applyScanFromURL()) performScan();" in HTML


def test_target_validated_and_bounded():
    assert ".slice(0, 253)" in HTML
    assert "/^[A-Za-z0-9.\\-:[\\]]+$/" in HTML


def test_no_new_inline_handlers_for_scan_link():
    assert HTML.count('id="copyScanLinkBtn"') == 1
    assert "onclick=\"copyScanLink" not in HTML
    assert "onclick=\"buildScanLink" not in HTML
    assert "onclick=\"applyScanFromURL" not in HTML


def test_default_target_preserved():
    assert 'id="targetInput"' in HTML
    assert 'value="1.1.1.1"' in HTML
