"""Source-level guards for anonymous public demo startup."""
from pathlib import Path
import re

PUBLIC = Path(__file__).resolve().parents[1] / "dashboard" / "public.html"


def test_anonymous_demo_emits_initial_page_view_once():
    html = PUBLIC.read_text(encoding="utf-8")
    assert len(re.findall(r'logPublic\("page_view"\)', html)) == 1
    assert re.search(
        r'unlockPublic\(\);\s*(?://[^\n]*\n\s*)*'
        r'logPublic\("page_view"\);\s*updateSummary\(\)',
        html,
    )


def test_public_demo_does_not_require_participant_name():
    html = PUBLIC.read_text(encoding="utf-8")
    assert 'id="nameGate"' not in html
    assert 'id="participantName"' not in html
    assert 'const participantName="anonymous";' in html
    assert 'document.referrer' not in html
