"""Console wiring for the rule deep link and the approve/reject control.

Two things are asserted against static/app/ without a browser:
  * the alert detail panel shows the triggering rule's name as a link to that rule's edit view;
  * the change-review approve/reject path collects its note in a modal, not window.prompt() (which the
    embedded console webview does not support), so clicking Approve actually submits the review.
"""

import re
import unittest
from pathlib import Path

from tests.helpers import app_source

STATIC = Path(__file__).resolve().parent.parent / "static"


def read(name):
    return (STATIC / name).read_text(encoding="utf-8")


def function_body(source, name):
    match = re.search(rf"^(?:async )?function {name}\(.*?^\}}$", source, re.S | re.M)
    if not match:
        raise AssertionError(f"function {name} not found")
    return match.group(0)


class RuleLinkTests(unittest.TestCase):
    def test_alert_detail_links_the_rule_name_to_its_edit_view(self):
        detail = function_body(app_source(), "alertDetail")
        self.assertIn("alert-rule-link", detail)
        # The link target is the rule's own edit route, not the rules list.
        self.assertIn("href: `#rules/${encodeURIComponent(a.rule_id)}`", detail)
        # The rule name is the link text.
        self.assertIn("a.rule?.name ?? a.rule_id", detail)


class ReviewControlTests(unittest.TestCase):
    def test_review_uses_a_modal_not_window_prompt(self):
        app = app_source()
        review = function_body(app, "review")
        # The broken control relied on prompt(), which throws in the embedded webview.
        self.assertNotIn("prompt(", review)
        self.assertIn("reviewNoteDialog(c, decision)", review)
        # Rule changes that lose detection still go through the acknowledgement dialog.
        self.assertIn("lossDialog(c)", review)

        dialog = function_body(app, "reviewNoteDialog")
        self.assertIn("sendReview(c, decision", dialog)
        self.assertIn("openModal()", dialog)
        self.assertNotIn("prompt(", dialog)

    def test_send_review_posts_the_decision_with_the_evidence_digest(self):
        send = function_body(app_source(), "sendReview")
        self.assertIn("/api/changes/${c.id}/review", send)
        self.assertIn("body.evidence_digest = c.evidence_digest", send)


if __name__ == "__main__":
    unittest.main()
