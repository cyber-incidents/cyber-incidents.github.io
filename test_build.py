import copy
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import build

GOOD = {
    "title": "Something happened", "company": "Example", "domain": "example.com",
    "date": "2026-05-11", "type": "other", "status": "confirmed", "summary": "Text.",
    "lessons": ["Do this."],
    "techniques": [{"name": "Step", "detail": "Text.", "attack": "T1195.002"}],
    "timeline": [{"date": "2026-05", "event": "It began"}],
    "sources": [{"kind": "news", "title": "Report", "url": "https://example.com/a"}],
}


class Validate(unittest.TestCase):
    def errors(self, **changes):
        return build.validate("2026-05-example", {**copy.deepcopy(GOOD), **changes})

    def source(self, **changes):
        return self.errors(sources=[{**GOOD["sources"][0], **changes}])

    def test_good_entry(self):
        self.assertEqual(self.errors(), [])

    def test_wrong_types_are_reported_not_raised(self):
        for key in build.FIELDS:
            for value in (5, "", [], ["x"], {"a": 1}, [{"a": 1}]):
                if (key, value) not in (("lessons", ["x"]), ("cves", []), ("techniques", []), ("timeline", []), ("updates", [])):
                    with self.subTest(key=key, value=value):
                        self.assertTrue(self.errors(**{key: value}))

    def test_bad_urls(self):
        for url in ("http://example.com", "javascript:alert(1)", "https://cisa.gov@evil.example/x",
                    "https://[oops/", "https://example.com:99999/", "https://a b.com/", 5):
            with self.subTest(url=url):
                self.assertTrue(self.source(url=url))

    def test_hidden_characters(self):
        for char in "\x01\u202e\u200b\ufffe":
            self.assertTrue(self.errors(title=f"a{char}b"))

    def test_entry_text_is_escaped(self):
        entry = {**copy.deepcopy(GOOD), "slug": "2026-05-example", "logo": None, "title": "<script>x</script>"}
        for html in (build.incident_page(entry), build.index_page([entry]), build.feed([entry])):
            self.assertNotIn("<script>", html)


class Logos(unittest.TestCase):
    def test_only_real_png_files(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(build, "ROOT", Path(folder)):
            logos = Path(folder, "logos")
            logos.mkdir()
            (logos / "good.png").write_bytes(b"\x89PNG\r\n\x1a\n")
            (logos / "page.png").write_text("<script>")
            (logos / "vector.svg").write_text("<svg/>")
            (logos / "link.png").symlink_to(logos / "good.png")
            self.assertEqual(build.find_logo("good"), "good.png")
            for name in ("page", "vector", "link", "missing"):
                self.assertIsNone(build.find_logo(name))


if __name__ == "__main__":
    unittest.main()
