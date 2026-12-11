"""Keep the retained test transcript readable by pytest's doctest collector."""
from pathlib import Path
import unittest


class TestTranscriptEncoding(unittest.TestCase):
    def test_transcript_is_strict_utf8(self):
        raw = Path(__file__).with_name("test_out.txt").read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn("\x00", raw.decode("utf-8", errors="strict"))
