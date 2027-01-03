"""A republished site replaces its older version in every feed (task 0f63, 1.1.2027).

Found live: the PC republished fox681737.byte, the Ultrabook and the phone B kept the old card (and the old page) in their
feed for good, because feed cards never expire and deleting a Share only deletes it on the own device.

python -I -X utf8 -m unittest tests.test_site_supersede -v
"""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import shares  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402

HAS_CARD = shares.sel is not None


def page(store, text, topics, at):
    with mock.patch.object(shares.time, "time", return_value=at):
        b = shares.Builder(store, "public")
        b.start("index.html", "text/html")
        b.write(f"<h1>{text}</h1>".encode())
        sid = b.finish("shop.byte", text, topics=topics)
    return store.items[sid]["card"]


@unittest.skipUnless(HAS_CARD, "BYTE Search card module not present")
class Supersede(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.host = shares.Store(os.path.join(self.d, "host"), SigningKey())
        self.other = shares.Store(os.path.join(self.d, "other"), SigningKey())
        self.visitor = shares.Store(os.path.join(self.d, "visitor"), SigningKey())
        now = time.time()
        self.v1 = page(self.host, "first version", ["site", "site:shop"], now - 100)
        self.v2 = page(self.host, "second version", ["site", "site:shop"], now - 10)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def feed(self):
        return {shares.card_share_id(v["card"]) for v in self.visitor.items.values() if v["state"] == "feed"}

    def test_site_of_reads_the_signed_topic(self):
        self.assertEqual(shares.site_of(self.v1), "shop")
        self.assertIsNone(shares.site_of({"topics": ["site"]}))
        self.assertIsNone(shares.site_of({}))

    def test_new_version_replaces_the_old_card(self):
        self.assertTrue(self.visitor.add_card(self.v1))
        self.assertTrue(self.visitor.add_card(self.v2))
        self.assertEqual(self.feed(), {shares.card_share_id(self.v2)})

    def test_old_card_arriving_later_is_refused(self):
        self.assertTrue(self.visitor.add_card(self.v2))
        self.assertFalse(self.visitor.add_card(self.v1))
        self.assertEqual(self.feed(), {shares.card_share_id(self.v2)})

    def test_another_host_with_the_same_site_topic_stays(self):
        foreign = page(self.other, "someone else", ["site", "site:shop"], time.time())
        self.assertTrue(self.visitor.add_card(self.v1))
        self.assertTrue(self.visitor.add_card(foreign))
        self.assertEqual(self.feed(), {shares.card_share_id(self.v1), shares.card_share_id(foreign)})

    def test_cards_without_a_site_topic_are_untouched(self):
        a = page(self.host, "a song list", ["music"], time.time() - 50)
        b = page(self.host, "another list", ["music"], time.time() - 5)
        self.assertTrue(self.visitor.add_card(a))
        self.assertTrue(self.visitor.add_card(b))
        self.assertEqual(self.feed(), {shares.card_share_id(a), shares.card_share_id(b)})

    def test_a_saved_old_version_stays_saved(self):
        self.assertTrue(self.visitor.add_card(self.v1))
        sid1 = shares.card_share_id(self.v1)
        self.visitor.items[sid1]["state"] = "saved"            # the visitor kept it on purpose
        self.assertTrue(self.visitor.add_card(self.v2))
        self.assertEqual(self.visitor.items[sid1]["state"], "saved")


if __name__ == "__main__":
    unittest.main()
