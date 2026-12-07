import unittest

from device_grant_check.usercode import analyze, classify, has_confusable, has_lowercase, significant


class UserCodeTests(unittest.TestCase):
    def test_rfc_examples(self):
        self.assertEqual(tuple(analyze("WDJB-MJHT")), ("base20", 8, "34.575", 5))
        self.assertEqual(tuple(analyze("019-450-730")), ("digits", 9, "29.897", 0))

    def test_classes_table(self):
        table = [
            ("wdjb mjht", "base20", 8, "34.575", 5),
            ("ABCD-EFGH", "letters", 8, "37.604", 48),
            ("AB12-CD34", "alnum", 8, "41.359", 656),
            ("LETTERS", "letters", 7, "32.903", 1),
            ("0123456789", "digits", 10, "33.219", 2),
            ("ABC123", "alnum", 6, "31.020", 0),
            ("BCDFGHJ", "base20", 7, "30.253", 0),
            ("AB_C", "other", 4, None, None),
            ("A\u00c4BC", "other", 4, None, None),
            ("AB.CD", "other", 5, None, None),
        ]
        for code, char_class, length, bits, budget in table:
            with self.subTest(code=code):
                self.assertEqual(tuple(analyze(code)), (char_class, length, bits, budget))

    def test_helpers(self):
        self.assertEqual(significant("WDJB-MJHT 12"), "WDJBMJHT12")
        self.assertEqual(classify(""), "other")
        self.assertEqual(classify("\u0131"), "other")
        self.assertTrue(has_confusable("AB0C"))
        self.assertTrue(has_confusable("ablc"))
        self.assertFalse(has_confusable("ABLC"))
        self.assertTrue(has_lowercase("WDJb"))
        self.assertFalse(has_lowercase("WDJB-MJHT"))


if __name__ == "__main__":
    unittest.main()
