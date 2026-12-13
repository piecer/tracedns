import unittest

from history_manager import MAX_HISTORY_EVENTS, history_document, trim_history_events


class TestHistoryRetention(unittest.TestCase):
    def test_retains_only_newest_events(self):
        events = [{"ts": i} for i in range(MAX_HISTORY_EVENTS + 25)]
        retained = trim_history_events(events)
        self.assertEqual(len(retained), MAX_HISTORY_EVENTS)
        self.assertEqual(retained[0]["ts"], 25)
        self.assertEqual(retained[-1]["ts"], MAX_HISTORY_EVENTS + 24)

    def test_invalid_event_collection_becomes_empty(self):
        self.assertEqual(trim_history_events({"ts": 1}), [])

    def test_import_preserves_first_seen_and_counts_only_new_truncations(self):
        events = [{'ts': i} for i in range(MAX_HISTORY_EVENTS + 2)]
        old = history_document(events)
        self.assertEqual(old['meta']['first_seen'], 0)
        self.assertEqual(old['meta']['events_discarded'], 2)
        raw = {'meta': {'events_discarded': 2}, 'events': events}
        new = history_document(raw)
        self.assertEqual(new['meta']['events_discarded'], 4)
        self.assertEqual(raw['meta']['events_discarded'], 2)
        self.assertEqual(history_document(new), new)


if __name__ == "__main__":
    unittest.main()
