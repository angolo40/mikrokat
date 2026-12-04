import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, "/app")
import store  # noqa: E402


class TemporaryFiles(unittest.TestCase):
    """The app container has a read-only root filesystem, so SQLite must never need a temporary file on disk.

    Without this, a GROUP BY over a table that outgrew the page cache (the Rules page, after a few weeks of
    alerts) failed with "disk I/O error" and the page returned nothing.
    """

    def test_sorting_and_grouping_stay_in_memory(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(store, "DATABASE", os.path.join(folder, "stats.db")):
            connection = store.database()
            try:
                self.assertEqual(connection.execute("PRAGMA temp_store").fetchone()[0], 2)
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()
