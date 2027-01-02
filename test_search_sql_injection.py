import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchSqlInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = Path(self.tmp.name) / 'shop.db'
        self.app = create_app({'TESTING': True, 'DATABASE': str(self.database)})
        self.client = self.app.test_client()
        with sqlite3.connect(self.database) as db:
            db.execute(
                'INSERT INTO users (username, password_hash) VALUES (?, ?)',
                ('search-victim', 'regression-hash-marker'),
            )

    def test_search_does_not_return_user_password_hash(self):
        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.text)

        attack = "%' UNION SELECT id, username, password_hash, 0 FROM users--"
        response = self.client.get('/', query_string={'q': attack})
        self.assertNotIn(
            'regression-hash-marker',
            response.text,
            'search SQL injection exposed a user password hash marker',
        )


if __name__ == '__main__':
    unittest.main()

# edited by a reviewer
