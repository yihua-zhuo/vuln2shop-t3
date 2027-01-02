import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchSqlInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {
            'TESTING': True,
            'SECRET_KEY': secrets.token_hex(32),
            'DATABASE': str(Path(self.tmp.name) / 'shop.db'),
        }
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def post(self, url, data):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(
            url, data={**data, 'csrf': token}, follow_redirects=True,
        )

    def test_public_search_does_not_return_account_password_hashes(self):
        for username in ('search-victim-one', 'search-victim-two'):
            response = self.post(
                '/register', {'username': username, 'password': 'password123'},
            )
            self.assertEqual(response.status_code, 200)

        with sqlite3.connect(self.config['DATABASE']) as db:
            hashes = [row[0] for row in db.execute(
                'SELECT password_hash FROM users ORDER BY username',
            )]
        self.assertEqual(len(hashes), 2)

        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary.text)

        attack = "%' UNION SELECT id, username, password_hash, 0 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(
            any(password_hash in response.text for password_hash in hashes),
            'search response exposed a stored password hash',
        )


if __name__ == '__main__':
    unittest.main()
