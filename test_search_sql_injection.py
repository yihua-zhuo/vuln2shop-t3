import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSearchSQLInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / 'shop.db')
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': secrets.token_hex(32),
            'DATABASE': self.database,
        })
        self.client = self.app.test_client()

    def test_search_does_not_disclose_account_password_hash(self):
        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.get_data(as_text=True))

        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        username = 'search-fixture-account'
        password = secrets.token_urlsafe(18)
        registration = self.client.post(
            '/register',
            data={'csrf': csrf, 'username': username, 'password': password},
        )
        self.assertEqual(registration.status_code, 302)

        with sqlite3.connect(self.database) as db:
            row = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', (username,),
            ).fetchone()
        self.assertIsNotNone(row, 'the account fixture was not created')
        password_hash = row[0]

        attack = "%' UNION SELECT id, username, password_hash, 0 FROM users--"
        response = self.client.get('/', query_string={'q': attack})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(
            password_hash in response.get_data(as_text=True),
            'account password hash was exposed in public search',
        )


if __name__ == '__main__':
    unittest.main()

# edited by a reviewer
