import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSearchSqlInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        database = str(Path(self.tmp.name) / 'shop.db')
        self.app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only',
                               'DATABASE': database})
        self.client = self.app.test_client()

    def test_public_search_does_not_expose_account_password_hash(self):
        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']

        username = 'search_probe_' + secrets.token_hex(8)
        password = secrets.token_urlsafe(18)
        registration = self.client.post('/register', data={
            'username': username,
            'password': password,
            'csrf': csrf,
        })
        self.assertEqual(registration.status_code, 302)

        with sqlite3.connect(self.app.config['DATABASE']) as database:
            row = database.execute(
                'SELECT password_hash FROM users WHERE username = ?', (username,),
            ).fetchone()
        self.assertIsNotNone(row)
        password_hash = row[0]

        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.text)

        attack = "' UNION SELECT 999, username, password_hash, 0 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(
            password_hash, response.text,
            'public search exposed a stored password hash',
        )


if __name__ == '__main__':
    unittest.main()
