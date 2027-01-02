import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchPasswordHashSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / 'shop.db')
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': self.database,
        })
        self.client = self.app.test_client()

    def post(self, url, data=None):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(
            url, data={**(data or {}), 'csrf': token}, follow_redirects=True
        )

    def test_search_does_not_disclose_password_hashes(self):
        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.text)

        username = 'hash_probe_account'
        password = 'password123'
        self.assertEqual(self.post('/register', {
            'username': username,
            'password': password,
        }).status_code, 200)
        self.assertEqual(self.post('/login', {
            'username': username,
            'password': password,
        }).status_code, 200)
        self.assertEqual(self.post('/logout').status_code, 200)

        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', (username,)
            ).fetchone()[0]

        attack = "' UNION SELECT id, username, password_hash, 0 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(
            password_hash,
            response.text,
            'unauthenticated search exposed an account password hash',
        )


if __name__ == '__main__':
    unittest.main()
