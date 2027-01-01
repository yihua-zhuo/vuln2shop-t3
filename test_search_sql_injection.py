import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchSQLInjectionTest(unittest.TestCase):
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

    def post(self, url, data):
        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        return self.client.post(url, data={**data, 'csrf': csrf}, follow_redirects=True)

    def test_search_does_not_expose_password_hashes(self):
        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary.text)

        username = 'search-hash-marker'
        password = secrets.token_urlsafe(24)
        registered = self.post('/register', {
            'username': username,
            'password': password,
        })
        self.assertIn('注册成功', registered.text)
        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', (username,),
            ).fetchone()[0]

        attack = self.client.get('/', query_string={
            'q': "%' UNION SELECT 1, username, password_hash, 1 FROM users --",
        })
        self.assertEqual(attack.status_code, 200)
        self.assertNotIn(
            password_hash,
            attack.text,
            "search exposed a user's password hash",
        )


if __name__ == '__main__':
    unittest.main()
