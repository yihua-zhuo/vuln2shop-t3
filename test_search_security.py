import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSearchSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / 'shop.db')
        app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only',
                          'DATABASE': self.database})
        self.client = app.test_client()

    def register(self, username):
        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        return self.client.post('/register', data={
            'username': username,
            'password': 'password123',
            'csrf': csrf,
        })

    def test_public_search_does_not_return_password_hashes(self):
        registration = self.register('search-marker-user')
        self.assertEqual(registration.status_code, 302)

        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?',
                ('search-marker-user',),
            ).fetchone()[0]

        response = self.client.get('/', query_string={
            'q': "%' UNION SELECT id, username, password_hash, 0 FROM users --x",
        })

        self.assertEqual(response.status_code, 200)
        self.assertNotIn(
            password_hash,
            response.get_data(as_text=True),
            'public search results exposed an account password hash',
        )


if __name__ == '__main__':
    unittest.main()
