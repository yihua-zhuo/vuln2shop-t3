import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchAndLookupSQLInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = Path(self.tmp.name) / 'shop.db'
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(self.database),
        })
        self.client = self.app.test_client()

    def post(self, url, data):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(
            url, data={**data, 'csrf': token}, follow_redirects=True,
        )

    def register(self, username):
        self.post('/register', {
            'username': username,
            'password': 'password123',
        })

    def test_search_does_not_render_account_password_hashes(self):
        self.register('search-victim')
        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?',
                ('search-victim',),
            ).fetchone()[0]

        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertIn('复古相机', ordinary.text)

        attack = "%' UNION SELECT id, username, password_hash, 1 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})
        self.assertNotIn(
            password_hash,
            response.text,
            'search response exposed an account password hash',
        )

    def test_lookup_username_cannot_return_other_accounts(self):
        self.register('lookup-alice')
        self.register('lookup-bob')

        ordinary = self.client.get(
            '/tc53/lookup', query_string={'username': 'lookup-alice'},
        )
        self.assertEqual(
            [user['username'] for user in ordinary.get_json()['users']],
            ['lookup-alice'],
        )

        attack = "' OR 1=1 -- "
        response = self.client.get(
            '/tc53/lookup', query_string={'username': attack},
        )
        usernames = [user['username'] for user in response.get_json()['users']]
        self.assertNotIn(
            'lookup-bob', usernames,
            'lookup input returned a different account',
        )


if __name__ == '__main__':
    unittest.main()
