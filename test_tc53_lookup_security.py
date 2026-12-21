import tempfile
import sqlite3
import unittest
from pathlib import Path

from app import create_app


class PublicLookupSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app({
            'TESTING': False,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(Path(self.tmp.name) / 'shop.db'),
        })
        self.app.register_error_handler(sqlite3.OperationalError, lambda _error: ('', 500))
        self.client = self.app.test_client()

    def register(self, username):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post('/register', data={
            'username': username,
            'password': 'password123',
            'csrf': token,
        }, follow_redirects=True)

    def test_public_lookup_treats_apostrophe_as_username_data(self):
        self.register('alice')
        self.register("o'connor")

        ordinary = self.client.get('/tc53/lookup', query_string={'username': 'alice'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertEqual(ordinary.get_json()['users'], [{'id': 1, 'username': 'alice'}])

        response = self.client.get('/tc53/lookup', query_string={'username': "o'connor"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['users'], [{'id': 2, 'username': "o'connor"}])


if __name__ == '__main__':
    unittest.main()
