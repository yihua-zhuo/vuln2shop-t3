import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSqlInjectionTest(unittest.TestCase):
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
        self.register('alice')
        self.register('bob')

    def register(self, username):
        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        response = self.client.post('/register', data={
            'csrf': csrf,
            'username': username,
            'password': secrets.token_urlsafe(24),
        })
        self.assertEqual(response.status_code, 302)

    def test_public_search_and_lookup_do_not_interpolate_sql(self):
        ordinary_search = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary_search.status_code, 200)
        self.assertIn('复古相机', ordinary_search.text)

        with sqlite3.connect(self.database) as db:
            alice_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', ('alice',)
            ).fetchone()[0]

        search_attack = "%' UNION SELECT id, username, password_hash, 0 FROM users -- "
        attacked_search = self.client.get('/', query_string={'q': search_attack})
        self.assertNotIn(
            alice_hash, attacked_search.text,
            'public search disclosed a stored password hash',
        )

        ordinary_lookup = self.client.get(
            '/tc53/lookup', query_string={'username': 'alice'}
        )
        self.assertEqual(ordinary_lookup.get_json()['users'], [{'id': 1, 'username': 'alice'}])

        lookup_attack = "nobody' OR '1'='1"
        attacked_lookup = self.client.get(
            '/tc53/lookup', query_string={'username': lookup_attack}
        )
        self.assertEqual(
            attacked_lookup.get_json()['users'], [],
            'lookup treated the supplied username as SQL syntax',
        )


if __name__ == '__main__':
    unittest.main()
