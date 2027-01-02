import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        config = {'TESTING': True, 'SECRET_KEY': 'test-only',
                  'DATABASE': str(Path(self.tmp.name) / 'shop.db')}
        self.client = create_app(config).test_client()

    def post(self, url, data=None):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(url, data={**(data or {}), 'csrf': token},
                                follow_redirects=True)

    def sign_in(self):
        self.post('/register', {'username': 'search-user', 'password': 'password123'})
        self.post('/login', {'username': 'search-user', 'password': 'password123'})

    def test_signed_in_search_escapes_query_markup(self):
        self.sign_in()

        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary.text)

        response = self.client.get('/', query_string={'q': '<em>marker</em>'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('搜索关键词：&lt;em&gt;marker&lt;/em&gt;', response.text)


if __name__ == '__main__':
    unittest.main()
