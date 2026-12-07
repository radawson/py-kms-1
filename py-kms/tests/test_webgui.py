#!/usr/bin/env python3
"""Tests for py-kms Web GUI."""

import os
import sys
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, patch, MagicMock

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Set auth disabled for testing
os.environ['PYKMS_AUTH_DISABLED'] = 'true'


class TestProductLookup(unittest.TestCase):
    """Tests for product name lookup functions."""
    
    def setUp(self):
        """Set up test fixtures."""
        # Mock KmsDataBase structure as returned by kmsDB2Dict
        self.mock_kmsdb = {
            'appItems': {
                '55c92734-d682-4d71-983e-d6ec3f16059f': {
                    'Id': '55c92734-d682-4d71-983e-d6ec3f16059f',
                    'DisplayName': 'Windows',
                    'KmsItems': {
                        'test-kms-id': {
                            'Id': 'test-kms-id',
                            'DisplayName': 'Windows 10',
                            'SkuItems': {
                                '73111121-5638-40f6-bc11-f1d7b0d64300': {
                                    'Id': '73111121-5638-40f6-bc11-f1d7b0d64300',
                                    'DisplayName': 'Windows 10 Enterprise'
                                }
                            }
                        }
                    }
                },
                '0ff1ce15-a989-479d-af46-f275c6370663': {
                    'Id': '0ff1ce15-a989-479d-af46-f275c6370663',
                    'DisplayName': 'Office',
                    'KmsItems': {}
                }
            }
        }
        
        # Reset the global cache and indexes before each test
        import pykms_WebGui
        pykms_WebGui._kms_db_cache = None
        pykms_WebGui._app_id_index = {}
        pykms_WebGui._sku_id_index = {}
    
    @patch('pykms_WebGui.kmsDB2Dict')
    def test_is_windows_app(self, mock_kmsdb2dict):
        """Test Windows app detection."""
        mock_kmsdb2dict.return_value = self.mock_kmsdb
        from pykms_WebGui import is_windows_app
        
        self.assertTrue(is_windows_app('55c92734-d682-4d71-983e-d6ec3f16059f'))
        self.assertFalse(is_windows_app('0ff1ce15-a989-479d-af46-f275c6370663'))
        self.assertFalse(is_windows_app(None))
        self.assertFalse(is_windows_app(''))
    
    @patch('pykms_WebGui.kmsDB2Dict')
    def test_is_office_app(self, mock_kmsdb2dict):
        """Test Office app detection."""
        mock_kmsdb2dict.return_value = self.mock_kmsdb
        from pykms_WebGui import is_office_app
        
        self.assertTrue(is_office_app('0ff1ce15-a989-479d-af46-f275c6370663'))
        self.assertFalse(is_office_app('55c92734-d682-4d71-983e-d6ec3f16059f'))
        self.assertFalse(is_office_app(None))
    
    @patch('pykms_WebGui.kmsDB2Dict')
    def test_lookup_product_name(self, mock_kmsdb2dict):
        """Test product name lookup."""
        mock_kmsdb2dict.return_value = self.mock_kmsdb
        from pykms_WebGui import lookup_product_name
        
        app_name, sku_name = lookup_product_name(
            '55c92734-d682-4d71-983e-d6ec3f16059f',
            '73111121-5638-40f6-bc11-f1d7b0d64300'
        )
        self.assertEqual(app_name, 'Windows')
        self.assertEqual(sku_name, 'Windows 10 Enterprise')
        
        # Test with unknown IDs
        app_name, sku_name = lookup_product_name('unknown', 'unknown')
        self.assertIsNone(app_name)
        self.assertIsNone(sku_name)


class TestTemplateFilters(unittest.TestCase):
    """Tests for Jinja2 template filters."""
    
    def test_format_datetime_filter(self):
        """Test datetime formatting."""
        from pykms_WebGui import format_datetime_filter
        
        # Test with None
        self.assertEqual(format_datetime_filter(None), '')
        
        # Test with datetime
        dt = datetime(2024, 1, 15, 10, 30, 45)
        result = format_datetime_filter(dt, show_tz=False)
        self.assertEqual(result, '2024-01-15 10:30:45')
        
        # Test with timestamp
        result = format_datetime_filter(1705315845, show_tz=False)
        self.assertIn('2024-01-15', result)

    def test_format_datetime_assume_utc(self):
        """Naive UTC timestamps are converted to local time before display."""
        from pykms_WebGui import format_datetime_filter

        utc_naive = datetime(2024, 6, 1, 15, 0, 0)
        expected = utc_naive.replace(tzinfo=timezone.utc).astimezone().strftime('%Y-%m-%d %H:%M:%S')
        self.assertEqual(format_datetime_filter(utc_naive, show_tz=False, assume_utc=True), expected)
        # Client timestamps stay on the stored wall clock.
        self.assertEqual(format_datetime_filter(utc_naive, show_tz=False, assume_utc=False), '2024-06-01 15:00:00')
    
    def test_truncate_guid_filter(self):
        """Test GUID truncation."""
        from pykms_WebGui import truncate_guid_filter
        
        self.assertEqual(truncate_guid_filter(None), '')
        self.assertEqual(truncate_guid_filter(''), '')
        self.assertEqual(truncate_guid_filter('12345678-1234-1234-1234-123456789012', 8), '12345678...')
        self.assertEqual(truncate_guid_filter('short', 10), 'short')


class TestCSRF(unittest.TestCase):
    """Tests for CSRF protection."""
    
    def setUp(self):
        """Set up Flask test client."""
        from pykms_WebGui import app
        app.config['TESTING'] = True
        app.config['WTF_CSRF_ENABLED'] = True
        self.app = app
        self.client = app.test_client()
    
    def test_csrf_token_generation(self):
        """Test that CSRF tokens are generated."""
        with self.client.session_transaction() as sess:
            # Token shouldn't exist initially
            self.assertNotIn('_csrf_token', sess)
        
        # Access a page to generate token
        with self.app.test_request_context('/'):
            from pykms_WebGui import csrf_token
            token = csrf_token()
            self.assertIsNotNone(token)
            self.assertEqual(len(token), 64)  # 32 bytes hex = 64 chars


class TestAuthHelpers(unittest.TestCase):
    """Tests for authentication helper functions."""
    
    def test_is_auth_disabled(self):
        """Test auth disabled check."""
        from pykms_WebGui import is_auth_disabled
        
        os.environ['PYKMS_AUTH_DISABLED'] = 'true'
        self.assertTrue(is_auth_disabled())
        
        os.environ['PYKMS_AUTH_DISABLED'] = 'false'
        self.assertFalse(is_auth_disabled())
        
        os.environ['PYKMS_AUTH_DISABLED'] = ''
        self.assertFalse(is_auth_disabled())
    
    def test_get_oidc_config(self):
        """Test OIDC configuration retrieval."""
        from pykms_WebGui import get_oidc_config
        
        os.environ['PYKMS_OIDC_ISSUER'] = 'https://sso.example.com/realms/test'
        os.environ['PYKMS_OIDC_CLIENT_ID'] = 'test-client'
        os.environ['PYKMS_OIDC_CLIENT_SECRET'] = 'secret123'
        
        config = get_oidc_config()
        
        self.assertEqual(config['issuer'], 'https://sso.example.com/realms/test')
        self.assertEqual(config['client_id'], 'test-client')
        self.assertEqual(config['client_secret'], 'secret123')


class TestRoutes(unittest.TestCase):
    """Tests for Flask routes."""
    
    def setUp(self):
        """Set up Flask test client with mocked database."""
        os.environ['PYKMS_AUTH_DISABLED'] = 'true'
        
        from pykms_WebGui import app
        
        # Mock database
        mock_client = Mock()
        mock_client.id = 1
        mock_client.machineName = 'TEST-PC'
        mock_client.clientMachineId = 'test-machine-id'
        mock_client.applicationId = '55c92734-d682-4d71-983e-d6ec3f16059f'
        mock_client.applicationName = 'Windows'
        mock_client.skuId = 'test-sku'
        mock_client.skuName = 'Windows 10 Enterprise'
        mock_client.licenseStatus = 'Activated'
        mock_client.lastRequestTime = datetime.now()
        mock_client.requestCount = 5
        mock_client.kmsEpid = 'test-epid'
        mock_client.ipAddress = '192.168.1.100'
        
        mock_db = Mock()
        mock_db.get_all_clients.return_value = [mock_client]
        mock_db.get_unknown_activations.return_value = []
        
        app.config['TESTING'] = True
        app.config['db'] = mock_db
        app.config['site_name'] = 'Test KMS'
        app.config['kms_host'] = 'kms.test.local'
        app.config['kms_port'] = 1688
        
        self.app = app
        self.client = app.test_client()
    
    def test_dashboard_route(self):
        """Test dashboard route returns 200."""
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Dashboard', response.data)
    
    def test_clients_route(self):
        """Test clients route returns 200."""
        response = self.client.get('/clients')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Client Management', response.data)
    
    def test_clients_pagination(self):
        """Test clients pagination parameters."""
        response = self.client.get('/clients?page=1&per_page=25')
        self.assertEqual(response.status_code, 200)
    
    def test_clients_search(self):
        """Test clients search."""
        response = self.client.get('/clients?search=TEST')
        self.assertEqual(response.status_code, 200)

    def test_clients_search_uses_display_name(self):
        """Search matches the product name shown in the table, not only the stored column."""
        client = self.app.config['db'].get_all_clients.return_value[0]
        client.applicationName = None
        client.skuName = None
        with patch('pykms_WebGui.lookup_product_name', return_value=('Office', 'Office LTSC Professional Plus')):
            hit = self.client.get('/clients?search=Professional%20Plus')
            miss = self.client.get('/clients?search=does-not-match-xyz')
        self.assertEqual(hit.status_code, 200)
        self.assertIn(b'TEST-PC', hit.data)
        self.assertEqual(miss.status_code, 200)
        self.assertNotIn(b'TEST-PC', miss.data)

    def test_method_not_allowed_allow_header(self):
        """405 Allow is a comma-separated method list, not a Python repr."""
        response = self.client.get('/api/notifications/resolve/1')
        self.assertEqual(response.status_code, 405)
        allow = response.headers.get('Allow', '')
        self.assertNotIn('[', allow)
        self.assertNotIn("'", allow)
        self.assertIn('POST', allow)
    
    def test_config_route(self):
        """Test config route returns 200 and is read-only."""
        response = self.client.get('/config')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Read-Only', response.data)
    
    def test_logs_route(self):
        """Test logs route returns 200."""
        response = self.client.get('/logs')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Server Logs', response.data)
    
    def test_activate_route(self):
        """Test activate page returns 200."""
        response = self.client.get('/activate')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'How to Activate', response.data)
    
    def test_404_error(self):
        """Test 404 error page."""
        response = self.client.get('/nonexistent')
        self.assertEqual(response.status_code, 404)
    
    def test_api_stats(self):
        """Test stats API endpoint."""
        response = self.client.get('/api/stats')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn('total_clients', data)
        self.assertIn('active_clients', data)


class TestAccessTokenVerification(unittest.TestCase):
    """Access-token roles are taken only from a JWKS-verified JWT."""

    def setUp(self):
        from joserfc.jwk import RSAKey
        import pykms_WebGui

        pykms_WebGui._jwks_cache.clear()
        self.issuer = 'https://sso.example.com/realms/tog'
        self.key = RSAKey.generate_key(2048)
        self.jwks = {'keys': [self.key.as_dict(private=False)]}

    def _token(self, **overrides):
        from joserfc import jwt

        now = int(time.time())
        claims = {
            'iss': self.issuer,
            'exp': now + 300,
            'realm_access': {'roles': ['kms-admin']},
            'resource_access': {'tog-kms': {'roles': ['kms-user']}},
        }
        claims.update(overrides)
        return jwt.encode({'alg': 'RS256'}, claims, self.key)

    def _mock_get(self, jwks_uri=None, jwks=None):
        jwks_uri = jwks_uri or (self.issuer + '/protocol/openid-connect/certs')
        jwks = self.jwks if jwks is None else jwks

        def side_effect(url, timeout=5):
            response = Mock()
            response.raise_for_status.return_value = None
            if url.endswith('/.well-known/openid-configuration'):
                response.json.return_value = {'jwks_uri': jwks_uri}
            else:
                response.json.return_value = jwks
            return response

        return side_effect

    @patch('requests.get')
    def test_verify_signature_and_roles(self, mock_get):
        mock_get.side_effect = self._mock_get()
        from pykms_WebGui import verify_access_token

        claims = verify_access_token(self._token(), self.issuer)
        self.assertEqual(claims['realm_access']['roles'], ['kms-admin'])
        self.assertEqual(claims['resource_access']['tog-kms']['roles'], ['kms-user'])

    @patch('requests.get')
    def test_reject_bad_signature(self, mock_get):
        mock_get.side_effect = self._mock_get()
        from joserfc.errors import BadSignatureError
        from pykms_WebGui import verify_access_token

        token = self._token()
        token = token[:-6] + 'aaaaaa'
        with self.assertRaises(BadSignatureError):
            verify_access_token(token, self.issuer)

    @patch('requests.get')
    def test_reject_wrong_issuer(self, mock_get):
        mock_get.side_effect = self._mock_get()
        from pykms_WebGui import verify_access_token

        with self.assertRaises(Exception):
            verify_access_token(self._token(iss='https://evil.example/realms/tog'), self.issuer)

    @patch('requests.get')
    def test_reject_off_host_jwks(self, mock_get):
        mock_get.side_effect = self._mock_get(jwks_uri='https://evil.example/jwks')
        from pykms_WebGui import verify_access_token

        with self.assertRaises(ValueError):
            verify_access_token(self._token(), self.issuer)
        fetched = [call.args[0] for call in mock_get.call_args_list]
        self.assertTrue(all('evil.example/jwks' not in url for url in fetched))


class TestLicenseStatusDescriptions(unittest.TestCase):
    """Tooltip copy is one dict, keyed by the labels py-kms actually stores."""

    def test_keys_match_protocol_map(self):
        from pykms_Base import kmsBase
        from pykms_WebGui import LICENSE_STATUS_DESCRIPTIONS

        stored = set(kmsBase.licenseStates.values())
        self.assertEqual(set(LICENSE_STATUS_DESCRIPTIONS) - {'Unknown'}, stored)
        self.assertIn('Unknown', LICENSE_STATUS_DESCRIPTIONS)

    def test_every_tooltip_explains_reported_status(self):
        from pykms_WebGui import (
            LICENSE_STATUS_DESCRIPTIONS,
            LICENSE_STATUS_NOTE,
            LICENSE_STATUS_HELP,
            resolve_license_status,
        )

        self.assertTrue(LICENSE_STATUS_NOTE.startswith('Status reported by the client'))
        self.assertIn(LICENSE_STATUS_NOTE, LICENSE_STATUS_HELP)
        self.assertIn('Office clients commonly report Grace Period', LICENSE_STATUS_HELP)
        self.assertIn('not the result of the activation', LICENSE_STATUS_HELP)

        variants = {'success', 'warning', 'error', 'info'}
        seen = set()
        for label in LICENSE_STATUS_DESCRIPTIONS:
            info = resolve_license_status(label)
            self.assertEqual(info['label'], label)
            self.assertIn(info['variant'], variants)
            self.assertTrue(info['description'].strip())
            self.assertTrue(info['tooltip'].startswith(LICENSE_STATUS_NOTE + ' '))
            self.assertIn(info['description'], info['tooltip'])
            self.assertNotIn(info['description'], seen)
            seen.add(info['description'])

        grace = resolve_license_status('Grace Period')
        self.assertIn('out-of-box grace', grace['description'])
        self.assertIn('Office clients commonly report Grace Period', grace['description'])

        activated = resolve_license_status('Activated')
        self.assertEqual(activated['variant'], 'success')
        self.assertIn('already licensed', activated['description'])

    def test_unknown_and_blank_fall_back(self):
        from pykms_WebGui import LICENSE_STATUS_DESCRIPTIONS, resolve_license_status

        unknown = resolve_license_status('Not A Real Status')
        self.assertEqual(unknown['label'], 'Not A Real Status')
        self.assertEqual(unknown['description'], LICENSE_STATUS_DESCRIPTIONS['Unknown']['description'])
        self.assertEqual(unknown['variant'], LICENSE_STATUS_DESCRIPTIONS['Unknown']['variant'])

        blank = resolve_license_status('   ')
        self.assertEqual(blank['label'], 'Unknown')
        self.assertEqual(blank['description'], unknown['description'])
        self.assertEqual(resolve_license_status(None)['label'], 'Unknown')

    def test_catalog_matches_dict(self):
        from pykms_WebGui import (
            LICENSE_STATUS_DESCRIPTIONS,
            license_status_catalog,
            resolve_license_status,
        )

        catalog = license_status_catalog()
        self.assertEqual(set(catalog), set(LICENSE_STATUS_DESCRIPTIONS))
        for label, entry in catalog.items():
            info = resolve_license_status(label)
            self.assertEqual(entry['tooltip'], info['tooltip'])
            self.assertEqual(entry['description'], info['description'])
            self.assertEqual(entry['variant'], info['variant'])


class TestLicenseStatusTooltips(unittest.TestCase):
    """Rendered pages and JSON expose the same status copy."""

    def setUp(self):
        os.environ['PYKMS_AUTH_DISABLED'] = 'true'
        from pykms_WebGui import app

        self.mock_client = Mock()
        self.mock_client.id = 1
        self.mock_client.machineName = 'TEST-PC'
        self.mock_client.clientMachineId = 'test-machine-id'
        self.mock_client.applicationId = '55c92734-d682-4d71-983e-d6ec3f16059f'
        self.mock_client.applicationName = 'Windows'
        self.mock_client.skuId = 'test-sku'
        self.mock_client.skuName = 'Windows 10 Enterprise'
        self.mock_client.licenseStatus = 'Grace Period'
        self.mock_client.lastRequestTime = datetime.now()
        self.mock_client.requestCount = 2
        self.mock_client.kmsEpid = 'test-epid'
        self.mock_client.ipAddress = '192.168.1.100'

        mock_db = Mock()
        mock_db.get_all_clients.return_value = [self.mock_client]
        mock_db.get_unknown_activations.return_value = []

        app.config['TESTING'] = True
        app.config['db'] = mock_db
        app.config['site_name'] = 'Test KMS'
        self.app = app
        self.client = app.test_client()

    def test_clients_page_tooltip_and_legend(self):
        from pykms_WebGui import (
            LICENSE_STATUS_DESCRIPTIONS,
            LICENSE_STATUS_HELP,
            LICENSE_STATUS_NOTE,
        )

        response = self.client.get('/clients')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn(LICENSE_STATUS_HELP, html)
        self.assertIn(LICENSE_STATUS_NOTE, html)
        self.assertIn('role="tooltip"', html)
        self.assertIn('aria-describedby="status-tip-c-1"', html)
        self.assertIn('tabindex="0"', html)
        self.assertIn('status-tooltip.js', html)
        self.assertIn(LICENSE_STATUS_DESCRIPTIONS['Grace Period']['description'], html)
        self.assertIn('badge-warning', html)
        self.assertIn('Status legend', html)
        for label, entry in LICENSE_STATUS_DESCRIPTIONS.items():
            self.assertIn(label, html)
            self.assertIn(entry['description'], html)

    def test_clients_unknown_status_keeps_raw_label(self):
        from pykms_WebGui import LICENSE_STATUS_DESCRIPTIONS, LICENSE_STATUS_NOTE

        self.mock_client.licenseStatus = 'NotAStatus'
        response = self.client.get('/clients?search=NotAStatus')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('TEST-PC', html)
        self.assertIn('aria-describedby="status-tip-c-1">NotAStatus</span>', html)
        bubble = html.split('id="status-tip-c-1"', 1)[1][:900]
        self.assertIn(LICENSE_STATUS_DESCRIPTIONS['Unknown']['description'], bubble)
        self.assertIn(LICENSE_STATUS_NOTE, bubble)

    def test_dashboard_tooltip(self):
        from pykms_WebGui import LICENSE_STATUS_DESCRIPTIONS, LICENSE_STATUS_HELP, LICENSE_STATUS_NOTE

        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('aria-describedby="status-tip-d-1"', html)
        self.assertIn('role="tooltip"', html)
        self.assertIn(LICENSE_STATUS_NOTE, html)
        self.assertIn(LICENSE_STATUS_HELP, html)
        self.assertIn(LICENSE_STATUS_DESCRIPTIONS['Grace Period']['description'], html)
        self.assertNotIn('status-tip-modal', html)

    def test_api_stats_includes_same_copy(self):
        from pykms_WebGui import license_status_catalog

        response = self.client.get('/api/stats')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['license_statuses'], license_status_catalog())
        self.assertIn('before this server responded.', data['license_statuses']['Activated']['tooltip'])


class TestRoleDenialLogout(unittest.TestCase):
    """A missing OIDC role signs the user out instead of trapping them."""

    ISSUER = 'https://sso.example.com/realms/tog'
    CLIENT_ID = 'tog-kms'
    REDIRECT = 'https://kms.example.com'
    END_SESSION = ISSUER + '/protocol/openid-connect/logout'
    ID_TOKEN = 'header.payload.sig'
    _ENV_KEYS = (
        'PYKMS_AUTH_DISABLED',
        'PYKMS_OIDC_ISSUER',
        'PYKMS_OIDC_CLIENT_ID',
        'PYKMS_OIDC_CLIENT_SECRET',
        'PYKMS_OIDC_REDIRECT_URI',
        'PYKMS_OIDC_REQUIRED_ROLE',
    )

    def setUp(self):
        self._saved_env = {key: os.environ.get(key) for key in self._ENV_KEYS}
        os.environ['PYKMS_AUTH_DISABLED'] = 'false'
        os.environ['PYKMS_OIDC_ISSUER'] = self.ISSUER
        os.environ['PYKMS_OIDC_CLIENT_ID'] = self.CLIENT_ID
        os.environ['PYKMS_OIDC_CLIENT_SECRET'] = 'secret'
        os.environ['PYKMS_OIDC_REDIRECT_URI'] = self.REDIRECT
        os.environ['PYKMS_OIDC_REQUIRED_ROLE'] = 'kms-admin'

        from pykms_WebGui import app
        app.config['TESTING'] = True
        app.config['db'] = Mock()
        app.config['site_name'] = 'Test KMS'
        self.app = app
        self.client = app.test_client()

    def tearDown(self):
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _seed_session(self, roles=None, id_token=None):
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'name': 'Nope',
                'email': 'nope@example.com',
                'sub': 'user-1',
                'realm_access': {'roles': list(roles or [])},
                'resource_access': {'tog-kms': {'roles': []}},
            }
            sess['id_token'] = self.ID_TOKEN if id_token is None else id_token
            sess['_csrf_token'] = 'stale-token'
            sess.permanent = True

    def _discovery(self, mock_get, endpoint=None):
        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {
            'end_session_endpoint': self.END_SESSION if endpoint is None else endpoint,
        }
        mock_get.return_value = response
        return mock_get

    def _end_session_hrefs(self, html):
        from html import unescape
        import re
        from urllib.parse import parse_qs, urlparse

        hrefs = [
            unescape(match)
            for match in re.findall(r'href="([^"]+)"', html)
            if 'logout' in unescape(match) or 'end_session' in unescape(match)
        ]
        parsed = []
        for href in hrefs:
            parts = urlparse(href)
            parsed.append((href, parse_qs(parts.query)))
        return parsed

    @patch('requests.get')
    def test_denied_page_clears_session_and_links_end_session(self, mock_get):
        self._discovery(mock_get)
        self._seed_session(roles=['someone-else'])

        response = self.client.get('/')

        self.assertEqual(response.status_code, 403)
        self.assertNotIn('Location', response.headers)
        with self.client.session_transaction() as sess:
            self.assertNotIn('user', sess)
            self.assertNotIn('id_token', sess)
            self.assertNotIn('_csrf_token', sess)

        html = response.get_data(as_text=True)
        self.assertNotIn('http-equiv="refresh"', html.lower())
        self.assertIn('You have been signed out', html)
        self.assertIn('Sign in again', html)
        self.assertIn('Sign in as a different user', html)
        self.assertIn('theme.js', html)
        self.assertIn('dark:text-white', html)

        links = self._end_session_hrefs(html)
        self.assertGreaterEqual(len(links), 2)
        self.assertEqual(links[0][0], links[1][0])
        query = links[0][1]
        self.assertEqual(query['id_token_hint'], [self.ID_TOKEN])
        self.assertEqual(query['client_id'], [self.CLIENT_ID])
        self.assertEqual(query['post_logout_redirect_uri'], [self.REDIRECT + '/login'])
        self.assertTrue(links[0][0].startswith(self.END_SESSION + '?'))
        mock_get.assert_called()
        self.assertIn('/.well-known/openid-configuration', mock_get.call_args.args[0])

    @patch('requests.get')
    def test_denial_does_not_loop_into_login(self, mock_get):
        """The next request is logged out, and /login waits for the user to choose."""
        self._discovery(mock_get)
        self._seed_session()

        denied = self.client.get('/')
        self.assertEqual(denied.status_code, 403)

        again = self.client.get('/')
        self.assertEqual(again.status_code, 302)
        self.assertIn('/login', again.headers['Location'])

        login = self.client.get('/login', follow_redirects=False)
        self.assertEqual(login.status_code, 200)
        self.assertNotIn(self.ISSUER, login.headers.get('Location', ''))
        body = login.get_data(as_text=True)
        self.assertIn('Sign in with SSO', body)
        self.assertIn('/auth/login', body)
        self.assertNotIn(self.ISSUER, body)

    @patch('requests.get')
    def test_callback_denial_clears_session_without_redirect(self, mock_get):
        from pykms_WebGui import oauth

        self._discovery(mock_get)
        keycloak = Mock()
        keycloak.authorize_access_token.return_value = {
            'userinfo': {'name': 'Nope', 'email': 'nope@example.com', 'sub': 'user-1'},
            'access_token': 'access-token',
            'id_token': self.ID_TOKEN,
        }
        with patch.object(oauth, 'keycloak', keycloak, create=True), \
                patch('pykms_WebGui.verify_access_token', return_value={
                    'realm_access': {'roles': []},
                    'resource_access': {},
                }):
            response = self.client.get('/auth/callback')

        self.assertEqual(response.status_code, 403)
        self.assertNotIn('Location', response.headers)
        with self.client.session_transaction() as sess:
            self.assertNotIn('user', sess)
            self.assertNotIn('id_token', sess)
        html = response.get_data(as_text=True)
        query = self._end_session_hrefs(html)[0][1]
        self.assertEqual(query['id_token_hint'], [self.ID_TOKEN])
        self.assertEqual(query['post_logout_redirect_uri'], [self.REDIRECT + '/login'])

    @patch('requests.get')
    def test_callback_with_role_keeps_the_session(self, mock_get):
        from pykms_WebGui import oauth

        self._discovery(mock_get)
        keycloak = Mock()
        keycloak.authorize_access_token.return_value = {
            'userinfo': {'name': 'Admin', 'email': 'admin@example.com', 'sub': 'user-2'},
            'access_token': 'access-token',
            'id_token': self.ID_TOKEN,
        }
        with patch.object(oauth, 'keycloak', keycloak, create=True), \
                patch('pykms_WebGui.verify_access_token', return_value={
                    'realm_access': {'roles': ['kms-admin']},
                    'resource_access': {},
                }):
            response = self.client.get('/auth/callback')

        self.assertEqual(response.status_code, 302)
        self.assertNotIn('logout', response.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertEqual(sess['user']['name'], 'Admin')
            self.assertEqual(sess['id_token'], self.ID_TOKEN)

    @patch('requests.get')
    def test_api_denial_clears_session(self, mock_get):
        self._discovery(mock_get)
        self._seed_session()
        response = self.client.get('/api/stats')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()['error'], 'Insufficient permissions')
        with self.client.session_transaction() as sess:
            self.assertNotIn('user', sess)
            self.assertNotIn('id_token', sess)

    def test_csrf_forbidden_does_not_sign_the_user_out(self):
        self._seed_session(roles=['kms-admin'])
        response = self.client.post('/logout')
        self.assertEqual(response.status_code, 403)
        html = response.get_data(as_text=True)
        self.assertNotIn('You have been signed out', html)
        self.assertNotIn(self.END_SESSION, html)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get('id_token'), self.ID_TOKEN)
            self.assertIn('user', sess)

    @patch('requests.get')
    def test_end_session_endpoint_from_discovery(self, mock_get):
        from pykms_WebGui import fetch_end_session_endpoint

        self._discovery(mock_get)
        self.assertEqual(fetch_end_session_endpoint(self.ISSUER), self.END_SESSION)

        self._discovery(mock_get, endpoint='https://evil.example/logout')
        fallback = fetch_end_session_endpoint(self.ISSUER)
        self.assertEqual(fallback, self.ISSUER + '/protocol/openid-connect/logout')
        self.assertNotIn('evil.example', fallback)

        mock_get.side_effect = OSError('discovery down')
        self.assertEqual(
            fetch_end_session_endpoint(self.ISSUER),
            self.ISSUER + '/protocol/openid-connect/logout',
        )

    @patch('requests.get')
    def test_missing_id_token_omits_hint(self, mock_get):
        self._discovery(mock_get)
        self._seed_session(id_token='')
        response = self.client.get('/')
        self.assertEqual(response.status_code, 403)
        query = self._end_session_hrefs(response.get_data(as_text=True))[0][1]
        self.assertNotIn('id_token_hint', query)
        self.assertEqual(query['client_id'], [self.CLIENT_ID])
        self.assertEqual(query['post_logout_redirect_uri'], [self.REDIRECT + '/login'])


if __name__ == '__main__':
    unittest.main()
