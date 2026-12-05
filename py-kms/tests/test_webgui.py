#!/usr/bin/env python3
"""Tests for py-kms Web GUI."""

import os
import sys
import unittest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime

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


if __name__ == '__main__':
    unittest.main()
