#!/usr/bin/env python3
"""
py-kms Web GUI - Secure Flask application for KMS server management.

Security features:
- Keycloak SSO via OpenID Connect (Authlib)
- CSRF protection on all state-changing routes
- Secure session cookies (HttpOnly, SameSite=Lax)
- Generic error handlers that don't leak exceptions
- Optional role-based access control

Environment Variables:
- PYKMS_OIDC_ISSUER: Keycloak realm URL (e.g., https://sso.techopsgroup.com/realms/tog)
- PYKMS_OIDC_CLIENT_ID: OIDC client ID (default: tog-kms)
- PYKMS_OIDC_CLIENT_SECRET: OIDC client secret (required for production)
- PYKMS_OIDC_REDIRECT_URI: Base URL for callbacks (e.g., https://kms01.techopsgroup.com)
- PYKMS_OIDC_REQUIRED_ROLE: Optional role required for access (e.g., kms-admin)
- PYKMS_SECRET_KEY: Flask session secret key
- PYKMS_AUTH_DISABLED: Set to 'true' for local development only (INSECURE)
- PYKMS_SITE_NAME: Display name (default: TOG KMS)
- PYKMS_KMS_HOST: KMS server hostname (default: kms01.techopsgroup.com)
- PYKMS_KMS_PORT: KMS server port (default: 1688)
"""

import os
import re
import time
import logging
import secrets
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlencode, urljoin, urlparse

from flask import (
    Flask, render_template, jsonify, request, current_app,
    redirect, url_for, session, abort, g
)
from werkzeug.exceptions import HTTPException
from authlib.integrations.flask_client import OAuth

from pykms_Database import create_backend
from pykms_DB2Dict import kmsDB2Dict

loggersrv = logging.getLogger('logsrv')

app = Flask(__name__, static_folder='static', static_url_path='/static')

# Session and security configuration
app.config['SECRET_KEY'] = os.environ.get('PYKMS_SECRET_KEY', secrets.token_hex(32))
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('PYKMS_COOKIE_SECURE', 'true').lower() == 'true'
app.config['PERMANENT_SESSION_LIFETIME'] = 3600 * 8  # 8 hours

# OAuth setup
oauth = OAuth(app)

# Cache KmsDataBase for SKU lookups with pre-built indexes
_kms_db_cache = None
_app_id_index = {}
_sku_id_index = {}


def get_kms_db():
    """Get cached KmsDataBase dictionary with pre-built indexes."""
    global _kms_db_cache, _app_id_index, _sku_id_index
    if _kms_db_cache is None:
        try:
            _kms_db_cache = kmsDB2Dict()
            # Build indexes for fast lookup
            for aid, app_data in _kms_db_cache.get('appItems', {}).items():
                aid_norm = aid.strip('{}').lower()
                _app_id_index[aid_norm] = app_data.get('DisplayName')
                for kms_data in app_data.get('KmsItems', {}).values():
                    for sid, sku_data in kms_data.get('SkuItems', {}).items():
                        sid_norm = sid.strip('{}').lower()
                        _sku_id_index[sid_norm] = (
                            sku_data.get('DisplayName'),
                            app_data.get('DisplayName')
                        )
        except Exception as e:
            loggersrv.error(f"Failed to load KmsDataBase: {e}")
            _kms_db_cache = {'appItems': {}}
    return _kms_db_cache


def lookup_product_name(app_id, sku_id):
    """Look up human-readable product names from GUIDs using cached indexes."""
    get_kms_db()  # Ensure indexes are built
    
    app_name = None
    sku_name = None
    
    if sku_id:
        sku_id_normalized = str(sku_id).strip('{}').lower()
        if sku_id_normalized in _sku_id_index:
            sku_name, app_name = _sku_id_index[sku_id_normalized]
    
    if not app_name and app_id:
        app_id_normalized = str(app_id).strip('{}').lower()
        app_name = _app_id_index.get(app_id_normalized)
    
    return app_name, sku_name


def is_windows_app(app_id):
    """Check if an application ID is Windows (not Office)."""
    get_kms_db()
    if not app_id:
        return False
    app_id_normalized = str(app_id).strip('{}').lower()
    display_name = _app_id_index.get(app_id_normalized, '').lower()
    return 'windows' in display_name and 'office' not in display_name


def is_office_app(app_id):
    """Check if an application ID is Office."""
    get_kms_db()
    if not app_id:
        return False
    app_id_normalized = str(app_id).strip('{}').lower()
    display_name = _app_id_index.get(app_id_normalized, '').lower()
    return 'office' in display_name


# Single source of truth for license-status copy in the web GUI.
# Keys are the strings py-kms stores, from kmsBase.licenseStates
# (what the client reported in its request, not the result of this response):
#   0 Unlicensed
#   1 Activated          (licenseStatesEnum 'licensed')
#   2 Grace Period        (initial / OOB grace, 'oobGrace')
#   3 Out-of-Tolerance Grace Period ('ootGrace')
#   4 Non-Genuine Grace Period ('nonGenuineGrace')
#   5 Notifications Mode  ('notification')
#   6 Extended Grace Period ('extendedGrace')
# "Unknown" is the GUI fallback for any other stored value, including the
# falsy fallback in kmsBase.getLicenseStatus().
LICENSE_STATUS_NOTE = (
    "Status reported by the client at the time of its request, "
    "before this server responded."
)

LICENSE_STATUS_HELP = (
    LICENSE_STATUS_NOTE
    + " It is not the result of the activation. "
    "Office clients commonly report Grace Period on renewal even when they are working normally."
)

LICENSE_STATUS_DESCRIPTIONS = {
    "Unlicensed": {
        "variant": "error",
        "description": (
            "The client has no usable license installed. "
            "Install a volume license key (GVLK) on it so it can activate with this server."
        ),
    },
    "Activated": {
        "variant": "success",
        "description": (
            "The client reported that it was already licensed, so no action is needed. "
            "A client activated by this request can keep showing its earlier status until it checks in again."
        ),
    },
    "Grace Period": {
        "variant": "warning",
        "description": (
            "This is the initial out-of-box grace period: a volume key is installed and activation has not finished. "
            "Office clients commonly report Grace Period on renewal even when they are working normally — "
            "if requests keep succeeding, do nothing; if a Windows client never reports Activated, "
            "check that it can reach this server and that the client-count threshold has been met."
        ),
    },
    "Out-of-Tolerance Grace Period": {
        "variant": "warning",
        "description": (
            "The client clock is too far from this server, the hardware changed enough to require reactivation, "
            "or a KMS client has not renewed within 180 days. "
            "Correct the clock and time sync, then let the client contact this server again."
        ),
    },
    "Non-Genuine Grace Period": {
        "variant": "error",
        "description": (
            "Genuine validation failed, and the client is still inside the non-genuine grace window. "
            "Renewing against this server will not clear that — check the installation on the client."
        ),
    },
    "Notifications Mode": {
        "variant": "error",
        "description": (
            "Grace has expired. The product still runs, but it shows activation notices and a watermark; "
            "confirm the client can reach this server and that enough clients have activated, then let it renew."
        ),
    },
    "Extended Grace Period": {
        "variant": "warning",
        "description": (
            "The client is in an extra, time-limited grace period, often after a rearm or a license change. "
            "Let it renew with this server before the period ends; no action is needed if renewals are succeeding."
        ),
    },
    "Unknown": {
        "variant": "warning",
        "description": (
            "This stored value is not a license status py-kms recognizes. "
            "Check the server log if you need the raw value the client sent."
        ),
    },
}


def resolve_license_status(status):
    """Label, badge variant, and tooltip text for a stored license status.

    The tooltip always starts with LICENSE_STATUS_NOTE. Descriptions come only
    from LICENSE_STATUS_DESCRIPTIONS.
    """
    raw = (status or "").strip()
    entry = LICENSE_STATUS_DESCRIPTIONS.get(raw)
    if entry is None:
        entry = LICENSE_STATUS_DESCRIPTIONS["Unknown"]
        label = raw or "Unknown"
    else:
        label = raw
    description = entry["description"]
    return {
        "label": label,
        "variant": entry["variant"],
        "description": description,
        "tooltip": LICENSE_STATUS_NOTE + " " + description,
    }


def license_status_catalog():
    """JSON-serializable copy of every status tooltip, from the same dict."""
    catalog = {}
    for label in LICENSE_STATUS_DESCRIPTIONS:
        info = resolve_license_status(label)
        catalog[label] = {
            "variant": info["variant"],
            "description": info["description"],
            "tooltip": info["tooltip"],
        }
    return catalog


app.jinja_env.globals.update(
    license_status_note=LICENSE_STATUS_NOTE,
    license_status_help=LICENSE_STATUS_HELP,
    license_statuses=LICENSE_STATUS_DESCRIPTIONS,
    resolve_license_status=resolve_license_status,
)


def is_auth_disabled():
    """Check if authentication is disabled (for local development only)."""
    return os.environ.get('PYKMS_AUTH_DISABLED', '').lower() == 'true'


def get_oidc_config():
    """Get OIDC configuration from environment."""
    return {
        'issuer': os.environ.get('PYKMS_OIDC_ISSUER', ''),
        'client_id': os.environ.get('PYKMS_OIDC_CLIENT_ID', 'tog-kms'),
        'client_secret': os.environ.get('PYKMS_OIDC_CLIENT_SECRET', ''),
        'redirect_uri': os.environ.get('PYKMS_OIDC_REDIRECT_URI', ''),
        'required_role': os.environ.get('PYKMS_OIDC_REQUIRED_ROLE', ''),
    }


# Issuer -> (fetched_at_monotonic, KeySet). Refreshed on a miss so key rotation works.
_jwks_cache = {}
_JWKS_TTL_SECONDS = 3600
_ACCESS_TOKEN_ALGS = (
    'RS256', 'RS384', 'RS512',
    'PS256', 'PS384', 'PS512',
    'ES256', 'ES384', 'ES512',
)


def _normalize_issuer(issuer):
    return (issuer or '').rstrip('/')


def fetch_jwks(issuer, force=False):
    """Load the issuer's public signing keys from its OIDC JWKS document."""
    import requests
    from joserfc.jwk import KeySet

    issuer = _normalize_issuer(issuer)
    if not issuer:
        raise ValueError('OIDC issuer is not configured')

    now = time.monotonic()
    cached = _jwks_cache.get(issuer)
    if cached and not force and now - cached[0] < _JWKS_TTL_SECONDS:
        return cached[1]

    discovery = requests.get(
        f"{issuer}/.well-known/openid-configuration",
        timeout=5,
    )
    discovery.raise_for_status()
    jwks_uri = discovery.json().get('jwks_uri')
    if not jwks_uri:
        raise ValueError('OIDC discovery document has no jwks_uri')

    issuer_parts = urlparse(issuer)
    jwks_parts = urlparse(jwks_uri)
    if jwks_parts.scheme != 'https' or jwks_parts.netloc != issuer_parts.netloc:
        raise ValueError('jwks_uri is not on the issuer host')

    response = requests.get(jwks_uri, timeout=5)
    response.raise_for_status()
    keyset = KeySet.import_key_set(response.json())
    _jwks_cache[issuer] = (now, keyset)
    return keyset


def verify_access_token(access_token, issuer):
    """Verify an access token against the issuer JWKS and return its claims.

    The signature is checked with the issuer's published keys. An unverified
    base64 decode is not accepted. ``iss`` must match the configured issuer
    and ``exp`` must be present and unexpired.
    """
    from joserfc import jwt
    from joserfc.errors import BadSignatureError, InvalidKeyIdError
    from joserfc.jwt import JWTClaimsRegistry

    issuer = _normalize_issuer(issuer)
    if not access_token or str(access_token).count('.') != 2:
        raise ValueError('Access token is not a JWT')

    keyset = fetch_jwks(issuer)
    try:
        token = jwt.decode(access_token, keyset, algorithms=list(_ACCESS_TOKEN_ALGS))
    except (BadSignatureError, InvalidKeyIdError):
        keyset = fetch_jwks(issuer, force=True)
        token = jwt.decode(access_token, keyset, algorithms=list(_ACCESS_TOKEN_ALGS))

    JWTClaimsRegistry(
        iss={'essential': True, 'value': issuer},
        exp={'essential': True},
    ).validate(token.claims)
    return dict(token.claims)


def configure_oauth():
    """Configure OAuth client for Keycloak."""
    config = get_oidc_config()
    
    if not config['issuer'] or is_auth_disabled():
        return None
    
    oauth.register(
        name='keycloak',
        client_id=config['client_id'],
        client_secret=config['client_secret'],
        server_metadata_url=f"{config['issuer']}/.well-known/openid-configuration",
        client_kwargs={
            'scope': 'openid email profile',
        },
    )
    return oauth.keycloak


def is_authenticated():
    """Check if user is authenticated."""
    if is_auth_disabled():
        return True
    return session.get('user') is not None


def get_current_user():
    """Get current authenticated user info."""
    if is_auth_disabled():
        return {'name': 'Developer', 'email': 'dev@localhost'}
    return session.get('user')


def check_required_role():
    """Check if user has the required role (if configured)."""
    config = get_oidc_config()
    required_role = config.get('required_role')
    
    if not required_role or is_auth_disabled():
        return True
    
    user = session.get('user', {})
    
    # Check realm roles (from decoded access token claims)
    realm_roles = user.get('realm_access', {}).get('roles', [])
    if required_role in realm_roles:
        return True
    
    # Check client roles
    client_id = config.get('client_id', 'tog-kms')
    client_roles = user.get('resource_access', {}).get(client_id, {}).get('roles', [])
    if required_role in client_roles:
        return True
    
    return False


def oidc_post_logout_redirect_uri(config=None):
    """Registered post-logout URL: <PYKMS_OIDC_REDIRECT_URI>/login."""
    config = config or get_oidc_config()
    base = (config.get('redirect_uri') or '').rstrip('/')
    if not base:
        return url_for('login')
    return base + '/login'


def _on_issuer(url, issuer):
    """True when url is https on the same host as the issuer."""
    issuer_parts = urlparse(_normalize_issuer(issuer))
    parts = urlparse(url or '')
    return (
        parts.scheme == 'https'
        and parts.netloc == issuer_parts.netloc
        and bool(parts.netloc)
    )


def fetch_end_session_endpoint(issuer):
    """RP-initiated logout URL from the issuer's discovery document.

    An endpoint that is missing, unreadable, or not on the issuer host falls
    back to Keycloak's standard logout path on that same host.
    """
    import requests

    issuer = _normalize_issuer(issuer)
    fallback = f"{issuer}/protocol/openid-connect/logout" if issuer else ''
    if not issuer:
        return fallback
    try:
        response = requests.get(
            f"{issuer}/.well-known/openid-configuration",
            timeout=5,
        )
        response.raise_for_status()
        endpoint = (response.json() or {}).get('end_session_endpoint') or ''
    except Exception as e:
        loggersrv.warning("OIDC discovery failed while building logout URL: %s", e)
        endpoint = ''
    if endpoint and _on_issuer(endpoint, issuer):
        return endpoint
    if endpoint:
        loggersrv.warning("Ignoring off-issuer end_session_endpoint: %s", endpoint)
    return fallback


def build_end_session_url(id_token=None):
    """Keycloak/OIDC end-session URL, or the local login page if OIDC is unset.

    Includes client_id, post_logout_redirect_uri, and id_token_hint when the
    caller still has the ID token. The caller must capture that token before
    session.clear().
    """
    config = get_oidc_config()
    issuer = _normalize_issuer(config.get('issuer'))
    if not issuer:
        return url_for('login')
    endpoint = fetch_end_session_endpoint(issuer)
    params = {
        'client_id': config.get('client_id') or 'tog-kms',
        'post_logout_redirect_uri': oidc_post_logout_redirect_uri(config),
    }
    if id_token:
        params['id_token_hint'] = id_token
    separator = '&' if '?' in endpoint else '?'
    return endpoint + separator + urlencode(params)


def deny_missing_role():
    """Sign the user out completely and explain that the role is missing.

    The Flask session is cleared before the response is built, so a denial
    cannot leave a usable session. The HTML page links to the provider's
    end-session endpoint; it does not redirect, so login cannot loop.
    """
    id_token = session.get('id_token')
    session.clear()
    loggersrv.info("Access denied for missing OIDC role; local session cleared")

    if request.is_json or request.path.startswith('/api/'):
        return jsonify({'error': 'Insufficient permissions'}), 403

    return render_template(
        'error.html',
        code=403,
        message='You do not have the required role to access this application.',
        signed_out=True,
        end_session_url=build_end_session_url(id_token),
    ), 403


def _keycloak_client():
    """Return the registered Keycloak OAuth client, registering it if needed."""
    if is_auth_disabled():
        return None
    if not hasattr(oauth, 'keycloak'):
        configure_oauth()
    return getattr(oauth, 'keycloak', None)


def login_required(f):
    """Decorator to require authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not is_authenticated():
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': 'Authentication required'}), 401
            # Store relative path, not full URL (avoids HTTP vs HTTPS issues behind proxy)
            session['next_url'] = request.path
            if request.query_string:
                session['next_url'] += '?' + request.query_string.decode('utf-8')
            return redirect(url_for('login'))
        
        if not check_required_role():
            return deny_missing_role()
        
        return f(*args, **kwargs)
    return decorated_function


def csrf_token():
    """Generate or retrieve CSRF token for current session."""
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_hex(32)
    return session['_csrf_token']


def csrf_protect():
    """Verify CSRF token on state-changing requests."""
    if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
        # Skip CSRF check for auth callback
        if request.endpoint == 'auth_callback':
            return
        
        token = session.get('_csrf_token')
        provided = request.form.get('_csrf_token') or request.headers.get('X-CSRF-Token')
        if not token or not provided or not secrets.compare_digest(token, provided):
            abort(403)


@app.before_request
def before_request():
    """Pre-request processing: CSRF check on state-changing requests."""
    csrf_protect()
    g.csrf_token = csrf_token()
    g.user = get_current_user()


@app.context_processor
def inject_globals():
    """Inject global variables into all templates."""
    return {
        'csrf_token': csrf_token,
        'site_name': current_app.config.get('site_name', 'TOG KMS'),
        'kms_host': current_app.config.get('kms_host', 'kms01.techopsgroup.com'),
        'kms_port': current_app.config.get('kms_port', 1688),
        'user': get_current_user(),
        'auth_disabled': is_auth_disabled(),
    }


def redact_db_password(db_name):
    """Redact password from database connection string."""
    if not db_name:
        return db_name
    # Match postgresql://user:password@host or mysql://user:password@host
    return re.sub(r'(://[^:]+:)[^@]+(@)', r'\1****\2', str(db_name))


# Template filters
def _local_tz_label():
    """IANA name of the server's local zone, or '' if it cannot be resolved."""
    try:
        from tzlocal import get_localzone
        tz = get_localzone()
        return getattr(tz, 'key', str(tz))
    except Exception:
        return ''


@app.template_filter('format_datetime')
def format_datetime_filter(value, show_tz=True, assume_utc=False):
    """Format datetime objects for display.

    Client ``lastRequestTime`` values are naive local wall times: UnixTimestamp
    stores ``datetime.fromtimestamp()``. Those are printed unchanged so the
    offset is not applied twice.

    Unknown-activation rows use ``datetime.utcnow()`` and are naive UTC. Pass
    ``assume_utc=True`` so the clock time is converted to local time before the
    local zone name is attached.
    """
    if value is None:
        return ''
    try:
        if isinstance(value, (int, float)):
            value = datetime.fromtimestamp(value)
        elif assume_utc and isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            value = value.astimezone().replace(tzinfo=None)
        rendered = value.strftime('%Y-%m-%d %H:%M:%S')
        if show_tz:
            label = _local_tz_label()
            return f'{rendered} {label}' if label else rendered
        return rendered
    except (ValueError, AttributeError, OSError):
        return str(value)


@app.template_filter('truncate_guid')
def truncate_guid_filter(value, length=8):
    """Truncate GUID for display."""
    if not value:
        return ''
    value = str(value)
    if len(value) > length:
        return value[:length] + '...'
    return value


# Error handlers - pass through HTTPException to preserve proper status codes
@app.errorhandler(400)
def bad_request(e):
    if request.is_json or request.path.startswith('/api/'):
        return jsonify({'error': 'Bad request'}), 400
    return render_template('error.html', code=400, message='Bad Request'), 400


@app.errorhandler(401)
def unauthorized(e):
    if request.is_json or request.path.startswith('/api/'):
        return jsonify({'error': 'Unauthorized'}), 401
    return redirect(url_for('login'))


@app.errorhandler(403)
def forbidden(e):
    if request.is_json or request.path.startswith('/api/'):
        return jsonify({'error': 'Forbidden'}), 403
    return render_template('error.html', code=403, message='Forbidden'), 403


@app.errorhandler(404)
def not_found(e):
    if request.is_json or request.path.startswith('/api/'):
        return jsonify({'error': 'Not found'}), 404
    return render_template('error.html', code=404, message='Page Not Found'), 404


@app.errorhandler(405)
def method_not_allowed(e):
    if request.is_json or request.path.startswith('/api/'):
        response = jsonify({'error': 'Method not allowed'})
        methods = getattr(e, 'valid_methods', None) or []
        if isinstance(methods, (list, tuple, set)):
            response.headers['Allow'] = ', '.join(str(method) for method in methods)
        else:
            response.headers['Allow'] = str(methods)
        return response, 405
    return render_template('error.html', code=405, message='Method Not Allowed'), 405


@app.errorhandler(500)
def internal_error(e):
    loggersrv.error(f"Internal server error: {e}")
    if request.is_json or request.path.startswith('/api/'):
        return jsonify({'error': 'Internal server error'}), 500
    return render_template('error.html', code=500, message='Internal Server Error'), 500


@app.errorhandler(Exception)
def handle_exception(e):
    # Pass through HTTP exceptions to their dedicated handlers
    if isinstance(e, HTTPException):
        return e
    loggersrv.error(f"Unhandled exception: {e}", exc_info=True)
    if request.is_json or request.path.startswith('/api/'):
        return jsonify({'error': 'An unexpected error occurred'}), 500
    return render_template('error.html', code=500, message='An unexpected error occurred'), 500


# Authentication routes
@app.route('/login')
def login():
    """Show the sign-in page. OIDC starts only when the user chooses it.

    Post-logout redirects land here. Starting the provider redirect immediately
    would sign the user straight back in and loop a role denial.
    """
    if is_auth_disabled():
        return redirect(url_for('index'))

    if not get_oidc_config()['issuer']:
        return render_template('error.html', code=500,
            message='Authentication is not configured. Set PYKMS_OIDC_ISSUER.'), 500

    return render_template('login.html')


@app.route('/auth/login')
def auth_login():
    """Start the OIDC authorization redirect."""
    if is_auth_disabled():
        return redirect(url_for('index'))

    keycloak = _keycloak_client()
    if not keycloak:
        return render_template('error.html', code=500,
            message='Authentication is not configured. Set PYKMS_OIDC_ISSUER.'), 500

    config = get_oidc_config()
    redirect_uri = urljoin(config['redirect_uri'], url_for('auth_callback'))
    return keycloak.authorize_redirect(redirect_uri)


@app.route('/auth/callback')
def auth_callback():
    """Handle OIDC callback."""
    if is_auth_disabled():
        return redirect(url_for('index'))

    keycloak = _keycloak_client()
    if not keycloak:
        return render_template('error.html', code=500,
            message='Authentication is not configured.'), 500
    
    try:
        token = keycloak.authorize_access_token()
        userinfo = token.get('userinfo', {})
        config = get_oidc_config()

        # Keycloak puts realm_access and resource_access in the access token.
        # Verify that JWT against the issuer's JWKS before trusting the roles.
        access_token_claims = verify_access_token(
            token.get('access_token', ''),
            config['issuer'],
        )
        
        # Store user info and tokens in session
        session['user'] = {
            'name': userinfo.get('name', userinfo.get('preferred_username', 'User')),
            'email': userinfo.get('email', ''),
            'sub': userinfo.get('sub', ''),
            'realm_access': access_token_claims.get('realm_access', {}),
            'resource_access': access_token_claims.get('resource_access', {}),
        }
        session['id_token'] = token.get('id_token')
        session.permanent = True
        
        # Missing role is a full logout: keep the ID token only long enough
        # for deny_missing_role() to build the end-session link, then clear.
        if not check_required_role():
            return deny_missing_role()
        
        # Use stored relative path
        next_url = session.pop('next_url', '/')
        # Validate next_url is a relative path to prevent open redirect
        if not next_url.startswith('/') or next_url.startswith('//'):
            next_url = '/'
        return redirect(next_url)
        
    except Exception as e:
        loggersrv.error(f"OIDC callback error: {e}", exc_info=True)
        return render_template('error.html', code=500, 
            message='Authentication failed. Please try again.'), 500


@app.route('/logout', methods=['POST'])
def logout():
    """Logout and end Keycloak session. Requires POST with CSRF token."""
    if is_auth_disabled():
        session.clear()
        return redirect(url_for('index'))

    id_token = session.get('id_token')
    session.clear()
    return redirect(build_end_session_url(id_token))


# Main routes
@app.route('/')
@login_required
def index():
    """Dashboard showing activation statistics."""
    db = current_app.config.get('db')
    if not db:
        return render_template('error.html', code=500, message='Database not initialized'), 500
    
    clients = db.get_all_clients()
    unknown_activations = db.get_unknown_activations()
    
    # Accurate Windows/Office counts using KmsDataBase
    windows_count = sum(1 for c in clients if is_windows_app(c.applicationId))
    office_count = sum(1 for c in clients if is_office_app(c.applicationId))
    
    stats = {
        'total_clients': len(clients),
        'active_clients': sum(1 for c in clients if c.licenseStatus == 'Activated'),
        'windows_clients': windows_count,
        'office_clients': office_count
    }
    
    # Sort clients by lastRequestTime descending for Recent Activations
    sorted_clients = sorted(
        clients,
        key=lambda c: c.lastRequestTime if c.lastRequestTime else datetime.min,
        reverse=True
    )
    
    # Enrich recent clients with product names
    recent_clients = []
    for client in sorted_clients[:10]:
        app_name, sku_name = lookup_product_name(client.applicationId, client.skuId)
        recent_clients.append({
            'machineName': client.machineName,
            'applicationId': client.applicationId,
            'applicationName': app_name or client.applicationName or 'Unknown',
            'skuId': client.skuId,
            'skuName': sku_name or client.skuName or 'Unknown',
            'licenseStatus': client.licenseStatus,
            'lastRequestTime': client.lastRequestTime,
            'ipAddress': getattr(client, 'ipAddress', None)
        })
    
    return render_template(
        'dashboard.html',
        stats=stats,
        recent_clients=recent_clients,
        unknown_activations=unknown_activations
    )


@app.route('/clients')
@login_required
def client_list():
    """Client management interface with server-side pagination."""
    db = current_app.config.get('db')
    if not db:
        return render_template('error.html', code=500, message='Database not initialized'), 500
    
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 25, type=int)
    search = request.args.get('search', '', type=str).strip()
    sort_by = request.args.get('sort', 'lastRequestTime', type=str)
    sort_order = request.args.get('order', 'desc', type=str)
    
    per_page = min(max(per_page, 10), 100)
    
    clients = db.get_all_clients()

    # Names shown in the table come from the GUID indexes. Resolve them for
    # every row (O(1) per client) so search and sort match the display.
    prepared = []
    for client in clients:
        app_name, sku_name = lookup_product_name(client.applicationId, client.skuId)
        display_app = app_name or client.applicationName or ''
        display_sku = sku_name or client.skuName or ''
        prepared.append((client, display_app, display_sku))

    if search:
        search_lower = search.lower()
        matched = []
        for client, display_app, display_sku in prepared:
            searchable = ' '.join(filter(None, [
                client.machineName,
                display_app,
                display_sku,
                getattr(client, 'ipAddress', ''),
                client.licenseStatus
            ])).lower()
            if search_lower in searchable:
                matched.append((client, display_app, display_sku))
        prepared = matched

    sort_key_map = {
        'machineName': lambda row: (row[0].machineName or '').lower(),
        'applicationName': lambda row: row[1].lower(),
        'skuName': lambda row: row[2].lower(),
        'licenseStatus': lambda row: (row[0].licenseStatus or '').lower(),
        'lastRequestTime': lambda row: row[0].lastRequestTime if row[0].lastRequestTime else datetime.min,
        'requestCount': lambda row: row[0].requestCount or 0,
    }

    if sort_by in sort_key_map:
        prepared.sort(
            key=sort_key_map[sort_by],
            reverse=(sort_order == 'desc')
        )

    total_clients = len(prepared)
    total_pages = (total_clients + per_page - 1) // per_page if total_clients > 0 else 1

    # Clamp page to valid range
    page = max(1, min(page, total_pages))

    start_idx = (page - 1) * per_page
    end_idx = start_idx + per_page

    enriched_clients = []
    for client, display_app, display_sku in prepared[start_idx:end_idx]:
        enriched_clients.append({
            'id': client.id,
            'machineName': client.machineName or '',
            'clientMachineId': client.clientMachineId or '',
            'applicationId': client.applicationId or '',
            'applicationName': display_app,
            'skuId': client.skuId or '',
            'skuName': display_sku,
            'licenseStatus': client.licenseStatus or '',
            'lastRequestTime': client.lastRequestTime,
            'requestCount': client.requestCount or 0,
            'kmsEpid': client.kmsEpid or '',
            'ipAddress': getattr(client, 'ipAddress', '') or ''
        })
    
    return render_template(
        'clients.html',
        clients=enriched_clients,
        page=page,
        per_page=per_page,
        total_pages=total_pages,
        total_clients=total_clients,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order
    )


@app.route('/config')
@login_required
def config():
    """Configuration display (read-only). Real config comes from command line."""
    running_config = {
        'db_type': current_app.config.get('db_type', 'sqlite'),
        'db_name': redact_db_password(current_app.config.get('db_name', 'Unknown')),
        'web_port': current_app.config.get('web_port', 8080),
        'web_host': current_app.config.get('web_host', '127.0.0.1'),
    }
    return render_template('config.html', config=running_config)


@app.route('/logs')
@login_required
def logs():
    """Real-time logs viewer."""
    return render_template('logs.html')


@app.route('/activate')
@login_required
def activate():
    """How to activate page with instructions."""
    return render_template('activate.html')


# API Routes
@app.route('/api/logs')
@login_required
def get_logs():
    """API endpoint for fetching parsed logs."""
    try:
        logfile = current_app.config.get('lfile')
        
        if isinstance(logfile, list):
            if len(logfile) > 1 and logfile[0] in ['FILESTDOUT', 'STDOUTOFF']:
                logfile = logfile[1]
            elif logfile[0] not in ['STDOUT', 'FILEOFF']:
                logfile = logfile[0]
            else:
                return jsonify({'error': 'File logging is not enabled', 'logs': []})
        
        if logfile in ['STDOUT', 'FILEOFF']:
            return jsonify({'error': 'File logging is not enabled', 'logs': []})
        
        if not os.path.exists(logfile):
            return jsonify({'error': 'Log file not found', 'logs': []})
        
        with open(logfile, 'r', errors='replace') as f:
            raw_lines = f.readlines()[-200:]
        
        parsed_logs = []
        for line in raw_lines:
            line = line.strip()
            if not line:
                continue
            
            # Skip raw hex dumps
            hex_chars = sum(1 for c in line if c in '0123456789abcdefABCDEF ')
            if len(line) > 20 and hex_chars / len(line) > 0.8:
                continue
            
            level = 'info'
            if 'ERROR' in line.upper() or 'CRITICAL' in line.upper():
                level = 'error'
            elif 'WARNING' in line.upper() or 'WARN' in line.upper():
                level = 'warning'
            elif 'DEBUG' in line.upper():
                level = 'debug'
            
            parsed_logs.append({
                'text': line,
                'level': level
            })
        
        return jsonify({'logs': parsed_logs})
    except Exception as e:
        loggersrv.error(f"Error reading logs: {e}")
        return jsonify({'error': 'Failed to read logs', 'logs': []})


@app.route('/api/notifications')
@login_required
def get_notifications():
    """API endpoint for fetching unknown activation attempts."""
    db = current_app.config.get('db')
    if not db:
        return jsonify({'error': 'Database not initialized'}), 500
    
    try:
        notifications = db.get_unknown_activations()
        return jsonify({
            'notifications': [{
                'id': n.id,
                'timestamp': format_datetime_filter(n.timestamp, assume_utc=True),
                'client_ip': n.client_ip,
                'sku_id': n.sku_id
            } for n in notifications]
        })
    except Exception as e:
        loggersrv.error(f"Error fetching notifications: {e}")
        return jsonify({'error': 'Failed to fetch notifications'}), 500


@app.route('/api/notifications/resolve/<int:activation_id>', methods=['POST'])
@login_required
def resolve_notification(activation_id):
    """API endpoint for marking an unknown activation as resolved."""
    db = current_app.config.get('db')
    if not db:
        return jsonify({'error': 'Database not initialized'}), 500
    
    try:
        db.mark_activation_resolved(activation_id)
        return jsonify({'status': 'success'})
    except Exception as e:
        loggersrv.error(f"Error resolving notification: {e}")
        return jsonify({'error': 'Failed to resolve notification'}), 500


@app.route('/api/stats')
@login_required
def get_stats():
    """API endpoint for dashboard statistics."""
    db = current_app.config.get('db')
    if not db:
        return jsonify({'error': 'Database not initialized'}), 500
    
    try:
        clients = db.get_all_clients()
        windows_count = sum(1 for c in clients if is_windows_app(c.applicationId))
        office_count = sum(1 for c in clients if is_office_app(c.applicationId))
        
        return jsonify({
            'total_clients': len(clients),
            'active_clients': sum(1 for c in clients if c.licenseStatus == 'Activated'),
            'windows_clients': windows_count,
            'office_clients': office_count,
            'license_statuses': license_status_catalog(),
        })
    except Exception as e:
        loggersrv.error(f"Error fetching stats: {e}")
        return jsonify({'error': 'Failed to fetch statistics'}), 500


def init_web_gui(config):
    """Initialize the web GUI with the given configuration."""
    db_instance = create_backend(config)
    app.config['db'] = db_instance
    app.config.update(config)
    
    # Site configuration
    app.config['site_name'] = os.environ.get('PYKMS_SITE_NAME', 'TOG KMS')
    app.config['kms_host'] = os.environ.get('PYKMS_KMS_HOST', 'kms01.techopsgroup.com')
    app.config['kms_port'] = int(os.environ.get('PYKMS_KMS_PORT', '1688'))
    
    app.config.update(
        ENV='production',
        DEBUG=False,
    )
    
    # Configure OAuth if not disabled
    if not is_auth_disabled():
        configure_oauth()
    
    # Configure logging
    from werkzeug.serving import WSGIRequestHandler
    WSGIRequestHandler.protocol_version = "HTTP/1.1"
    
    log = logging.getLogger('werkzeug')
    flask_logger = logging.getLogger('logsrv')
    app.logger.handlers = flask_logger.handlers
    app.logger.setLevel(flask_logger.level)
    log.setLevel(flask_logger.level)
    
    return app


if __name__ == '__main__':
    # For development/testing only
    os.environ['PYKMS_AUTH_DISABLED'] = 'true'
    config = {
        'db_type': 'sqlite',
        'db_name': 'sqlite:///pykms_database.db',
        'web_port': 8080,
        'lfile': 'pykms_server.log'
    }
    app = init_web_gui(config)
    app.run(host='127.0.0.1', port=8080, debug=True)
