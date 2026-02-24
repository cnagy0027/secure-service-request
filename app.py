import os, asyncio
from types import SimpleNamespace
from auth import auth0
from functools import wraps
from dotenv import load_dotenv
from auth0_api_python.errors import BaseAuthError
from auth0_api_python import ApiClient, ApiClientOptions
from flask import Flask, redirect, render_template, request, url_for, g, jsonify, session
import requests as http_requests
import service_requests as sr
import nest_asyncio
nest_asyncio.apply()

# Load environment variables
load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('AUTH0_SECRET')

# Initialize Auth0 API client (singleton - created once)
api_client = ApiClient(ApiClientOptions(
    domain=os.getenv("AUTH0_DOMAIN"),
    audience=os.getenv("AUTH0_AUDIENCE")
))

# Configure session for Auth0
app.config.update(
    SESSION_COOKIE_SECURE=False,  # Set to True in production with HTTPS
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
)


# ----------------------- #
# API role fetching
# ----------------------- #
def _get_mgmt_token() -> str:
    domain = os.getenv("AUTH0_DOMAIN")
    resp = http_requests.post(
        f"https://{domain}/oauth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": os.getenv("AUTH0_MGMT_CLIENT_ID"),
            "client_secret": os.getenv("AUTH0_MGMT_CLIENT_SECRET"),
            "audience": f"https://{domain}/api/v2/",
        },
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def _fetch_roles(user_id: str) -> list[str]:
    domain = os.getenv("AUTH0_DOMAIN")
    token = _get_mgmt_token()
    resp = http_requests.get(
        f"https://{domain}/api/v2/users/{user_id}/roles",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    resp.raise_for_status()
    return [r["name"] for r in resp.json()]

_ROLES_KEY = "_app_roles"

def _cache_roles(user_id: str):
    try:
        session[_ROLES_KEY] = _fetch_roles(user_id)
    except Exception as e:
        app.logger.warning(f"Role fetch failed for {user_id}: {e}")
        session[_ROLES_KEY] = []

def current_roles() -> list[str]:
    return session.get(_ROLES_KEY, [])

def has_role(role: str) -> bool:
    return role in current_roles()


# ----------------------- #
# Before request hook
# ----------------------- #
@app.before_request
def store_request_response():
    g.store_options = {
        "request": request,
        "headers": dict(request.headers),
        "cookies": request.cookies,
    }


# ----------------------- #
# Decorators
# ----------------------- #
def require_auth(f):
    """Redirect to login if the user has no active Auth0 session."""
    @wraps(f)
    async def decorated(*args, **kwargs):
        user = await auth0.get_user(g.store_options)
        if not user:
            return redirect(url_for('login'))
        g.current_user = user
        return await f(*args, **kwargs)
    return decorated

def require_role(role: str):
    """Return 403 unauthorized page if the session roles don't include `role`."""
    def decorator(f):
        @wraps(f)
        async def wrapper(*args, **kwargs):
            user = getattr(g, 'current_user', None)
            if not has_role(role):
                return render_template(
                    'unauthorized.html', user=user, required_role=role
                ), 403
            return await f(*args, **kwargs)
        return wrapper
    return decorator

def require_api_token(f):
    """
    Validates the Bearer access token on API endpoints.
    The token is verified cryptographically — signature, expiry, and audience —
    so the API never trusts an unverified caller.
    """
    @wraps(f)
    async def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        token = auth_header.split(" ", 1)[1]
        try:
            g.token_claims = await api_client.verify_access_token(token)
        except BaseAuthError as e:
            return jsonify({"error": str(e)}), e.get_status_code()
        return await f(*args, **kwargs)
    return decorated

def api_require_scope(scope: str):
    def decorator(f):
        @wraps(f)
        async def wrapper(*args, **kwargs):
            if scope not in g.token_claims.get("scope", "").split():
                return jsonify({"error": f"Need scope: {scope}"}), 403
            return await f(*args, **kwargs)
        return wrapper
    return decorator


# ----------------------- #
# HTML Routes
# ----------------------- #
@app.route('/')
async def index():
    user = await auth0.get_user(g.store_options)
    return render_template('index.html', user=user, roles=current_roles())

@app.route('/login')
async def login():
    return redirect(await auth0.start_interactive_login({}, g.store_options))

@app.route('/callback')
async def callback():
    import traceback
    try:
        await auth0.complete_interactive_login(str(request.url), g.store_options)
        user = await auth0.get_user(g.store_options)
        if user:
            _cache_roles(user["sub"])
        return redirect(url_for('dashboard'))
    except Exception as e:
        tb = traceback.format_exc()
        app.logger.error(f"CALLBACK ERROR:\n{tb}")   # prints full traceback to terminal
        return render_template('error.html', error=f"{type(e).__name__}: {e}"), 400
        # return render_template('error.html', error=str(e)), 400

@app.route('/dashboard')
@require_auth
async def dashboard():
    """Branch to the right dashboard based on session roles."""
    roles = current_roles()

    if 'manager' in roles:
        return redirect(url_for('manager_dashboard'))
    elif 'user' in roles:
        return redirect(url_for('user_dashboard'))
    else:
        return render_template(
            'unauthorized.html', user=g.current_user, required_role=None
        ), 403

@app.route('/portal/user')
@require_auth
@require_role('user')
async def user_dashboard():
    user=g.current_user
    return render_template(
        'dashboard_user.html',
        user=user,
        roles=current_roles(),
        requests=sr.get_requests_for_user(user["sub"]),
        valid_items=sr.VALID_ITEMS,
    )

@app.route('/portal/user/submit', methods=['POST'])
@require_auth
@require_role('user')
async def user_submit():
    user = g.current_user
    item   = request.form.get('item', '').strip()
    reason = request.form.get('reason', '').strip()
    error  = None

    if not item or item not in sr.VALID_ITEMS:
        error = "Please select a valid item."
    elif not reason:
        error = "Please provide a reason for your request."

    if error:
        return render_template(
            'dashboard_user.html',
            user=user, roles=current_roles(),
            requests=sr.get_requests_for_user(user["sub"]),
            valid_items=sr.VALID_ITEMS,
            error=error,
        ), 422

    sr.create_request(
        user_id=user["sub"],
        user_name=user.get("name", "Unknown"),
        user_email=user.get("email", ""),
        item=item,
        reason=reason,
    )
    return redirect(url_for('user_dashboard'))

@app.route('/portal/manager')
@require_auth
@require_role('manager')
async def manager_dashboard():
    all_reqs = sr.get_all_requests()
    return render_template(
        'dashboard_manager.html',
        user=g.current_user,
        roles=current_roles(),
        pending =[r for r in all_reqs if r['status'] == 'pending'],
        resolved=[r for r in all_reqs if r['status'] != 'pending'],
    )

@app.route('/portal/manager/resolve/<request_id>', methods=['POST'])
@require_auth
@require_role('manager')
async def manager_resolve(request_id: str):
    action = request.form.get('action', '')
    if action not in ('approved', 'denied'):
        return redirect(url_for('manager_dashboard'))
    req = sr.get_request_by_id(request_id)
    if req is None:
        return render_template('error.html', error="Request not found."), 404
    sr.update_status(request_id, action)
    return redirect(url_for('manager_dashboard'))

@app.route('/profile')
@require_auth
async def profile():
    return render_template(
        'profile.html',
        user=g.current_user,
        roles=current_roles()
    )

@app.route('/logout')
async def logout():
    session.clear()   # clear cached roles on logout
    return redirect(await auth0.logout(SimpleNamespace(return_to=url_for("index", _external=True))))


# ----------------------- #
# API Routes
# ----------------------- #
@app.route('/api/requests', methods=['GET'])
@require_api_token
async def api_list_requests():
    """Users see their own; managers (scope: manage:requests) see all."""
    user_id = g.token_claims.get("sub")
    if "manage:requests" in g.token_claims.get("scope", "").split():
        data = sr.get_all_requests()
    else:
        data = sr.get_requests_for_user(user_id)
    return jsonify({"requests": data})

@app.route('/api/requests', methods=['POST'])
@require_api_token
@api_require_scope('create:requests')
async def api_create_request():
    body   = request.get_json(silent=True) or {}
    item   = body.get("item", "").strip()
    reason = body.get("reason", "").strip()
    if not item or item not in sr.VALID_ITEMS:
        return jsonify({"error": f"'item' must be one of: {sr.VALID_ITEMS}"}), 400
    if not reason:
        return jsonify({"error": "'reason' is required"}), 400
    new_req = sr.create_request(
        user_id=g.token_claims.get("sub"),
        user_name=g.token_claims.get("name", "API User"),
        user_email=g.token_claims.get("email", ""),
        item=item, reason=reason,
    )
    return jsonify(new_req), 201

@app.route('/api/requests/<request_id>', methods=['GET'])
@require_api_token
async def api_get_request(request_id: str):
    req = sr.get_request_by_id(request_id)
    if req is None:
        return jsonify({"error": "Not found"}), 404
    user_id = g.token_claims.get("sub")
    if req["user_id"] != user_id and "manage:requests" not in g.token_claims.get("scope","").split():
        return jsonify({"error": "Forbidden"}), 403
    return jsonify(req)

@app.route('/api/requests/<request_id>/status', methods=['PATCH'])
@require_api_token
@api_require_scope('manage:requests')
async def api_update_status(request_id: str):
    body       = request.get_json(silent=True) or {}
    new_status = body.get("status", "").strip()
    try:
        updated = sr.update_status(request_id, new_status)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if updated is None:
        return jsonify({"error": "Not found"}), 404
    return jsonify(updated)

@app.route('/api/public')
def api_public():
    return jsonify({"message": "Public endpoint - no token required."})


if __name__ == '__main__':
    app.run(debug=True, port=5000)