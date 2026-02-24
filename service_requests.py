"""
Data shape for each request:
{
    "id":          str  (UUID),
    "user_id":     str  (Auth0 sub, e.g. "auth0|abc123"),
    "user_name":   str  (display name),
    "user_email":  str,
    "item":        str  (e.g. "Laptop", "Mouse"),
    "reason":      str,
    "status":      "pending" | "approved" | "denied",
    "created_at":  str  (ISO-8601),
    "resolved_at": str | None,
}
"""

import uuid
from datetime import datetime, timezone

_requests: dict[str, dict] = {}

VALID_ITEMS = [
    "Laptop",
    "Desktop Computer",
    "External Monitor",
    "Keyboard",
    "Mouse",
    "Headset",
    "Webcam",
    "Docking Station",
    "Other",
]

VALID_STATUSES = ("pending", "approved", "denied")

def create_request(user_id: str, user_name: str, user_email: str,
                   item: str, reason: str) -> dict:
    """Create a new service request and return it."""
    req = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "user_name": user_name,
        "user_email": user_email,
        "item": item,
        "reason": reason,
        "status": "pending",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "resolved_at": None,
    }
    _requests[req["id"]] = req
    return req

def get_requests_for_user(user_id: str) -> list[dict]:
    """Return all requests belonging to a specific user, newest first."""
    return sorted(
        [r for r in _requests.values() if r["user_id"] == user_id],
        key=lambda r: r["created_at"],
        reverse=True,
    )

def get_all_requests() -> list[dict]:
    """Return every request (manager view), newest first."""
    return sorted(
        list(_requests.values()),
        key=lambda r: r["created_at"],
        reverse=True,
    )

def get_request_by_id(request_id: str) -> dict | None:
    return _requests.get(request_id)

def update_status(request_id: str, new_status: str) -> dict | None:
    """Set status to 'approved' or 'denied'. Returns updated request or None."""
    if new_status not in VALID_STATUSES:
        raise ValueError(f"Invalid status: {new_status}")
    req = _requests.get(request_id)
    if req is None:
        return None
    req["status"] = new_status
    req["resolved_at"] = datetime.now(timezone.utc).isoformat()
    return req
