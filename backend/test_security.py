 
import pytest
from fastapi.testclient import TestClient

from main import app, create_token

client = TestClient(app)


# --------------------------------------------------
# BASIC APPLICATION TESTS
# --------------------------------------------------

def test_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["project"] == "SentinelAuth"


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


# --------------------------------------------------
# REGISTRATION TEST
# --------------------------------------------------

def test_register_user():
    response = client.post(
        "/register",
        json={
            "username": "security_test_user_2026",
            "password": "StrongTestPassword123!"
        }
    )

    assert response.status_code in [200, 409]


# --------------------------------------------------
# LOGIN SECURITY TESTS
# --------------------------------------------------

def test_login_invalid_credentials():
    response = client.post(
        "/login",
        json={
            "username": "unknown_security_user",
            "password": "WrongPassword123!"
        }
    )

    assert response.status_code == 401


def test_login_rejects_missing_fields():
    response = client.post(
        "/login",
        json={
            "username": "test_user"
        }
    )

    assert response.status_code == 422


# --------------------------------------------------
# JWT AUTHENTICATION TESTS
# --------------------------------------------------

def test_dashboard_without_token():
    response = client.get("/dashboard")
    assert response.status_code == 401


def test_events_without_token():
    response = client.get("/events")
    assert response.status_code == 401


def test_dashboard_with_valid_access_token():
    token = create_token(
        user_id=1,
        username="security_test_user",
        purpose="access"
    )

    response = client.get(
        "/dashboard",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 200


def test_dashboard_rejects_mfa_challenge_token():
    token = create_token(
        user_id=1,
        username="security_test_user",
        purpose="mfa_challenge"
    )

    response = client.get(
        "/dashboard",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 401


def test_dashboard_rejects_invalid_token():
    response = client.get(
        "/dashboard",
        headers={
            "Authorization": "Bearer invalid.jwt.token"
        }
    )

    assert response.status_code == 401


# --------------------------------------------------
# MFA SECURITY TESTS
# --------------------------------------------------

def test_mfa_rejects_missing_challenge():
    response = client.post(
        "/login/mfa",
        json={
            "code": "123456"
        }
    )

    assert response.status_code == 401


def test_mfa_rejects_access_token_as_challenge():
    token = create_token(
        user_id=1,
        username="security_test_user",
        purpose="access"
    )

    response = client.post(
        "/login/mfa",
        json={
            "code": "123456",
            "challenge_token": token
        }
    )

    assert response.status_code == 401


# --------------------------------------------------
# TOKEN EXPIRATION TEST
# --------------------------------------------------

def test_expired_token_rejected():
    token = create_token(
        user_id=1,
        username="security_test_user",
        purpose="access",
        expiry_minutes=-1
    )

    response = client.get(
        "/dashboard",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 401
