import requests
import time

BASE_URL = "https://secby.ru"
USERNAME = "student_alena_2026"
PASSWORD = "SecurePass123!"
ADMIN_ACCOUNT_ID = 1


def test_user_can_login():
    payload = {"username": USERNAME, "password": PASSWORD}
    resp = requests.post(f"{BASE_URL}/api/auth/login", json=payload)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"

    data = resp.json()
    assert "access_token" in data, "Response missing 'access_token'"
    assert "token_type" in data, "Response missing 'token_type'"
    assert data["token_type"] == "bearer", f"Expected 'bearer', got {data['token_type']}"
    assert "user" in data, "Response missing 'user'"

    user = data["user"]
    assert user["id"] == 24, f"Expected user id 24, got {user['id']}"
    assert user["email"] == "alena@test.ru", f"Expected email 'alena@test.ru', got {user['email']}"
    assert user["username"] == USERNAME, f"Expected username '{USERNAME}', got {user['username']}"


def test_verify_token():
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200, f"Expected 200, got {login_resp.status_code}"
    token = login_resp.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    verify_resp = requests.post(f"{BASE_URL}/api/auth/verify", headers=headers)
    assert verify_resp.status_code == 200, f"Expected 200, got {verify_resp.status_code}"


def test_user_can_get_own_profile():
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200, f"Expected 200, got {login_resp.status_code}"
    token = login_resp.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    profile_resp = requests.get(f"{BASE_URL}/api/profiles/me", headers=headers)
    assert profile_resp.status_code == 200, f"Expected 200, got {profile_resp.status_code}"

    data = profile_resp.json()
    assert "profile" in data, "Response missing 'profile'"
    profile = data["profile"]
    assert "id" in profile, "Profile missing 'id'"
    assert "email" in profile, "Profile missing 'email'"
    assert profile["id"] == 24, f"Expected profile id 24, got {profile['id']}"
    assert profile["email"] == "alena@test.ru", f"Expected email 'alena@test.ru', got {profile['email']}"


def test_regular_user_cannot_get_admin_profile():
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200, f"Expected 200, got {login_resp.status_code}"
    token = login_resp.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(f"{BASE_URL}/api/profiles/{ADMIN_ACCOUNT_ID}", headers=headers)
    assert resp.status_code == 403, f"Expected 403, got {resp.status_code}. Response: {resp.text}"


def test_login_with_invalid_credentials():
    invalid_payloads = [
        {"username": "wrong_user", "password": "wrong_pass"},
        {"username": USERNAME, "password": "wrong_pass"},
        {"username": "wrong_user", "password": PASSWORD}
    ]
    for payload in invalid_payloads:
        resp = requests.post(f"{BASE_URL}/api/auth/login", json=payload)
        assert resp.status_code == 401, f"Expected 401 for {payload}, got {resp.status_code}"


def test_register_existing_user():
    payload = {"username": USERNAME, "email": "alena@test.ru", "password": PASSWORD}
    resp = requests.post(f"{BASE_URL}/api/auth/register", json=payload)
    assert resp.status_code == 400, f"Expected 400 for duplicate registration, got {resp.status_code}"
    assert "detail" in resp.json(), "Response missing 'detail' field"


def test_access_own_profile_by_id():
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200, f"Expected 200, got {login_resp.status_code}"
    token = login_resp.json()["access_token"]
    user_id = login_resp.json()["user"]["id"]

    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(f"{BASE_URL}/api/profiles/{user_id}", headers=headers)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    assert resp.json()["profile"]["id"] == user_id, f"Expected profile id {user_id}, got {resp.json()['profile']['id']}"


def test_access_without_token():
    resp = requests.get(f"{BASE_URL}/api/profiles/me")
    assert resp.status_code == 403, f"Expected 403 without token, got {resp.status_code}"


def test_cannot_access_another_regular_user_profile():
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200, f"Expected 200, got {login_resp.status_code}"
    token = login_resp.json()["access_token"]

    unique = str(int(time.time()))
    temp_user = {
        "username": f"temp_{unique}",
        "email": f"temp_{unique}@test.ru",
        "password": "TempPass123!"
    }
    reg = requests.post(f"{BASE_URL}/api/auth/register", json=temp_user)
    assert reg.status_code == 200, f"Failed to create temp user: {reg.status_code}"

    login_temp = requests.post(f"{BASE_URL}/api/auth/login",
                               json={"username": temp_user["username"], "password": temp_user["password"]})
    assert login_temp.status_code == 200, f"Temp user login failed: {login_temp.status_code}"
    temp_id = login_temp.json()["user"]["id"]

    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(f"{BASE_URL}/api/profiles/{temp_id}", headers=headers)
    assert resp.status_code == 403, f"Expected 403 for accessing another user's profile, got {resp.status_code}"
