import requests

BASE_URL = "https://secby.ru"
USERNAME = "student_alena_2026"
PASSWORD = "SecurePass123!"
ADMIN_ACCOUNT_ID = 1


def test_user_can_login():
    """Логин и получение JWT токена."""
    payload = {"username": USERNAME, "password": PASSWORD}
    resp = requests.post(f"{BASE_URL}/api/auth/login", json=payload)
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"

    data = resp.json()
    assert "access_token" in data
    assert "token_type" in data
    assert data["token_type"] == "bearer"
    assert "user" in data
    print("✅ Login successful, token received")


def test_verify_token():
    """Проверка валидности полученного токена."""
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    verify_resp = requests.post(f"{BASE_URL}/api/auth/verify", headers=headers)
    assert verify_resp.status_code == 200, f"Token verification failed, status {verify_resp.status_code}"
    print("✅ Token is valid")


def test_user_can_get_own_profile():
    """Получение собственного профиля (User Profile)."""
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    profile_resp = requests.get(f"{BASE_URL}/api/profiles/me", headers=headers)
    assert profile_resp.status_code == 200

    data = profile_resp.json()
    assert "profile" in data
    profile = data["profile"]
    assert "id" in profile
    assert "email" in profile
    print(f"✅ Own profile fetched: id={profile['id']}, email={profile['email']}")


def test_regular_user_cannot_get_admin_profile():
    """Обычный пользователь не должен иметь доступ к профилю администратора."""
    login_resp = requests.post(f"{BASE_URL}/api/auth/login", json={"username": USERNAME, "password": PASSWORD})
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(f"{BASE_URL}/api/profiles/{ADMIN_ACCOUNT_ID}", headers=headers)
    assert resp.status_code in (403, 404), f"Expected 403 or 404, got {resp.status_code}. Response: {resp.text}"
    print(f"✅ Access to admin profile (id={ADMIN_ACCOUNT_ID}) denied, status {resp.status_code}")