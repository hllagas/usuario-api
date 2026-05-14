import jwt
import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture
def client() -> TestClient:
    # Cliente HTTP para probar el endpoint sin levantar un servidor real.
    return TestClient(main.app)


def test_login_success_returns_jwt_and_metadata(client: TestClient) -> None:
    # Verifica autenticación exitosa con credenciales válidas.
    response = client.post(
        "/login",
        json={"email": "cliente@tienda.com", "password": "ClaveSegura123!"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == main.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert isinstance(data["access_token"], str)
    assert data["access_token"]

    # Valida que el JWT contenga los claims esperados.
    decoded = jwt.decode(
        data["access_token"],
        main.JWT_SECRET_KEY,
        algorithms=[main.JWT_ALGORITHM],
    )
    assert decoded["sub"] == "cliente@tienda.com"
    assert decoded["uid"] == 1
    assert "iat" in decoded
    assert "exp" in decoded


def test_login_with_invalid_password_returns_401(client: TestClient) -> None:
    # Debe rechazar contraseña incorrecta.
    response = client.post(
        "/login",
        json={"email": "cliente@tienda.com", "password": "PasswordIncorrecta1!"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid email or password"}


def test_login_with_unknown_email_returns_401(client: TestClient) -> None:
    # Debe rechazar usuarios inexistentes.
    response = client.post(
        "/login",
        json={"email": "inexistente@tienda.com", "password": "PasswordValida123!"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid email or password"}


def test_login_with_invalid_email_format_returns_422(client: TestClient) -> None:
    # Debe fallar validación de payload cuando el email no tiene formato correcto.
    response = client.post(
        "/login",
        json={"email": "email-invalido", "password": "PasswordValida123!"},
    )

    assert response.status_code == 422
    detail = response.json()["detail"]
    assert any("Invalid email format" in error["msg"] for error in detail)


def test_login_returns_500_when_token_generation_fails(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Debe devolver 500 si ocurre un error interno al firmar el token.
    def broken_create_access_token(subject: str, user_id: int) -> str:
        raise RuntimeError("token failure")

    monkeypatch.setattr(main, "create_access_token", broken_create_access_token)

    response = client.post(
        "/login",
        json={"email": "cliente@tienda.com", "password": "ClaveSegura123!"},
    )

    assert response.status_code == 500
    assert response.json() == {"detail": "Authentication service temporarily unavailable"}
