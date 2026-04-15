from unittest.mock import MagicMock

from onyx.auth import jwt as jwt_module


def setup_function() -> None:
    jwt_module._fetch_public_key_payload.cache_clear()


def teardown_function() -> None:
    jwt_module._fetch_public_key_payload.cache_clear()


def test_fetch_public_key_payload_uses_safe_request_defaults(
    monkeypatch,
) -> None:
    monkeypatch.setattr(jwt_module, "JWT_PUBLIC_KEY_URL", "https://issuer.example/.well-known/jwks.json")

    response = MagicMock()
    response.status_code = 200
    response.headers = {"Content-Type": "application/json"}
    response.text = '{"keys": [{"kid": "test-key"}]}'
    response.json.return_value = {"keys": [{"kid": "test-key"}]}
    response.raise_for_status.return_value = None

    get_mock = MagicMock(return_value=response)
    monkeypatch.setattr(jwt_module.requests, "get", get_mock)

    payload = jwt_module._fetch_public_key_payload()

    assert payload is not None
    get_mock.assert_called_once_with(
        "https://issuer.example/.well-known/jwks.json",
        timeout=jwt_module._PUBLIC_KEY_FETCH_TIMEOUT_SECONDS,
        allow_redirects=False,
    )


def test_fetch_public_key_payload_rejects_redirects(monkeypatch) -> None:
    monkeypatch.setattr(jwt_module, "JWT_PUBLIC_KEY_URL", "https://issuer.example/keys")

    response = MagicMock()
    response.status_code = 302
    response.headers = {"Content-Type": "text/html"}
    response.text = ""

    monkeypatch.setattr(jwt_module.requests, "get", MagicMock(return_value=response))

    payload = jwt_module._fetch_public_key_payload()

    assert payload is None


def test_fetch_public_key_payload_rejects_oversized_payload(monkeypatch) -> None:
    monkeypatch.setattr(jwt_module, "JWT_PUBLIC_KEY_URL", "https://issuer.example/keys")

    response = MagicMock()
    response.status_code = 200
    response.headers = {"Content-Type": "application/json"}
    response.text = "{" + ("a" * jwt_module._MAX_PUBLIC_KEY_PAYLOAD_BYTES) + "}"
    response.raise_for_status.return_value = None

    monkeypatch.setattr(jwt_module.requests, "get", MagicMock(return_value=response))

    payload = jwt_module._fetch_public_key_payload()

    assert payload is None
