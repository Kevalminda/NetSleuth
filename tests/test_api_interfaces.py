"""Mocked interface discovery exercised through the complete ASGI application."""
import asyncio
import errno
import json
from unittest.mock import Mock

import pytest

from api.config import Settings
from api.main import create_app
from api.routes import interfaces


def request(path="/api/v1/interfaces", method="GET"):
    async def run():
        messages = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            messages.append(message)

        await create_app(Settings())({
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
            "query_string": b"", "root_path": "", "headers": [],
            "client": ("127.0.0.1", 12345), "server": ("127.0.0.1", 8000),
        }, receive, send)
        status = next(m["status"] for m in messages if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
        return status, json.loads(body)
    return asyncio.run(run())


@pytest.fixture
def provider(monkeypatch):
    mocked = Mock(spec=["list_interfaces", "default_interface", "interface_label", "capture_live", "save_capture"])
    mocked.list_interfaces.return_value = [r"\Device\NPF_{TEST-A}", "eth-test"]
    mocked.default_interface.return_value = "eth-test"
    mocked.interface_label.side_effect = lambda name: f"Adapter — {name}"
    monkeypatch.setattr(interfaces, "interface_provider", lambda: mocked)
    yield mocked
    mocked.capture_live.assert_not_called()
    mocked.save_capture.assert_not_called()


def test_inventory_preserves_names_labels_and_default(provider):
    status, data = request()
    assert status == 200
    assert data == {"interfaces": [
        {"name": r"\Device\NPF_{TEST-A}", "display_label": r"Adapter — \Device\NPF_{TEST-A}", "is_default": False},
        {"name": "eth-test", "display_label": "Adapter — eth-test", "is_default": True},
    ]}
    provider.list_interfaces.assert_called_once_with()
    provider.default_interface.assert_called_once_with()
    assert provider.interface_label.call_count == 2


@pytest.mark.parametrize("default", [None, "missing-adapter", ""])
def test_unknown_default_never_invents_interface(provider, default):
    provider.default_interface.return_value = default
    status, data = request()
    assert status == 200 and len(data["interfaces"]) == 2
    assert not any(item["is_default"] for item in data["interfaces"])


def test_empty_inventory(provider):
    provider.list_interfaces.return_value = []
    assert request() == (200, {"interfaces": []})
    provider.default_interface.assert_not_called()
    provider.interface_label.assert_not_called()


def test_duplicates_and_label_fallback(provider):
    provider.list_interfaces.return_value = ["eth-test", "eth-test"]
    provider.interface_label.side_effect = lambda name: name
    assert request() == (200, {"interfaces": [
        {"name": "eth-test", "display_label": "eth-test", "is_default": True},
    ]})
    provider.interface_label.assert_called_once_with("eth-test")


@pytest.mark.parametrize("inventory", [None, "eth-test", [None], [42], [""], [" "]])
def test_invalid_inventory_returns_structured_failure(provider, inventory):
    provider.list_interfaces.return_value = inventory
    status, data = request()
    assert status == 503
    assert data["error"]["code"] == "INTERFACE_DISCOVERY_FAILED"


@pytest.mark.parametrize("stage", ["list_interfaces", "default_interface", "interface_label"])
@pytest.mark.parametrize("exception,status,code", [
    (PermissionError("private detail"), 403, "INTERFACE_PERMISSION_DENIED"),
    (OSError(errno.EPERM, "private detail"), 403, "INTERFACE_PERMISSION_DENIED"),
    (OSError("This operation requires Npcap."), 503, "NPCAP_UNAVAILABLE"),
    (OSError("Could not load wpcap.dll"), 503, "NPCAP_UNAVAILABLE"),
    (RuntimeError("private detail"), 503, "INTERFACE_DISCOVERY_FAILED"),
])
def test_failure_conventions_at_each_stage(provider, stage, exception, status, code):
    getattr(provider, stage).side_effect = exception
    actual_status, data = request()
    assert actual_status == status
    assert set(data) == {"error"}
    assert data["error"]["code"] == code
    assert data["error"]["message"] and data["error"]["suggested_action"]
    assert data["error"]["retryable"] is (code == "INTERFACE_DISCOVERY_FAILED")
    assert "private detail" not in json.dumps(data)
    assert request("/api/v1/health")[1]["capture"]["readiness"] == "not_checked"


def test_windows_access_denied(provider):
    error = OSError("Access denied")
    error.winerror = 5
    provider.list_interfaces.side_effect = error
    assert request()[0] == 403


def test_optional_import_failure_does_not_break_health(monkeypatch):
    loader = Mock(side_effect=ImportError("Could not load Packet.dll"))
    monkeypatch.setattr(interfaces, "interface_provider", loader)
    assert request("/api/v1/health")[0] == 200
    loader.assert_not_called()
    status, data = request()
    assert status == 503 and data["error"]["code"] == "NPCAP_UNAVAILABLE"


def test_requests_do_not_reuse_stale_inventory(provider):
    assert len(request()[1]["interfaces"]) == 2
    provider.list_interfaces.return_value = []
    assert request() == (200, {"interfaces": []})


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_read_only_methods(provider, method):
    assert request(method=method)[0] == 405
    provider.list_interfaces.assert_not_called()


def test_openapi_documents_success_and_errors():
    operation = create_app(Settings()).openapi()["paths"]["/api/v1/interfaces"]
    assert set(operation) == {"get"}
    assert set(operation["get"]["responses"]) == {"200", "403", "503"}
