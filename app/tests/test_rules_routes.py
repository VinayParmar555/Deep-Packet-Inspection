import pytest
from unittest.mock import AsyncMock
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routes import rules_routes


@pytest.fixture(scope="module")
def engine():
    return AsyncMock()


@pytest.fixture(scope="module")
def client(engine):
    app = FastAPI()
    app.include_router(rules_routes.create_router(engine))
    return TestClient(app)


@pytest.fixture(autouse=True)
def reset_engine(engine):
    engine.reset_mock()


# ---------- Port rules ----------

def test_block_port(client, engine):
    resp = client.post("/rules/port/8080")
    assert resp.status_code == 200
    assert resp.json() == {"message": "port 8080 blocked"}
    engine.block_port.assert_awaited_once_with(8080)


def test_unblock_port(client, engine):
    resp = client.delete("/rules/port/8080")
    assert resp.status_code == 200
    assert resp.json() == {"message": "port 8080 unblocked"}
    engine.unblock_port.assert_awaited_once_with(8080)


def test_list_blocked_ports(client, engine):
    engine.get_blocked_ports.return_value = ["443", "8080"]
    resp = client.get("/rules/port")
    assert resp.status_code == 200
    assert resp.json() == ["443", "8080"]


@pytest.mark.parametrize("port", [0, 65536, 70000, -1])
def test_port_out_of_range_rejected(client, engine, port):
    resp = client.post(f"/rules/port/{port}")
    assert resp.status_code == 422
    engine.block_port.assert_not_awaited()


def test_port_must_be_a_number(client, engine):
    resp = client.post("/rules/port/abc")
    assert resp.status_code == 422
    engine.block_port.assert_not_awaited()


# ---------- Existing rule types still work ----------

def test_block_ip(client, engine):
    resp = client.post("/rules/ip/1.2.3.4")
    assert resp.status_code == 200
    engine.block_ip.assert_awaited_once_with("1.2.3.4")


def test_invalid_ip_rejected(client, engine):
    resp = client.post("/rules/ip/not-an-ip")
    assert resp.status_code == 422
    engine.block_ip.assert_not_awaited()
