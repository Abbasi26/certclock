"""IMAP STARTTLS certificate collection without mailbox access."""

import datetime as dt
from unittest.mock import Mock

import pytest

from certclock.cli import main
from certclock.collectors import tls
from certclock.hosts import parse_hosts


@pytest.mark.parametrize(
    ("address", "host", "port", "sni"),
    [
        ("imap://mail.example.test", "mail.example.test", 143, "mail.example.test"),
        ("imap://mail.example.test:1143", "mail.example.test", 1143, "mail.example.test"),
        ("imap://[::1]:1143 mail.example.test", "::1", 1143, "mail.example.test"),
    ],
)
def test_imap_endpoint(address, host, port, sni):
    endpoint = parse_hosts(address)[0]
    assert (endpoint.host, endpoint.port, endpoint.sni, endpoint.transport) == (host, port, sni, "imap")
    assert endpoint.detail == f"imap://{'[::1]' if host == '::1' else host}:{port} SNI {sni}"


@pytest.mark.parametrize("authority", [":143", "mail.example.test:bad", "mail.example.test:0", "user@mail.example.test"])
def test_imap_rejects_invalid_endpoint(authority):
    with pytest.raises(ValueError):
        parse_hosts(f"imap://{authority}")


def test_imap_collects_leaf_and_uses_sni(leaf, imap_server, monkeypatch):
    monkeypatch.setattr(tls.shutil, "which", lambda _name: None)
    with imap_server(leaf) as server:
        result = tls.TlsCollector(parse_hosts(f"imap://127.0.0.1:{server.port} app.example.test")).collect()
    assert not result.gaps
    assert result.observations[0].der == leaf.der
    assert result.observations[0].requested_name == "app.example.test"
    assert result.observations[0].detail.startswith("imap://")
    assert server.names == ["app.example.test"]
    assert [line.split()[1] for line in server.commands] == [b"CAPABILITY", b"STARTTLS"]


@pytest.mark.parametrize("mode", ["no-starttls", "rejected", "invalid", "timeout", "oversized"])
def test_imap_failure_is_gap_without_fallback(leaf, imap_server, monkeypatch, mode):
    fallback = Mock(side_effect=AssertionError("unexpected fallback"))
    monkeypatch.setattr(tls, "_chain_from_openssl", fallback)
    with imap_server(leaf, mode) as server:
        result = tls.TlsCollector(parse_hosts(f"imap://127.0.0.1:{server.port}"), timeout=0.1).collect()
    assert not result.observations
    assert len(result.gaps) == 1
    assert "IMAP" in result.gaps[0].message
    fallback.assert_not_called()


def test_imap_openssl_reads_chain(leaf, monkeypatch):
    run = Mock(return_value=tls.subprocess.CompletedProcess([], 0, stdout=leaf.pem))
    monkeypatch.setattr(tls.shutil, "which", lambda _name: "/example/openssl")
    monkeypatch.setattr(tls.subprocess, "run", run)
    assert tls._chain_from_openssl(parse_hosts("imap://mail.example.test")[0], 2) == [leaf.der]
    assert run.call_args.args[0][-2:] == ["-starttls", "imap"]


def test_check_reads_imap_starttls(leaf, now, imap_server, monkeypatch, capsys):
    monkeypatch.setattr("certclock.check.utcnow", lambda: now + dt.timedelta(days=39))
    monkeypatch.setattr(tls.shutil, "which", lambda _name: None)
    with imap_server(leaf) as server:
        code = main(["check", "--host", f"imap://127.0.0.1:{server.port} app.example.test"])
    assert code == 2
    assert "app.example.test" in capsys.readouterr().out
