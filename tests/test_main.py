from __future__ import annotations

import main


def test_main_uses_safe_local_defaults(monkeypatch) -> None:
    calls = []
    monkeypatch.delenv("IRA_HOST", raising=False)
    monkeypatch.delenv("IRA_PORT", raising=False)
    monkeypatch.setattr(main.uvicorn, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    main.main()

    assert calls == [(('ira.api:app',), {"host": "127.0.0.1", "port": 8000, "reload": False})]


def test_main_respects_host_and_port_environment(monkeypatch) -> None:
    calls = []
    monkeypatch.setenv("IRA_HOST", "0.0.0.0")
    monkeypatch.setenv("IRA_PORT", "8123")
    monkeypatch.setattr(main.uvicorn, "run", lambda *args, **kwargs: calls.append(kwargs))

    main.main()

    assert calls[0]["host"] == "0.0.0.0"
    assert calls[0]["port"] == 8123
