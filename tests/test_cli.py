from cloudsentinel import cli


def test_cli_defaults_to_dry_run(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["cloudsentinel"])
    cli.main()
    assert "dry-run" in capsys.readouterr().out
