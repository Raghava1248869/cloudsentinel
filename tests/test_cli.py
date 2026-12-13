from cloudsentinel import cli


def test_cli_defaults_to_dry_run(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["cloudsentinel"])
    assert cli.main() == 0
    assert "dry-run" in capsys.readouterr().out


def test_cli_apply_without_resource_refuses(capsys):
    assert cli.main(["--apply", "s3-public"]) == 2
    assert "Refusing" in capsys.readouterr().out


def test_cli_apply_sg_without_replacement_cidr_refuses(capsys):
    assert cli.main(["--apply", "sg-open-admin", "--resource", "sg-1"]) == 2
    assert "Refusing" in capsys.readouterr().out
