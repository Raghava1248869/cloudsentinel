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


def test_cli_rollback_without_resource_or_snapshot_refuses(capsys):
    assert cli.main(["--rollback", "s3-public"]) == 2
    assert "Refusing" in capsys.readouterr().out
    assert cli.main(
        ["--rollback", "s3-public", "--resource", "bucket"]) == 2
    assert "--snapshot is required" in capsys.readouterr().out


def test_cli_rollback_with_unusable_snapshot_refuses(tmp_path, capsys):
    snapshot = tmp_path / "audit.jsonl"
    snapshot.write_text('{"control": "s3-public", "resource": "other"}\n')
    code = cli.main([
        "--rollback", "s3-public", "--resource", "bucket",
        "--snapshot", str(snapshot),
    ])
    assert code == 2
    assert "Refusing to roll back" in capsys.readouterr().out


def test_cli_check_and_apply_are_mutually_exclusive():
    import pytest

    with pytest.raises(SystemExit):
        cli.main(["--check", "all", "--apply", "s3-public",
                  "--resource", "bucket"])


def test_console_script_entry_point_declared():
    """H4: `cloudsentinel` command exists after pip install."""
    from pathlib import Path

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = pyproject.read_text()
    assert "[project.scripts]" in text
    assert 'cloudsentinel = "cloudsentinel.cli:main"' in text
