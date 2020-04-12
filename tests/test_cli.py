"""Tests for seclife.cli."""

import json
import os
import tempfile

from click.testing import CliRunner

from seclife import __version__
from seclife.cli import main
from seclife.models import SCHEMA_VERSION


class TestVersionCommand:
    def test_version_flag(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output

    def test_version_command(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["version"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["version"] == __version__
        assert data["schemaVersion"] == SCHEMA_VERSION


class TestValidateCommand:
    def test_valid_single_item(self) -> None:
        payload = json.dumps({"name": "my-secret", "location": "vault://prod/secret"})
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as fh:
            fh.write(payload)
            fh.flush()
            path = fh.name

        try:
            runner = CliRunner()
            result = runner.invoke(main, ["validate", path])
            assert result.exit_code == 0
            assert "1 item(s) validated" in result.output
        finally:
            os.unlink(path)

    def test_valid_list(self) -> None:
        payload = json.dumps(
            [
                {"name": "secret-a", "location": "/a"},
                {"name": "secret-b", "location": "/b"},
            ]
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as fh:
            fh.write(payload)
            fh.flush()
            path = fh.name

        try:
            runner = CliRunner()
            result = runner.invoke(main, ["validate", path])
            assert result.exit_code == 0
            assert "2 item(s) validated" in result.output
        finally:
            os.unlink(path)

    def test_invalid_item(self) -> None:
        payload = json.dumps({"bad_field": True})
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as fh:
            fh.write(payload)
            fh.flush()
            path = fh.name

        try:
            runner = CliRunner()
            result = runner.invoke(main, ["validate", path])
            assert result.exit_code != 0
        finally:
            os.unlink(path)

    def test_nonexistent_file(self) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "/tmp/nonexistent_xyz.json"])
        assert result.exit_code != 0
