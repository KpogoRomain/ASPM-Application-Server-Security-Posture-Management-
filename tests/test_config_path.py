from pathlib import Path

from aspm.config import default_config_path


def make_project(root: Path) -> Path:
    (root / "config").mkdir(parents=True)
    f = root / "config" / "aspm.yml"
    f.write_text("dojo: {url: http://x}\n")
    return f


def test_env_var_wins(monkeypatch, tmp_path):
    monkeypatch.setenv("ASPM_CONFIG", "/somewhere/else.yml")
    assert default_config_path(tmp_path) == Path("/somewhere/else.yml")


def test_current_folder_is_used_when_it_has_a_config(monkeypatch, tmp_path):
    work, proj = tmp_path / "work", tmp_path / "proj"
    make_project(work); make_project(proj)
    monkeypatch.chdir(work)
    assert default_config_path(proj) == Path("config/aspm.yml")


def test_falls_back_to_the_project_folder_from_any_other_folder(monkeypatch, tmp_path):
    """The reported bug: `aspm doctor` from ~ looked for ~/config/aspm.yml."""
    proj, elsewhere = tmp_path / "proj", tmp_path / "home"
    expected = make_project(proj)
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    assert default_config_path(proj) == expected


def test_nothing_found_returns_the_relative_path_for_a_clear_error(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert default_config_path(tmp_path / "empty") == Path("config/aspm.yml")
