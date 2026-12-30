"""Сессия пользователя в ConfigManager: недавние проекты и последний проект.

Чистые юниты без Qt: список недавних (порядок/дедупликация/лимит),
синхронизация last_project, forget/clear, prune исчезнувших каталогов,
санитизация мусора из settings.json, персистентность между экземплярами.
"""
from pathlib import Path

from core.config_manager import RECENT_PROJECTS_LIMIT, ConfigManager


def _cfg(tmp_path: Path) -> ConfigManager:
    return ConfigManager(tmp_path / "settings.json")


def test_remember_project_orders_dedupes_and_limits(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    a, b = tmp_path / "a", tmp_path / "b"
    cfg.remember_project(a)
    assert cfg.last_opened_project() == str(a)
    cfg.remember_project(b)
    cfg.remember_project(a)  # повтор — наверх, без дубля
    assert cfg.recent_project_list() == [str(a), str(b)]
    assert cfg.last_opened_project() == str(a)
    for i in range(RECENT_PROJECTS_LIMIT + 5):
        cfg.remember_project(tmp_path / f"p{i}")
    recent = cfg.recent_project_list()
    assert len(recent) == RECENT_PROJECTS_LIMIT
    assert recent[0] == str(tmp_path / f"p{RECENT_PROJECTS_LIMIT + 4}")
    assert cfg.last_opened_project() == recent[0]


def test_forget_and_clear_fix_last_project(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    a, b, c = (tmp_path / n for n in "abc")
    for p in (a, b, c):
        cfg.remember_project(p)
    cfg.forget_project(c)  # последний убран -> предыдущий свежий
    assert cfg.recent_project_list() == [str(b), str(a)]
    assert cfg.last_opened_project() == str(b)
    cfg.forget_project(a)
    cfg.clear_recent_projects()
    assert cfg.recent_project_list() == []
    assert cfg.last_opened_project() == ""


def test_prune_drops_missing_dirs(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    cfg.remember_project(tmp_path / "ghost")
    cfg.remember_project(real)
    cfg.remember_project(tmp_path / "ghost2")  # последний — исчезнувший
    pruned = cfg.prune_recent_projects()
    assert pruned == [str(real)]
    assert cfg.last_opened_project() == str(real)


def test_recent_list_sanitizes_junk_from_settings(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.settings["recent_projects"] = [123, "", None, "/x", "/x", "/y"]
    cfg.settings["last_project"] = "/y"
    assert cfg.recent_project_list() == ["/x", "/y"]
    assert cfg.last_opened_project() == "/y"


def test_recent_projects_persist_across_instances(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    cfg = ConfigManager(path)
    cfg.remember_project(tmp_path / "proj")
    again = ConfigManager(path)
    assert again.recent_project_list() == [str(tmp_path / "proj")]
    assert again.last_opened_project() == str(tmp_path / "proj")
    # Автовосстановление по умолчанию включено
    assert again.settings["restore_last_project"] is True
