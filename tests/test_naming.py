import re
import tomllib
from pathlib import Path


def test_skill_names_match_repository_convention():
    repo = Path(__file__).resolve().parents[1]
    name = "prompt-guard"
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+){1,2}", name), f"Invalid skill name: {name}"
    assert not name.startswith(("claude-", "agent-")), f"Reserved prefix in skill name: {name}"

    skill_file = repo / "SKILL.md"
    front_matter = re.match(
        r"\A---[ \t]*\n(.*?)^---[ \t]*$",
        skill_file.read_text(encoding="utf-8"),
        re.MULTILINE | re.DOTALL,
    )
    assert front_matter, "SKILL.md is missing front matter"
    name_field = re.search(
        r"""^name:[ \t]+(['"]?)([a-z0-9-]+)\1(?:[ \t]+#.*)?[ \t]*$""",
        front_matter[1],
        re.MULTILINE,
    )
    assert name_field and name_field[2] == name, f"SKILL.md name must be {name}"

    readme = (repo / "README.md").read_text(encoding="utf-8")
    title = re.search(r"^ {0,3}#(?:[ \t]+(.*?)(?:[ \t]+#+)?)?[ \t]*$", readme, re.MULTILINE)
    assert title and title[1] == name, f"README.md H1 must be {name}"

    pyproject = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["name"] == "prompt-guard-scanner", (
        "pyproject.toml project.name must be prompt-guard-scanner"
    )
    assert project["scripts"].get("prompt-guard") == "prompt_guard.cli:main"
    assert pyproject["tool"]["uv"]["build-backend"]["module-name"] == "prompt_guard"
