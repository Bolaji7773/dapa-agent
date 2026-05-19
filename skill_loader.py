import os

SKILLS_DIR = os.path.join(os.path.dirname(__file__), "skills")

_cache: dict[str, str] = {}


def load_skill(name: str) -> str:
    """Load a skill .md file only when needed. Cache in-process."""
    if name in _cache:
        return _cache[name]

    path = os.path.join(SKILLS_DIR, f"{name}.md")
    if not os.path.exists(path):
        return f"# SKILL: {name}\nNo skill file found. Use general security expertise."

    with open(path, "r") as f:
        content = f.read()

    _cache[name] = content
    return content


def clear_cache():
    _cache.clear()


def load_contract_skills_block() -> str:
    """Structured vulnerability-class toolkit (Python skills module)."""
    try:
        from skills.smart_contract_skills import build_skills_context_block

        return build_skills_context_block()
    except Exception:
        return ""