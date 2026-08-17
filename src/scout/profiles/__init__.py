"""Testing profiles — curated domain knowledge per environment type."""

from __future__ import annotations

from pathlib import Path

PROFILES_DIR = Path(__file__).parent


def load_profile(profile_id: str) -> str:
    """Load a profile's Markdown content by ID. Raises ValueError if not found."""
    path = PROFILES_DIR / f"{profile_id}.md"
    if not path.is_file():
        available = [p.stem for p in sorted(PROFILES_DIR.glob("*.md"))]
        raise ValueError(f"Unknown profile '{profile_id}'. Available: {', '.join(available) or 'none'}")
    return path.read_text()


def list_profiles() -> list[tuple[str, str]]:
    """Return (id, description) pairs for all available profiles."""
    results = []
    for path in sorted(PROFILES_DIR.glob("*.md")):
        lines = path.read_text().splitlines()
        description = ""
        for line in lines[1:]:
            stripped = line.strip()
            if stripped:
                description = stripped
                break
        results.append((path.stem, description))
    return results
