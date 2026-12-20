"""Homograph, confusable-character, and typosquatting helpers."""

import re
import unicodedata

# Common Unicode (Cyrillic/Greek/extended Latin) and ASCII visual lookalikes mapped to plain ASCII Latin
_CONFUSABLE_CHAR_MAP = str.maketrans(
    {
        # Digit lookalikes
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        # Extended Latin lookalikes not stripped by NFKD
        "\u00f8": "o",  # ø
        "\u0142": "l",  # ł
        "\u0131": "i",  # ı
        "\u0111": "d",  # đ
        "\u00df": "s",  # ß
        # Cyrillic homoglyphs
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0456": "i",  # і
        "\u0455": "s",  # ѕ
        "\u043a": "k",  # к
        "\u043c": "m",  # м
        # Greek homoglyphs
        "\u03b1": "a",  # α
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
    }
)

_MULTI_CHAR_REPLACEMENTS = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
)


def fold_confusables(label: str) -> str:
    """Convert accented letters, lookalike digits, and homoglyphs into an ASCII skeleton."""
    # Decompose accented characters (e.g. ö -> o + combining diaeresis) and drop combining marks
    decomposed = unicodedata.normalize("NFKD", label.lower())
    without_marks = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    folded = without_marks.translate(_CONFUSABLE_CHAR_MAP)
    for fake, real in _MULTI_CHAR_REPLACEMENTS:
        folded = folded.replace(fake, real)
    return folded


def levenshtein_distance(a: str, b: str) -> int:
    """Compute edit distance between two short strings (pure Python, no extra deps)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev_row = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        curr_row = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            curr_row.append(
                min(
                    curr_row[j - 1] + 1,      # insertion
                    prev_row[j] + 1,          # deletion
                    prev_row[j - 1] + cost,   # substitution
                )
            )
        prev_row = curr_row
    return prev_row[-1]


def split_domain_tokens(domain_without_tld: str) -> list[str]:
    """Split a domain label on hyphens and dots into lowercase tokens."""
    return [tok for tok in re.split(r"[-.]+", domain_without_tld.lower()) if tok]
