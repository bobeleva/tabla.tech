"""What the tools say to a person, in seven languages.

The sentences are in `words/`, one file for a language, all with the same keys; one more file there, and a line in
LANGUAGES, is one more language. `say` gives the English sentence, which also remembers its key, so that whoever
shows it can ask for it `into` the language of the reader. What is written into the records is written in the
language of the case (`language` in case.yaml), and stays as it was written.
"""

import json
import re
from pathlib import Path

LANGUAGES = {  # the name it calls itself; as tesseract and as Apple's Vision name it, None where Vision does not read it
    "ar": ("العربية", "ara", "ar-SA"),
    "zh": ("中文", "chi_sim", "zh-Hans"),
    "en": ("English", "eng", "en-US"),
    "fr": ("Français", "fra", "fr-FR"),
    "el": ("Ελληνικά", "ell", None),
    "ru": ("Русский", "rus", "ru-RU"),
    "es": ("Español", "spa", "es-ES"),
}
RIGHT_TO_LEFT = ("ar",)
WORDS = {code: json.loads(Path(__file__).with_name("words").joinpath(f"{code}.json").read_text(encoding="utf-8")) for code in LANGUAGES}


class Said(str):
    """A sentence in English, with its key and what was put into it."""
    key, fields = "", {}


def say(key, **fields):
    said = Said(WORDS["en"][key].format(**fields))
    said.key, said.fields = key, fields
    return said


def into(language, said):
    """The same sentence in another language; what has no key is given as it is."""
    if isinstance(said, Exception):
        said = said.args[0] if len(said.args) == 1 and isinstance(said.args[0], Said) else str(said)
    if not isinstance(said, Said):
        return str(said)
    fields = {k: into(language, v) if isinstance(v, (Said, Exception)) else v for k, v in said.fields.items()}
    if language in RIGHT_TO_LEFT:  # a name or a number keeps its own direction inside the sentence
        fields = {k: f"\u2068{v}\u2069" for k, v in fields.items()}
    return WORDS[language][said.key].format(**fields)


def wanted(header):
    """The first language of ours in what a browser asks for (Accept-Language), or None."""
    asked = []
    for n, part in enumerate(str(header or "").split(",")):
        name, _, more = part.strip().partition(";")
        weight = re.search(r"q=([0-9.]+)", more)
        try:
            asked.append((-float(weight[1]) if weight else -1.0, n, name.strip().lower().split("-")[0]))
        except ValueError:
            continue
    return next((code for q, _, code in sorted(asked) if q < 0 and code in LANGUAGES), None)
