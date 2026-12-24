"""
Settings files for scans.

A settings file is TOML whose keys are the long names of the options of
`zelythion scan`, such as `max-pages = 100`. Options on the command line win.

Settings files are meant to be shared, for example in a repository, so some options
are not accepted in them:

- `yes`, `lab-mode`, and `insecure` confirm authorization or lower a protection. Whoever
  starts the scan has to decide on them.
- Credentials. `auth-header` only takes references to files, written as `@FILE`.
"""

from __future__ import annotations

import tomllib
from collections.abc import Callable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, get_args, get_type_hints

_COMMAND_LINE_ONLY = frozenset({"yes", "lab-mode", "insecure"})
_NOT_SETTINGS = frozenset({"config", "help"})

Settings = dict[str, Any]


def load_settings(path: Path, command: Callable[..., None], options: Mapping[str, str]) -> Settings:
    """
    Read a settings file and return its values by parameter name.

    Args:
        path: The settings file.
        command: The function of the command, whose annotations give the types and limits.
        options: Parameter names of the command by long option name, without dashes.

    Raises:
        OSError: If the file cannot be read.
        ValueError: If it is not valid, or has a setting that is unknown or not allowed.
    """
    try:
        settings = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"{path} is not valid TOML: {exc}") from None

    types = get_type_hints(command, include_extras=True)
    values = {}
    for key, value in settings.items():
        if key in _COMMAND_LINE_ONLY:
            raise ValueError(f"{path}: {key} can only be given on the command line.")
        if key not in options or key in _NOT_SETTINGS:
            raise ValueError(f"{path}: unknown setting {key}.")
        if problem := _problem(types[options[key]], value):
            raise ValueError(f"{path}: {key} must be {problem}.")
        if key == "auth-header" and not all(header.startswith("@") for header in value):
            raise ValueError(
                f"{path}: auth-header must name a file, such as '@login.txt'. Settings files "
                "are often shared, so they must not contain credentials."
            )
        values[options[key]] = value
    return values


def _problem(annotation: Any, value: Any) -> str | None:
    """
    Describe what is expected if a value does not fit the annotation of a parameter.

    Typer would convert values of other types. It would reject those beyond a limit, but
    with exit code 2, which stands for critical findings.
    """
    type_hint, option = get_args(annotation)[:2]
    accepted = {type_hint, *get_args(type_hint)}  # Of "int | None", both int and None.
    if bool in accepted:
        return None if isinstance(value, bool) else "true or false"
    if int in accepted or float in accepted:
        expected = "a number" if float in accepted else "a whole number"
        if type(value) is not int and (type(value) is not float or int in accepted):
            return expected
        # Written so that nan does not pass.
        fits = option.min <= value <= option.max
        return None if fits else f"{expected} from {option.min:g} to {option.max:g}"
    if list[str] in accepted:
        is_list = isinstance(value, list) and all(isinstance(item, str) for item in value)
        return None if is_list else "a list of strings"
    for choices in accepted:
        if isinstance(choices, type) and issubclass(choices, StrEnum):
            names = [choice.value for choice in choices]
            return None if value in names else f"one of {', '.join(names)}"
    return None if isinstance(value, str) else "a string"
