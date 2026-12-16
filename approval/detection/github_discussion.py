"""Operator policy for GitHub writes in turns nobody asked for (local patch, not upstream).

``remote_vcs`` refuses every ``gh api`` write in an unattended deny-mode turn and lets everything else
through, so a cron job could not post an issue comment through the API but could push a feature
branch and open a pull request. An operator who wants an agent to take part in discussion without
writing code sets::

    approvals:
      unattended_github:
        discussion_owners: [my-org]   # comments and new issues in these owners' repositories
        deny_code_writes: true        # no git push or gh pr create in unattended turns

With ``discussion_owners`` set, a comment or new issue in a listed owner's repository is allowed (the
``gh issue comment|create`` / ``gh pr comment`` commands and the matching ``gh api`` POST), and one
anywhere else, or with no ``-R owner/repo`` to say where, is refused. With ``deny_code_writes`` every
``git push`` and ``gh pr create`` is refused, feature branches included. Without the section nothing
changes. A command this module cannot read word by word keeps the stricter result.
"""

from __future__ import annotations

import re
import shlex

GH_DISCUSSION_OUTSIDE_DESCRIPTION = (
    "GitHub comment or issue outside approvals.unattended_github.discussion_owners "
    "(name the repository with -R owner/repo)")
CODE_WRITE_DESCRIPTION = "code write (git push / gh pr create) with approvals.unattended_github.deny_code_writes"

_CONTROL = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&", ";;"}
# Text that runs another command inside an argument. A body with backticks goes through --body-file.
_SUBSTITUTION = re.compile(r"\$\(|`|<\(|>\(")
_ENDPOINT = re.compile(r"^/?repos/([^/\s]+)/[^/\s]+/issues(?:/\d+/comments)?/?$", re.IGNORECASE)
_URL_OWNER = re.compile(r"^https?://github\.com/([^/\s]+)/", re.IGNORECASE)
# gh api options that take a value (the endpoint is the first word that is neither an option nor a value).
_API_VALUED = {"-X", "--method", "-H", "--header", "-f", "--raw-field", "-F", "--field", "--input", "-q", "--jq",
               "-t", "--template", "--hostname", "-p", "--preview", "--cache"}


def load_policy() -> tuple[frozenset[str], bool]:
    """(discussion owners, lowercased; deny code writes) from ``approvals.unattended_github``."""
    try:
        from hermes_cli.config import cfg_get, load_config_readonly
        section = cfg_get(load_config_readonly(), "approvals", "unattended_github", default=None) or {}
        if not isinstance(section, dict):
            return frozenset(), False
        owners = section.get("discussion_owners") or []
        if isinstance(owners, str):
            owners = [owners]
        return (frozenset(str(o).strip().lower() for o in owners if str(o).strip()),
                section.get("deny_code_writes") is True)
    except Exception:
        return frozenset(), False


def _segments(text: str) -> list[list[str]] | None:
    """Shell words per simple command; None when the text cannot be read that way."""
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
        lexer.whitespace_split = True
        lexer.commenters = "#"
        tokens = list(lexer)
    except ValueError:
        return None
    segments, current = [], []
    for token in tokens:
        if token in _CONTROL:
            if current:
                segments.append(current)
            current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments


def _gh_args(words: list[str]) -> list[str] | None:
    """Arguments after a ``gh`` at the start of *words* (past ``env``-style assignments), else None."""
    i = 0
    while i < len(words) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[i]):
        i += 1
    if i < len(words) and words[i].rsplit("/", 1)[-1] == "gh":
        return words[i + 1:]
    return None


def _repo_option_owner(args: list[str]) -> str | None:
    for i, word in enumerate(args):
        if word in ("-R", "--repo") and i + 1 < len(args):
            return args[i + 1].split("/", 1)[0].lower() if "/" in args[i + 1] else None
        if word.startswith("--repo="):
            value = word.split("=", 1)[1]
            return value.split("/", 1)[0].lower() if "/" in value else None
    return None


def _discussion_owner(args: list[str]) -> tuple[bool, str | None]:
    """(is a comment / new issue, owner it targets or None when unknown) for one gh call."""
    head = [a for a in args if not a.startswith("-")][:2]
    if head in (["issue", "comment"], ["issue", "create"], ["pr", "comment"]):
        owner = _repo_option_owner(args)
        if owner is None:
            for word in args:
                match = _URL_OWNER.match(word)
                if match:
                    owner = match.group(1).lower()
                    break
        return True, owner
    return False, None


def _api_discussion_owner(args: list[str]) -> str | None:
    """Owner of a ``gh api`` POST that creates an issue or issue/PR comment, else None."""
    if not args or args[0] != "api":
        return None
    endpoint, method, i = None, None, 1
    while i < len(args):
        word = args[i]
        if word in _API_VALUED:
            if word in ("-X", "--method") and i + 1 < len(args):
                method = args[i + 1].upper()
            i += 2
            continue
        if word.startswith("--method="):
            method = word.split("=", 1)[1].upper()
        elif word.startswith("-X") and len(word) > 2:
            method = word[2:].upper()
        elif not word.startswith("-") and endpoint is None:
            endpoint = word
        i += 1
    if endpoint is None or method not in (None, "POST"):
        return None
    match = _ENDPOINT.match(endpoint.split("?", 1)[0])
    return match.group(1).lower() if match else None


def _is_code_write(args_or_words: list[str], gh: bool) -> bool:
    if gh:
        head = [a for a in args_or_words if not a.startswith("-")][:2]
        return head == ["pr", "create"]
    words = args_or_words
    if not words or words[0].rsplit("/", 1)[-1] != "git":
        return False
    rest, i = words[1:], 0
    while i < len(rest) and rest[i].startswith("-"):
        i += 2 if rest[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") else 1
    return i < len(rest) and rest[i] == "push" and not any(w in ("--dry-run", "-n") for w in rest[i + 1:])


def review(flagged_api_write: bool, owners: frozenset[str], deny_code: bool,
           variants) -> tuple[bool, list[str]]:
    """Apply the policy to one command.

    Returns (clear the remote_vcs ``gh api`` write finding, extra findings to refuse). The finding is
    cleared only when every ``gh api`` call in every reading of the command is an allowed discussion
    write and nothing in it runs a substituted command.
    """
    extra: dict[str, None] = {}
    clear = bool(owners) and flagged_api_write
    for text in variants:
        segments = _segments(text)
        if segments is None:
            clear = False
            if owners or deny_code:
                # Cannot tell where a comment goes or whether it pushes: refuse what the policy names.
                if owners and re.search(r"\bgh\b[^\n]*\b(?:issue|pr)\b[^\n]*\b(?:comment|create)\b", text):
                    extra[GH_DISCUSSION_OUTSIDE_DESCRIPTION] = None
                if deny_code and re.search(r"\bgit\b[^\n]*\bpush\b|\bgh\b[^\n]*\bpr\b[^\n]*\bcreate\b", text):
                    extra[CODE_WRITE_DESCRIPTION] = None
            continue
        if _SUBSTITUTION.search(text):
            clear = False
        for words in segments:
            args = _gh_args(words)
            if args is not None:
                if deny_code and _is_code_write(args, gh=True):
                    extra[CODE_WRITE_DESCRIPTION] = None
                if owners:
                    is_discussion, owner = _discussion_owner(args)
                    if is_discussion and owner not in owners:
                        extra[GH_DISCUSSION_OUTSIDE_DESCRIPTION] = None
                if args and args[0] == "api" and _api_discussion_owner(args) not in owners:
                    # Any other gh api call keeps the remote_vcs finding (reads included: cheap, strict).
                    if _api_is_write(args):
                        clear = False
            elif deny_code and _is_code_write(words, gh=False):
                extra[CODE_WRITE_DESCRIPTION] = None
    if extra:
        clear = False
    return clear, list(extra)


def _api_is_write(args: list[str]) -> bool:
    """True unless this gh api call is plainly a read (no fields/input and GET/HEAD or no method)."""
    method, has_body = None, False
    for i, word in enumerate(args):
        if word in ("-X", "--method") and i + 1 < len(args):
            method = args[i + 1].upper()
        elif word.startswith("--method="):
            method = word.split("=", 1)[1].upper()
        elif word.startswith("-X") and len(word) > 2:
            method = word[2:].upper()
        elif word in ("-f", "-F", "--field", "--raw-field", "--input") or word.startswith(("--field=", "--raw-field=", "--input=")):
            has_body = True
        elif word == "graphql":
            has_body = True  # a graphql call is a POST; remote_vcs decides whether it is a mutation
    if method in ("GET", "HEAD"):
        return False
    return method is not None or has_body
