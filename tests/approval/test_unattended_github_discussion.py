"""approvals.unattended_github (local patch for poseidonresearch/code#3140).

An unattended agent may comment and open issues in the listed owners' repositories and may not push
code or open pull requests; everything else the remote_vcs gate refuses stays refused.
"""
import pytest

from approval import context as approval_context
from approval.detection import github_discussion
from approval.gate import check_all_command_guards
from gateway.session_context import clear_session_vars, set_session_vars

ALLOWED = [
    "gh api repos/poseidonresearch/code/issues/2673/comments -X POST -F body=@packet16.md --jq '[.id,.html_url]'",
    "gh api -X POST repos/PoseidonResearch/rheo/issues/3/comments -f body='looks good'",
    "gh api repos/poseidonresearch/code/issues -f title='Follow-up' -f body=x",
    "cd \"$TMPDIR\"; gh api repos/poseidonresearch/code/issues/3140/comments --input body.json",
    "gh issue comment 2673 -R poseidonresearch/code --body-file packet.md",
    "gh issue comment 2673 --repo=poseidonresearch/code --body 'done'",
    "gh issue create -R poseidonresearch/code --title t --body b",
    "gh pr comment https://github.com/poseidonresearch/code/pull/3117 --body 'note'",
    "u=$(gh issue comment 1 -R poseidonresearch/code --body-file b.md) && echo \"$u\"",
    # Reads and anything the gate never flagged are untouched.
    "gh api repos/poseidonresearch/code/issues/2673/comments --jq '.[-1].id'",
    "gh pr view 60", "git pull origin master",
]
REFUSED = [
    # Another owner, or no repository named.
    "gh api repos/someone-else/code/issues/1/comments -f body=x",
    "gh issue comment 5 --body x", "gh issue comment 5 -R someone-else/r --body x",
    "gh pr comment https://github.com/someone-else/r/pull/1 --body x",
    # Not a comment or new issue, even in an allowed repository.
    "gh api -X PATCH repos/poseidonresearch/code/issues/comments/1 -f body=x",
    "gh api -X DELETE repos/poseidonresearch/code/issues/comments/1",
    "gh api repos/poseidonresearch/code/contents/README.md -X PUT -f message=m -f content=Y",
    "gh api repos/poseidonresearch/code/issues/1/labels -f labels[]=x",
    "gh api graphql -f query='mutation { addComment(input:{subjectId:\"x\",body:\"y\"}) { clientMutationId } }'",
    # An allowed comment does not carry another write chained or substituted into it.
    "gh api repos/poseidonresearch/code/issues/1/comments -f body=x && gh api -X DELETE repos/o/r/git/refs/heads/x",
    "gh api repos/poseidonresearch/code/issues/1/comments -f body=\"$(gh api -X DELETE repos/o/r/git/refs/heads/x)\"",
    "sh -c 'gh api -X DELETE repos/o/r/git/refs/heads/x'",
    # Code writes, feature branches included.
    "git push origin feature-x", "git -C /repo push -u origin fix/thing", "timeout 60 git push origin HEAD",
    "gh pr create -R poseidonresearch/code --title t --body b", "sh -c 'git push origin feature-x'",
    # Still refused as before.
    "gh pr merge 7 --squash", "git push origin master", "gh release create v1",
]


@pytest.fixture
def cron(monkeypatch):
    for name in ("HERMES_CRON_SESSION", "HERMES_SINGLE_QUERY_SESSION", "HERMES_GATEWAY_SESSION", "HERMES_EXEC_ASK",
                 "HERMES_INTERACTIVE", "HERMES_SESSION_PLATFORM", "HERMES_YOLO_MODE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: "manual")
    monkeypatch.setattr(approval_context, "_get_cron_approval_mode", lambda: "deny")
    tokens = set_session_vars(cron_session="1")
    yield monkeypatch
    clear_session_vars(tokens)


@pytest.fixture
def policy(cron):
    cron.setattr(github_discussion, "load_policy", lambda: (frozenset({"poseidonresearch"}), True))
    return cron


@pytest.mark.parametrize("command", ALLOWED)
def test_policy_allows_discussion_in_listed_owners(policy, command):
    assert check_all_command_guards(command, "local")["approved"] is True, command


@pytest.mark.parametrize("command", REFUSED)
def test_policy_refuses_other_writes(policy, command):
    result = check_all_command_guards(command, "local")
    assert result["approved"] is False, command
    assert "approvals.cron_mode" in result["message"]


def test_without_the_section_the_gate_is_unchanged(cron):
    cron.setattr(github_discussion, "load_policy", lambda: (frozenset(), False))
    assert check_all_command_guards(
        "gh api repos/poseidonresearch/code/issues/1/comments -f body=x", "local")["approved"] is False
    assert check_all_command_guards("git push origin feature-x", "local")["approved"] is True
    assert check_all_command_guards("gh issue comment 5 --body x", "local")["approved"] is True


def test_a_persons_own_turn_is_unchanged(monkeypatch):
    for name in ("HERMES_CRON_SESSION", "HERMES_SINGLE_QUERY_SESSION", "HERMES_GATEWAY_SESSION", "HERMES_EXEC_ASK",
                 "HERMES_SESSION_PLATFORM", "HERMES_YOLO_MODE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HERMES_INTERACTIVE", "1")
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: "manual")
    monkeypatch.setattr(github_discussion, "load_policy", lambda: (frozenset({"poseidonresearch"}), True))
    assert check_all_command_guards("git push origin feature-x", "local",
                                    approval_callback=lambda *a, **k: None)["approved"] is True


def test_load_policy_reads_the_config(monkeypatch):
    from hermes_cli import config
    monkeypatch.setattr(config, "load_config_readonly", lambda: {"approvals": {"unattended_github": {
        "discussion_owners": ["PoseidonResearch"], "deny_code_writes": True}}})
    assert github_discussion.load_policy() == (frozenset({"poseidonresearch"}), True)
    monkeypatch.setattr(config, "load_config_readonly", lambda: {"approvals": {"cron_mode": "deny"}})
    assert github_discussion.load_policy() == (frozenset(), False)
