# AGENTS.md

Instructions for AI coding agents, and a quick start for people.

A notes app on AWS Lambda where every note is encrypted with its own key from AWS KMS.

## Set up and check

```bash
pip install -r src/requirements.txt boto3 pytest pyyaml
python -m pytest tests/ -q
sam validate --lint   # only if you changed template.yaml
```

All tests run locally with fake AWS services. No AWS account, credentials or network are needed. Never deploy as part of a change.

## Where things are

- `src/common/crypto.py`: encryption and decryption
- `src/create_note`, `get_note`, `list_notes`, `delete_note`: one Lambda each
- `template.yaml`: all AWS resources and permissions
- `frontend/`: the web page, in plain JavaScript
- `scripts/export_notes.py`: exports notes
- `tests/conftest.py`: the fake KMS and DynamoDB

## Rules for this project

- Note text must never be stored, logged or returned in an error unencrypted.
- Each note gets its own data key. Don't reuse or cache keys.
- Each Lambda has only the permissions it needs. Listing and deleting notes must work without any KMS access.
- Real DynamoDB returns numbers as `Decimal`, which `json.dumps` can't handle. The fakes should behave like the real service.
- Tags are stored unencrypted on purpose, so they can be searched.

## Pull requests

- Fix one issue per pull request, and keep the change small.
- Start with a test that fails, then fix the code. The test should pass afterwards.
- Run every check above and say in the pull request what you ran and what happened. If something fails, say so.
- Link the issue, for example `Fixes #1`, and explain in plain words what was wrong and why the change fixes it.
- Don't reformat code you didn't change, add dependencies without a reason, or weaken a test to make it pass.
- Never commit keys, tokens or personal data. Use made-up values in tests.

Good places to start: [issues labelled `agent-friendly`](https://github.com/Sanjays2402/secure-notes-app/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-friendly). Each one says when the work counts as done.
