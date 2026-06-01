# ai-pr-triage-linter

`ai-pr-triage-linter` checks a PR diff and optional issue text for maintainer-risk signals common in low-quality AI-generated contributions.

It is a local review helper. It does not label a contributor, judge intent, or decide whether a PR should be rejected.

## Install

```bash
python -m pip install .
```

## Use

```bash
ai-pr-triage-linter changes.patch
ai-pr-triage-linter changes.patch --issue-file issue.txt
ai-pr-triage-linter changes.patch --json --fail-on medium
```

You can also pipe a diff:

```bash
git diff origin/main...HEAD | ai-pr-triage-linter --issue-text "bug"
```

## What it checks

- security-sensitive files in the patch
- downloaded scripts piped into shells
- credential-looking added lines
- code changes without test-file changes
- vague issue text with no reproduction details
- generated-writing markers in added prose
- instruction-injection text in PR or issue content
- very large patches that need staged review

## Privacy and safety

The tool runs locally and prints redacted evidence. It does not call GitHub or send patch content anywhere.
