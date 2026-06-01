# Contributing

Thanks for helping improve AG GitHub Security Scanner.

## Ground Rules

- Keep changes aligned with authorized security testing.
- Do not add exploit automation, stealth, persistence, credential theft, or evasion features.
- Avoid sending scan data to external services unless the user explicitly configures that behavior.
- Keep logs and reports clear enough for defenders and operators to understand.

## Local Setup

```bash
npm install
cp .env.example .env
npm run check
npm run dev
```

## Pull Request Checklist

- Describe the user-facing change and why it is needed.
- Include validation steps, screenshots, or sample output where useful.
- Update README or docs when behavior changes.
- Keep scanner changes scoped and explain safety implications.
- Run `npm run check` before opening a pull request.

## Reporting Issues

Use GitHub issues for bugs, docs improvements, and feature requests. For sensitive security reports, follow `SECURITY.md` instead of opening a public issue.
