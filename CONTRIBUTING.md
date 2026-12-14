# Contributing to slopscan

Contributions are welcome! Whether it's a new AI-config parser, better slopsquatting heuristics, or a new ecosystem check (Go, Cargo, RubyGems), please keep the runtime strictly zero-dependency.

## Local Setup

```bash
npm install
npm run typecheck
npm run build
npm test
```

## Guidelines
- Keep **zero runtime dependencies** (`dependencies` in `package.json` stays empty; use Node 18+ built-ins).
- Add unit or integration tests in `test/` for every new rule or parser.
- Run `npm run typecheck && npm run build && npm test` before opening a PR.
