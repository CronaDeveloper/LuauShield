# LuauShield

LuauShield is a lightweight static analyzer for Roblox/Luau scripts. Paste code, run a scan, and get a practical security/performance/data-safety report.

## Why I built it

I wanted a quick way to check Roblox scripts for common mistakes before throwing them into a project.

## Features

- Context-aware scanner using extracted code signals
- Advanced `rules.json` logic with `all`/`any`/`none` and thresholds
- Obfuscation-focused checks (string building, _G access, indirect execution hints)
- Remote validation coverage scoring
- Data safety checks with pcall/retry/overwrite heuristics
- Category-grouped issue report with confidence and evidence lines
- Dynamic score meter and severity breakdown
- Checklist + analysis notes after each scan
- LocalStorage persistence for code and latest report

## Tech stack

- HTML
- CSS
- JavaScript
- GitHub Actions
- GitHub Pages

## How to run locally

1. Clone or download this repository.
2. Open the project folder.
3. Run a local server from the root.
4. Open the local URL in your browser.

Example:

```bash
python -m http.server 8080
```

Then open `http://localhost:8080`.

## How the scanner works

- It tokenizes script lines and extracts structural signals in one pass.
- Signals include loops, remote handlers, validation cues, DataStore patterns, obfuscation hints, and cleanup patterns.
- Rules from `rules.json` evaluate those signals with conditional logic.
- Each issue includes confidence and line evidence snippets.
- Final score is weighted by severity and confidence.

## Limitations

- This is not a compiler or formal verifier.
- It still relies on heuristics and can miss edge cases.
- Some checks can produce false positives or false negatives.
- It is a helper for review, not a replacement for manual audit and playtesting.

## How to deploy with GitHub Pages

1. Push files to the `main` branch.
2. Open `Settings > Pages`.
3. Set source to `GitHub Actions`.
4. The workflow deploys automatically on each push.

## Author

CronaDeveloper
