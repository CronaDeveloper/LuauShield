# LuauShield

LuauShield is a lightweight static code analyzer for Roblox/Luau scripts. You paste a script, run a scan, and get a practical report with risk and performance hints.

## Why I built it

I wanted a quick way to check Roblox scripts for common mistakes before throwing them into a project.

## Features

- Script input area with editor-like styling
- Rule-based scanner powered by `rules.json`
- Security, performance, data safety, and best-practice checks
- Score from 0 to 100 with security level
- Severity breakdown and detailed issue cards
- Automatic checklist after each scan
- Copyable plain-text report
- LocalStorage persistence for last code and report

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

- The app loads rules from `rules.json`.
- Each rule has patterns and metadata.
- On scan, JavaScript runs pattern checks over the pasted code.
- Matches become issues with severity, description, and suggestion.
- A score and checklist are generated from the detected issues.

## Limitations

- This is not a real compiler.
- It uses pattern matching.
- It can miss issues.
- It can show false positives.
- It is meant as a helper, not a replacement for manual review.

## How to deploy with GitHub Pages

1. Push files to the `main` branch.
2. Open `Settings > Pages`.
3. Set source to `GitHub Actions`.
4. The workflow deploys automatically on each push.

## Author

CronaDeveloper
