# Jpieck.s

Source for <https://bawciarati.github.io/Jpieck.s/>, a static site of malware analysis,
Windows internals and CTF writeups.

Layout mirrors the reference site: an About page, four sections (Malware Analysis,
Windows, CTF Writeups, Blogs), and a post per writeup with a metadata table, IOC block,
YARA rule and ATT&CK mapping.

## How it is built

The site ships as plain HTML/CSS/JS. `build.mjs` reads the markdown in `content/` and
writes `dist/`. GitHub Actions runs the build on every push to `main` and deploys `dist/`
to Pages (`.github/workflows/pages.yml`).

```powershell
npm install
node build.mjs        # writes dist/
```

Preview locally:

```powershell
cd dist
python -m http.server 8099
```

## Adding a post

1. Add the markdown to `content/<section>/YYYY-MM-DD-slug.md`. Use an H1 title and a
   `description:` front-matter line, which becomes the card summary.
2. Copy the file into the matching section folder and reference any images from
   `content/assets/`.
3. `node build.mjs`, then commit `content/` and `dist/`.

`sync-content.ps1` pulls the markdown and images from the original GitBook repo
(`../sec-writeups`) into `content/`, so the GitBook space and this site can share one
source until the GitBook version is retired.

## Sections

| Folder | Nav label | What goes there |
| --- | --- | --- |
| `malware-analysis` | Malware | Loaders, stealers, RATs, obfuscation, C2, persistence, detections |
| `windows` | Windows | Internals, privilege escalation, COM, UAC, LOLBins |
| `ctf` | CTF | Challenge walkthroughs including the dead ends |
| `blogs` | Blogs | Everything else |

## Writing rules

The house style lives in `content/STYLE-GUIDE.md` in the original repo: write from the
artefact, separate observed from inferred, never invent a hash or IOC, defang domains,
and always include a limitations section. No samples in this repo, hashes and YARA rules
only. Nothing here is a tutorial for running hostile files.

## Branding

`assets/branding/` holds the avatar (`profile-*.jpg`), the favicon set (`icon-*.png`),
and the social card (`og.jpg`). The header wordmark is set in Iosevka NF, served from
`assets/branding/font/` under the OFL. Regenerate the derived sizes with Pillow if the
avatar changes.

## License

Content is written by Jpieck.s. See `content/LICENSE.md`.
