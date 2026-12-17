# Jpieck.s

Source for <https://jpiecks.github.io/Jpieck.s/>, a static security research site
with malware analysis, Windows internals, CTF writeups and blog posts.

## Layout

| Path | Purpose |
| --- | --- |
| `content/` | markdown, one folder per section, images in `content/assets/gitbook/` |
| `assets/` | `site.css`, `site.js` and `branding/` (avatar, favicon, fonts, social card) |
| `src/template.html` | page shell |
| `build.mjs` | renders `content/` into `dist/` |
| `fetch-content.ps1` | re-downloads every page and image into `content/` |
| `rename-images.ps1` | shortens the URL-encoded image names |

## Build

```powershell
npm install
node build.mjs        # writes dist/
```

Preview:

```powershell
cd dist
python -m http.server 8099
```

GitHub Actions (`.github/workflows/pages.yml`) builds `dist/` on every push to
`main` and deploys it to Pages.

## Refreshing the content

```powershell
powershell -File .\fetch-content.ps1
powershell -File .\rename-images.ps1
node build.mjs
```

Then commit `content/` and push. If a new post is added upstream, add its
section and slug to the `$pages` list in `fetch-content.ps1` and add the section
to `SECTIONS` in `build.mjs` if it is a new one.

## Sections

| Folder | Nav label |
| --- | --- |
| `malware-analysis` | Malware |
| `windows` | Windows |
| `ctf-writeups` | CTF |
| `blogs` | Blogs |

## Publishing rules

- Outbound GitHub links are stripped at build time (`stripLinks` in `build.mjs`).
- The old handle is rewritten to `Jpieck.s` at build time (`rebrandNames`).
- Fenced code blocks keep their commands intact; only handles inside them are
  renamed.

## Branding

`assets/branding/` holds the avatar (`profile-512.jpg`, `profile-256.jpg`), the
favicon set (`icon-32.png`, `icon-132.png`, `icon-180.png`), the social card
(`og.jpg`), and Iosevka NF (`font/`, OFL 1.1) used for the wordmark and body.
