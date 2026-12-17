# Jpieck.s

Source for <https://jpiecks.github.io/Jpieck.s/>, a static mirror of the 0xSec
security research site, served under the Jpieck.s brand.

All 17 posts and the About page are mirrored from
<https://0xsec.gitbook.io/0xsec>. Each page keeps its original author (0xSec) and
links back to the source post, which appears in the footer of every article.

## Layout

| Path | Purpose |
| --- | --- |
| `content/` | mirrored markdown, one folder per section, images in `content/assets/gitbook/` |
| `assets/` | `site.css`, `site.js` and `branding/` (avatar, favicon, fonts, social card) |
| `src/template.html` | page shell |
| `build.mjs` | renders `content/` into `dist/` |
| `fetch-content.ps1` | re-downloads every GitBook page and image |
| `rename-images.ps1` | shortens the URL-encoded GitBook image names |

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

## Refreshing the mirror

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

## Branding

`assets/branding/` holds the avatar (`profile-512.jpg`, `profile-256.jpg`), the
favicon set (`icon-32.png`, `icon-132.png`, `icon-180.png`), the social card
(`og.jpg`), and Iosevka NF (`font/`, OFL 1.1) used for the wordmark and body.

## Attribution

Post text, images and YARA rules are the work of **0xSec**. This repository only
provides the static build and presentation. If any page is edited here, keep the
attribution block and the link back to the original.
