// Build the Jpieck.s static site from the markdown in ./content.
//
// content/ holds the site's pages (markdown + images). Run: node build.mjs
import fs from 'node:fs';
import path from 'node:path';
import matter from 'gray-matter';
import MarkdownIt from 'markdown-it';
import anchor from 'markdown-it-anchor';
import { createHighlighter } from 'shiki';

const SITE = path.resolve(import.meta.dirname);
const SRC = path.join(SITE, 'content');
const OUT = path.join(SITE, 'dist');

const BRAND = 'Jpieck.s';
const SITE_URL = 'https://jpiecks.github.io/Jpieck.s/';

const SECTIONS = [
  { dir: 'malware-analysis', nav: 'Malware', title: 'Malware Analysis', blurb: 'Loaders, droppers, RATs, string obfuscation, C2 and persistence. A teardown per sample.' },
  { dir: 'windows', nav: 'Windows', title: 'Windows', blurb: 'Internals, privilege escalation, COM, UAC, LOLBins.' },
  { dir: 'ctf-writeups', nav: 'CTF', title: 'CTF Writeups', blurb: 'Challenges solved by hand, including the dead ends.' },
  { dir: 'blogs', nav: 'Blogs', title: 'Blogs', blurb: 'Notes that do not fit anywhere else.' },
];

if (!fs.existsSync(SRC)) {
  console.error(`missing content directory: ${SRC}\nrun sync-content.ps1 first`);
  process.exit(1);
}

fs.rmSync(OUT, { recursive: true, force: true });

const highlighter = await createHighlighter({
  themes: ['github-light', 'github-dark'],
  langs: [
    'c', 'cpp', 'powershell', 'bash', 'shell', 'python', 'yaml', 'json',
    'javascript', 'typescript', 'text', 'ini', 'toml', 'diff', 'asm', 'xml', 'http',
  ],
});

const md = new MarkdownIt({ html: true, linkify: true, typographer: false }).use(anchor, {
  slugify: (s) => s.toLowerCase().replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '-'),
});

function escapeHtml(s) {
  return s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

// The site is published under the Jpieck.s name only: remove outbound GitHub
// links, the original contact/social lines, and any leftover old handle.
// Fenced code blocks are left alone (they hold commands, not clickable links),
// apart from the handle rename inside them (e.g. YARA rule author metadata).
const LINK_HOSTS = '(?:github\\.com|gist\\.github\\.com|0xsec1?\\.github\\.io)';

function rebrandNames(s) {
  return s.replace(/0xsec1?/gi, BRAND);
}

function stripLinks(src) {
  const parts = src.split(/(```[\s\S]*?```)/g);
  return parts
    .map((part, i) => {
      if (i % 2 === 1) return rebrandNames(part);
      let s = part;
      // whole-line removals: contact lines and bare-link reference lines
      s = s.replace(/^[ \t]*(?:\*[ \t]+)?(?:Github|GitHub|Twitter)[ \t]*:.*$/gm, '');
      s = s.replace(
        new RegExp(
          `^[ \\t]*(?:[-*][ \\t]+)?(?:PoC[ \\t]*-[ \\t]*)?<https?:\\/\\/${LINK_HOSTS}[^>]*>[ \\t]*\\\\?[ \\t]*$`,
          'gmi'
        ),
        ''
      );
      // markdown links -> plain label
      s = s.replace(
        new RegExp(`\\[([^\\]]+)\\]\\(https?:\\/\\/${LINK_HOSTS}[^)]*\\)`, 'gi'),
        '$1'
      );
      // html anchors -> label text
      s = s.replace(
        new RegExp(
          `<a\\s[^>]*href="https?:\\/\\/${LINK_HOSTS}[^"]*"[^>]*>([\\s\\S]*?)<\\/a>`,
          'gi'
        ),
        '$1'
      );
      // autolinks and bare URLs in prose
      s = s.replace(new RegExp(`<https?:\\/\\/${LINK_HOSTS}[^>]*>`, 'gi'), '');
      s = s.replace(new RegExp(`https?:\\/\\/${LINK_HOSTS}[^\\s)<]*`, 'gi'), '');
      // bullets that now end with a dangling " -"
      s = s.replace(/^([ \t]*\*[ \t]+[^\n]*?)[ \t]+-[ \t]*$/gm, '$1');
      return rebrandNames(s);
    })
    .join('');
}

function rebrand(src) {
  return stripLinks(src);
}

// ---------- fences: shiki for code, plain pre for mermaid ----------
md.renderer.rules.fence = (tokens, idx) => {
  const token = tokens[idx];
  const info = (token.info || '').trim();
  const lang = info.split(/\s+/)[0] || 'text';
  const code = token.content;

  if (lang === 'mermaid') {
    return `<pre class="mermaid">${escapeHtml(code)}</pre>\n`;
  }

  if (highlighter.getLoadedLanguages().includes(lang)) {
    const html = highlighter.codeToHtml(code, {
      lang,
      themes: { light: 'github-light', dark: 'github-dark' },
      defaultColor: false,
    });
    return html.replace('<pre class="shiki', `<pre data-lang="${lang}" class="shiki`);
  }

  return `<pre class="code-plain" data-lang="${lang}"><code>${escapeHtml(code)}</code></pre>\n`;
};

// ---------- GitBook hint blocks -> callouts ----------
function convertHints(src) {
  return src.replace(
    /\{%\s*hint\s+style="(\w+)"\s*%\}([\s\S]*?)\{%\s*endhint\s*%\}/g,
    (_m, style, inner) => `\n<div class="hint hint-${style}">\n\n${inner.trim()}\n\n</div>\n`
  );
}

// ---------- link/asset rewriting ----------
// Posts live one directory deep (section/slug.html), so image paths climb out
// with ../ before pointing at the shared assets/ folder.
function rewrite(html, { root = '', deep = false, prefix = '' } = {}) {
  const assetBase = deep ? '../' : '';
  html = html.replace(/(src|href)="(?:\.\.\/)*assets\//g, `$1="${assetBase}assets/`);
  html = html.replace(/(href=")([^"]*?)\.md(#[\w-]+)?"/g, (_m, a, p, hash) => {
    let clean = p.replace(/^\.\//, '').replace(/^(\.\.\/)+/, '');
    // on a section index page, drop the leading section name
    if (prefix && clean.startsWith(prefix + '/')) clean = clean.slice(prefix.length + 1);
    return `${a}${clean}.html${hash || ''}"`;
  });
  return html;
}

const assetWarnings = [];
function checkAssets(html, fromFile, root = '') {
  for (const m of html.matchAll(/src="([^"]+)"/g)) {
    const p = m[1];
    if (/^(https?:|data:)/.test(p)) continue;
    const rel = root ? p.replace(/^\.\.\//, '') : p;
    if (!fs.existsSync(path.join(OUT, rel))) assetWarnings.push(`${fromFile} -> ${p}`);
  }
}

// ---------- page shell ----------
const template = fs.readFileSync(path.join(SITE, 'src', 'template.html'), 'utf8');

function page({ title, desc, body, root = '', active = '', canonical = SITE_URL }) {
  const nav = SECTIONS.map(
    (s) =>
      `<a href="${root}${s.dir}/index.html"${s.nav === active ? ' aria-current="page"' : ''}>${s.nav}</a>`
  ).join('\n    ');
  return template
    .replaceAll('{{TITLE}}', title)
    .replaceAll('{{DESC}}', desc)
    .replaceAll('{{ROOT}}', root)
    .replaceAll('{{CANONICAL}}', canonical)
    .replace('{{NAV}}', nav)
    .replace('{{BODY}}', body);
}

function write(file, contents) {
  const target = path.join(OUT, file);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, contents, 'utf8');
}

// GitBook pages have no description front matter, so take the opening
// paragraph of the body and trim it for the card summary.
function summarise(markdown, limit = 200) {
  const blocks = markdown.split(/\n{2,}/);
  for (const block of blocks) {
    if (/^#/.test(block)) continue;
    if (/^<figure|^<p align|^```|^\{%|^\||^-\s|^\*\s/.test(block)) continue;
    const text = block
      .replace(/<[^>]+>/g, '')
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .replace(/[*_`>]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
    if (text.length < 60) continue;
    if (text.length <= limit) return text;
    const cut = text.slice(0, limit);
    return cut.slice(0, cut.lastIndexOf(' ')) + '…';
  }
  return '';
}

// ---------- collect ----------
const posts = [];
for (const section of SECTIONS) {
  const dir = path.join(SRC, section.dir);
  if (!fs.existsSync(dir)) continue;
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.md')) continue;
    const raw = fs.readFileSync(path.join(dir, name), 'utf8');
    const { data, content } = matter(raw);
    const slug = name.replace(/\.md$/, '');
    const titleMatch = content.match(/^#\s+(.+)$/m);
    const derived = titleMatch ? titleMatch[1].trim() : slug;
    posts.push({
      section: section.dir,
      slug,
      file: `${section.dir}/${slug}.html`,
      title: (data.title || derived).trim(),
      desc: data.description || summarise(content),
      author: BRAND,
      date: (name.match(/^(\d{4}-\d{2}-\d{2})/) || [])[1] || data.date || '',
      kind: slug === 'overview' ? 'overview' : 'post',
      content,
    });
  }
}

// ---------- copy assets before rendering so the check is honest ----------
function copyDir(from, to) {
  if (!fs.existsSync(from)) return;
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const a = path.join(from, entry.name);
    const b = path.join(to, entry.name);
    if (entry.isDirectory()) copyDir(a, b);
    else fs.copyFileSync(a, b);
  }
}

copyDir(path.join(SRC, 'assets'), path.join(OUT, 'assets'));
copyDir(path.join(SITE, 'assets'), path.join(OUT, 'assets'));

// ---------- posts ----------
for (const post of posts) {
  if (post.kind === 'overview') continue;
  const html = rewrite(md.render(convertHints(rebrand(post.content))), { deep: true });
  checkAssets(html, post.file, '../');

  write(
    post.file,
    page({
      title: `${post.title} | ${BRAND}`,
      desc: post.desc || post.title,
      body: html,
      root: '../',
      active: SECTIONS.find((s) => s.dir === post.section)?.nav,
      canonical: `${SITE_URL}${post.file}`,
    })
  );
}

// ---------- section indexes ----------
for (const section of SECTIONS) {
  const items = posts
    .filter((p) => p.section === section.dir && p.kind === 'post')
    .sort((a, b) => (a.date < b.date ? 1 : -1));

  const cards = items
    .map(
      (p) => `<a class="card" href="${p.file.split('/').pop()}">
      ${p.date ? `<span class="meta">${p.date}</span>` : ''}
      <h3>${escapeHtml(p.title)}</h3>
      <p>${escapeHtml(p.desc || '')}</p>
    </a>`
    )
    .join('\n');

  let intro = `<p>${escapeHtml(section.blurb)}</p>`;

  write(
    `${section.dir}/index.html`,
    page({
      title: `${section.title} | ${BRAND}`,
      desc: section.blurb,
      body: `<h1>${section.title}</h1>\n${intro}\n<div class="card-grid">${cards || '<p>Nothing published here yet.</p>'}</div>`,
      root: '../',
      active: section.nav,
    })
  );
}

// ---------- home ----------
const readmeRaw = fs.readFileSync(path.join(SRC, 'README.md'), 'utf8');
const { data: aboutData, content: aboutBody } = matter(readmeRaw);
let about = aboutBody
  .replace(/^#\s+About Me\s*$/m, '')
  .replace(/\n{3,}/g, '\n\n')
  .trim();

const avatarFile = ['profile-512.jpg', 'profile.jpg', 'profile.png', 'avatar.png']
  .map((f) => path.join(SITE, 'assets', 'branding', f))
  .find((f) => fs.existsSync(f));
if (avatarFile) {
  // copy must happen after this check, so do it here rather than relying on the earlier copyDir
  fs.mkdirSync(path.join(OUT, 'assets', 'branding'), { recursive: true });
  fs.copyFileSync(avatarFile, path.join(OUT, 'assets', 'branding', path.basename(avatarFile)));
}
const avatar = avatarFile ? `assets/branding/${path.basename(avatarFile)}` : 'assets/branding/icon-132.png';

const featured = posts
  .filter((p) => p.kind === 'post')
  .sort((a, b) => (a.date < b.date ? 1 : -1))
  .slice(0, 6)
  .map(
    (p) => `<a class="card" href="${p.file}">
      <span class="meta">${p.date || p.section}</span>
      <h3>${escapeHtml(p.title)}</h3>
      <p>${escapeHtml(p.desc || '')}</p>
    </a>`
  )
  .join('\n');

const hero = `<div class="hero">
  <img class="hero-avatar" src="${avatar}" alt="Jpieck.s">
  <div>
    <h1>Jpieck.s</h1>
    <p class="tagline">Malware analysis, Windows internals and CTF writeups.</p>
  </div>
</div>`;

const homeHtml = rewrite(md.render(convertHints(rebrand(about))));
checkAssets(homeHtml, 'index.html');

write(
  'index.html',
  page({
    title: `${BRAND} — security research`,
    desc: 'Malware analysis, Windows internals and CTF writeups by Jpieck.s.',
    body: `${hero}\n${homeHtml}\n<h2>Latest</h2>\n<div class="card-grid">${featured}</div>`,
  })
);

// ---------- misc ----------
write(
  '404.html',
  page({
    title: `Not found | ${BRAND}`,
    desc: 'Page not found',
    body: '<h1>404</h1><p>That page is not here. <a href="index.html">Back to the start</a>.</p>',
  })
);
write('robots.txt', 'User-agent: *\nAllow: /\n');
write('.nojekyll', '');

// ---------- report ----------
console.log(`built ${posts.filter((p) => p.kind === 'post').length} posts + section pages -> dist/`);
if (assetWarnings.length) {
  console.log('\nbroken image/link targets:');
  for (const w of new Set(assetWarnings)) console.log('  ' + w);
}
if (!avatarFile) console.log('\nnote: no profile image at assets/branding/profile.jpg — using icon-132.png');
