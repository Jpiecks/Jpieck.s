// Theme toggle + copy buttons. No dependencies.
(function () {
  var root = document.documentElement;
  var stored = null;
  try { stored = localStorage.getItem('jpiecks-theme'); } catch (e) {}

  if (stored) root.setAttribute('data-theme', stored);
  else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches)
    root.setAttribute('data-theme', 'light');

  // theme button, injected into the header
  var header = document.querySelector('.site-header');
  var nav = document.querySelector('.site-nav');
  if (header && nav) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'theme-toggle';
    btn.setAttribute('aria-label', 'Toggle colour theme');
    btn.innerHTML = '<span class="ico-light">☾</span><span class="ico-dark">☀</span>';
    btn.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('jpiecks-theme', next); } catch (e) {}
    });
    nav.appendChild(btn);
  }

  // expose for the toggle icons below
  document.querySelectorAll('.site-nav a').forEach(function (a) {
    if (a.pathname === location.pathname) a.setAttribute('aria-current', 'page');
  });

  // copy buttons
  document.querySelectorAll('main pre').forEach(function (pre) {
    if (pre.classList.contains('mermaid')) return;
    var wrap = document.createElement('div');
    wrap.className = 'pre-wrap';
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);

    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'copy-btn';
    b.textContent = 'copy';
    b.addEventListener('click', function () {
      var text = pre.innerText;
      var done = function () {
        b.textContent = 'copied';
        setTimeout(function () { b.textContent = 'copy'; }, 1400);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {});
      } else {
        var ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); done(); } catch (e) {}
        document.body.removeChild(ta);
      }
    });
    wrap.appendChild(b);
  });

  var y = document.getElementById('year');
  if (y) y.textContent = new Date().getFullYear();

  // mermaid diagrams, loaded only on pages that have one
  var diagrams = document.querySelectorAll('pre.mermaid');
  if (diagrams.length) {
    var mermaidSrc = 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
    import(mermaidSrc).then(function (mod) {
      var mermaid = mod.default;
      mermaid.initialize({
        startOnLoad: false,
        theme: root.getAttribute('data-theme') === 'dark' ? 'dark' : 'default',
        fontFamily: '"Iosevka NF", ui-monospace, monospace',
        flowchart: { useMaxWidth: true, htmlLabels: true },
      });
      diagrams.forEach(function (el) {
        var src = el.textContent;
        var div = document.createElement('div');
        div.className = 'mermaid';
        div.textContent = src;
        el.replaceWith(div);
        mermaid.run({ nodes: [div] }).catch(function () {
          // leave the source visible if the diagram fails to parse
          div.className = 'mermaid mermaid-fallback';
        });
      });
    }).catch(function () {});
  }
})();
