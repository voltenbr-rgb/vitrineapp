/*
 * Vitrine App — preço ao vivo para qualquer página.
 *
 * Como usar (cole na sua página):
 *   <span data-vitrine-preco="https://meli.la/SEU-LINK"></span>
 *   <script src="https://vitrineapp.pages.dev/preco.js" defer></script>
 *
 * Opcional: para montar do seu jeito, coloque dentro do elemento
 * peças com data-vp="preco" | "preco_de" | "desconto" | "nota" | "titulo".
 */
(function () {
  var script = document.currentScript;
  var BASE = 'https://vitrineapp.pages.dev';
  try { if (script && script.src) BASE = new URL(script.src).origin; } catch (e) { /* mantém o padrão */ }

  function addStyle() {
    if (document.getElementById('vitrine-preco-css')) return;
    var css = document.createElement('style');
    css.id = 'vitrine-preco-css';
    css.textContent =
      '.vp-box{display:inline-flex;flex-wrap:wrap;align-items:baseline;gap:6px 10px;font-family:inherit;line-height:1.2}' +
      '.vp-de{color:#8a94a8;text-decoration:line-through;font-size:.9em}' +
      '.vp-preco{font-weight:800;font-size:1.6em;color:#0b7a3e}' +
      '.vp-off{background:#00a650;color:#fff;font-weight:700;font-size:.8em;padding:2px 8px;border-radius:999px}' +
      '.vp-nota{color:#5a6684;font-size:.85em;width:100%}' +
      '.vp-aviso{color:#8a94a8;font-size:.75em;width:100%}' +
      '.vp-load{color:#8a94a8;font-size:.9em}';
    document.head.appendChild(css);
  }

  function fill(el, d) {
    var slots = el.querySelectorAll('[data-vp]');
    if (slots.length) {
      slots.forEach(function (s) {
        var k = s.getAttribute('data-vp');
        var v = k === 'preco' ? d.preco_texto
          : k === 'preco_de' ? d.preco_de_texto
          : k === 'desconto' ? (d.desconto ? d.desconto + '% OFF' : '')
          : k === 'nota' ? (d.nota ? '⭐ ' + d.nota.toFixed(1) + (d.avaliacoes ? ' (' + d.avaliacoes.toLocaleString('pt-BR') + ')' : '') : '')
          : k === 'titulo' ? d.titulo : '';
        s.textContent = v || '';
        if (!v) s.style.display = 'none';
      });
      return;
    }
    if (!d.preco_texto) { el.innerHTML = '<span class="vp-load">Confira o preço no site</span>'; return; }
    var h = '<span class="vp-box">';
    if (d.preco_de_texto) h += '<span class="vp-de">' + d.preco_de_texto + '</span>';
    h += '<span class="vp-preco">' + d.preco_texto + '</span>';
    if (d.desconto) h += '<span class="vp-off">' + d.desconto + '% OFF</span>';
    if (d.nota) h += '<span class="vp-nota">⭐ ' + d.nota.toFixed(1) + (d.avaliacoes ? ' · ' + d.avaliacoes.toLocaleString('pt-BR') + ' avaliações' : '') + '</span>';
    if (el.getAttribute('data-aviso') !== 'nao') h += '<span class="vp-aviso">Preço sujeito a alteração · confira no site</span>';
    h += '</span>';
    el.innerHTML = h;
  }

  function load(el) {
    var link = el.getAttribute('data-vitrine-preco');
    if (!link || el.getAttribute('data-vp-ok')) return;
    el.setAttribute('data-vp-ok', '1');
    if (!el.querySelector('[data-vp]') && !el.innerHTML.trim()) el.innerHTML = '<span class="vp-load">Carregando preço…</span>';
    fetch(BASE + '/api/preco?link=' + encodeURIComponent(link))
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (!d || !d.ok) throw new Error((d && d.error) || 'erro');
        fill(el, d);
      })
      .catch(function () {
        if (!el.querySelector('[data-vp]')) el.innerHTML = '<span class="vp-load">Confira o preço no site</span>';
      });
  }

  function run() {
    addStyle();
    document.querySelectorAll('[data-vitrine-preco]').forEach(load);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run); else run();
})();
