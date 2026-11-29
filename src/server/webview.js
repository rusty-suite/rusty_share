// Rusty Share : comportements de la vue web des fichiers (aucun script en ligne dans les pages ;
// ce fichier est servi par le serveur lui-même, la politique de sécurité impose script-src 'self').
// Rien de secret ici : le jeton CSRF et les textes viennent des attributs data-* de <body>.
(() => {
  'use strict';
  const body = document.body;
  const d = body.dataset;
  const share = d.share || '';
  const dir = d.dir || '';
  const csrf = d.csrf || '';
  const canWrite = d.write === '1';
  const $ = (s) => document.querySelector(s);
  const enc = (p) => p.split('/').filter(Boolean).map(encodeURIComponent).join('/');
  const status = $('#status');
  const say = (text, error) => {
    if (!status) return;
    status.textContent = text || '';
    status.className = error ? 'err' : 'muted';
  };

  // Requête de modification : jeton CSRF dans un en-tête (un autre site ne peut pas l'envoyer).
  async function post(path, params) {
    let r;
    try {
      r = await fetch(path, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(params).toString(),
      });
    } catch (e) {
      return { ok: false, message: d.tNetwork };
    }
    if (r.status === 401) { location.href = '/'; return { ok: false, message: '' }; }
    let j = {};
    try { j = await r.json(); } catch (e) { /* réponse non JSON */ }
    return { ok: r.ok && j.ok !== false, message: j.message || '' };
  }

  // ── Navigation : précédent / suivant (historique du navigateur) ──
  const back = $('#nav-back');
  const fwd = $('#nav-fwd');
  if (back) back.addEventListener('click', () => history.back());
  if (fwd) fwd.addEventListener('click', () => history.forward());

  // ── Sélection d'une ligne et boutons Télécharger / Aperçu ──
  const rows = Array.from(document.querySelectorAll('tr[data-path]'));
  const dl = $('#act-dl');
  const view = $('#act-view');
  let selected = null;
  function select(row) {
    if (selected) selected.classList.remove('sel');
    selected = row;
    if (row) row.classList.add('sel');
    if (dl) dl.disabled = !row;
    if (view) view.disabled = !row || row.dataset.view !== '1';
  }
  rows.forEach((r) => r.addEventListener('click', (e) => {
    if (e.target.closest('a,button,input,form')) return;
    select(r === selected ? null : r);
  }));
  if (dl) dl.addEventListener('click', () => {
    if (!selected) return;
    // Le navigateur gère le téléchargement : on indique seulement qu'il est lancé (un dossier est préparé en zip).
    say(d.tDownloadStarted);
    location.href = selected.dataset.dl;
    setTimeout(() => say(''), 4000);
  });
  if (view) view.addEventListener('click', () => { if (selected && selected.dataset.view === '1') location.href = selected.dataset.open; });

  // ── Glisser-déposer ──
  const MOVE = 'text/x-rusty-path';
  const types = (e) => Array.from((e.dataTransfer && e.dataTransfer.types) || []);
  const isMove = (e) => types(e).includes(MOVE);
  const hasFiles = (e) => types(e).includes('Files');

  // Un fichier lâché à côté d'une zone de dépôt ne doit jamais faire quitter la page.
  body.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
  body.addEventListener('drop', (e) => { if (hasFiles(e)) { e.preventDefault(); if (canWrite) upload(Array.from(e.dataTransfer.files), dir); } });

  if (canWrite) {
    rows.forEach((r) => r.addEventListener('dragstart', (e) => {
      e.dataTransfer.setData(MOVE, r.dataset.path);
      e.dataTransfer.effectAllowed = 'move';
    }));
    // Cibles : lignes de dossiers et éléments du fil d'Ariane (data-droppath = chemin du dossier).
    document.querySelectorAll('[data-droppath]').forEach((t) => {
      t.addEventListener('dragover', (e) => {
        if (isMove(e) || hasFiles(e)) { e.preventDefault(); e.stopPropagation(); t.classList.add('drop-on'); }
      });
      t.addEventListener('dragleave', () => t.classList.remove('drop-on'));
      t.addEventListener('drop', (e) => {
        e.preventDefault(); e.stopPropagation();
        t.classList.remove('drop-on');
        const target = t.dataset.droppath;
        if (isMove(e)) {
          const from = e.dataTransfer.getData(MOVE);
          if (from) move(from, target);
        } else if (hasFiles(e)) {
          upload(Array.from(e.dataTransfer.files), target);
        }
      });
    });
  }

  async function move(from, to) {
    say('…');
    const r = await post('/api/move/' + encodeURIComponent(share), { from, to });
    say(r.message, !r.ok);
    if (r.ok) setTimeout(() => location.reload(), 400);
  }

  // ── Envoi depuis l'ordinateur : un fichier par requête, avec progression ──
  const list = $('#uploads');
  function sendOne(file, target) {
    return new Promise((resolve) => {
      const maxBytes = Number(d.maxBytes || 0);
      const line = document.createElement('div');
      line.className = 'up';
      const name = document.createElement('span');
      name.textContent = file.name;
      const bar = document.createElement('progress');
      bar.max = 100; bar.value = 0;
      const msg = document.createElement('span');
      msg.className = 'muted';
      msg.textContent = d.tUploading;
      line.append(name, bar, msg);
      if (list) list.append(line);
      // Trop gros : on le dit tout de suite, sans envoyer des gigaoctets pour rien.
      if (maxBytes && file.size > maxBytes) {
        msg.textContent = d.tTooBig; msg.className = 'err';
        return resolve(false);
      }
      const x = new XMLHttpRequest();
      x.open('POST', '/api/upload/' + encodeURIComponent(share) + (target ? '/' + enc(target) : '/'));
      x.setRequestHeader('X-CSRF-Token', csrf);
      x.upload.onprogress = (e) => { if (e.lengthComputable) bar.value = (e.loaded * 100) / e.total; };
      x.onload = () => {
        if (x.status === 401) { location.href = '/'; return resolve(false); }
        let j = {};
        try { j = JSON.parse(x.responseText); } catch (e) { /* réponse non JSON */ }
        const ok = x.status === 200 && j.ok !== false;
        if (ok) bar.value = 100;
        msg.textContent = ok ? d.tDone : (j.message || d.tNetwork);
        msg.className = ok ? 'muted' : 'err';
        resolve(ok);
      };
      x.onerror = () => { msg.textContent = d.tNetwork; msg.className = 'err'; resolve(false); };
      const fd = new FormData();
      fd.append('file', file, file.name);
      x.send(fd);
    });
  }
  async function upload(files, target) {
    let any = false;
    for (const f of files) { if (await sendOne(f, target)) any = true; }
    if (any) setTimeout(() => location.reload(), 900);
  }

  // ── Annuler la dernière action (déplacement, renommage, suppression) ──
  async function undo() {
    say('…');
    const r = await post('/api/undo', {});
    say(r.message, !r.ok);
    if (r.ok) setTimeout(() => location.reload(), 500);
  }
  const undoBtn = $('#act-undo');
  if (undoBtn) undoBtn.addEventListener('click', undo);
  if (canWrite) {
    document.addEventListener('keydown', (e) => {
      if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== 'z') return;
      const t = e.target;
      // Dans un champ de saisie, Ctrl+Z garde son rôle habituel.
      if (t && (t.matches('input,textarea,select') || t.isContentEditable)) return;
      e.preventDefault();
      undo();
    });
  }
})();
