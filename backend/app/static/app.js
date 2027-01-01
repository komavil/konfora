// SPDX-License-Identifier: AGPL-3.0-or-later
/* ==========================================================================
   konfora — interface web (vanilla JS, aucune dépendance externe, CSP script-src 'self').
   Routage par ancre : #/  #/findings?statut=&gravite=&plateforme=&cible=&q=&regle=&tri=&page=  #/finding?id=&onglet=
                       #/corrections?etat=  #/correction?id=  #/exceptions?vue=  #/targets  #/objects?cible=&type=&q=
                       #/object?id=  #/audits?cible=  #/audit-detail?id=&statut=  #/rules?profil=&plateforme=&gravite=&objet=&q=
                       #/profiles?id=  #/settings ; socle : #/ports, #/access, #/system, #/updates, #/security,
                       #/config, #/appbackup, #/alerts, #/audit, #/setup, #/about, #/immuable.
   Accès : au démarrage GET /api/v1/auth/methods → assistant de premier démarrage, connexion ou appli (socle.js) ;
   un 401 en cours de route ramène à la connexion puis à la même ancre.
   Rôles : lecture (consultation), opérateur (+ lancer un audit, importer un fichier, proposer une correction),
   administrateur (cibles, profils, exceptions, validation et application des corrections, réglages).
   Une correction n'est jamais appliquée sans validation explicite : sceau de l'aperçu renvoyé, nom de l'objet retapé,
   mot de passe ou code TOTP redemandé par le serveur (401 auth.reauth → demande puis nouvel essai).
   Tout texte venu de l'API passe par des nœuds texte (h() → textContent) : jamais d'innerHTML avec des données.
   ========================================================================== */
(() => {
'use strict';

/* ------------------------------------------------------------------ administration commune (socle/socle.js) */
window.SOCLE = {
  appli: 'konfora',
  accueil: '#/',
  marque: (grand) => `<span class="marque marque-konfora${grand ? ' marque-lg' : ''}"><img class="logo-s" src="/logo-sombre.svg" alt="" width="${grand ? 44 : 28}" height="${grand ? 44 : 28}"><img class="logo-c" src="/logo-clair.svg" alt="" width="${grand ? 44 : 28}" height="${grand ? 44 : 28}"><span class="product">konfora</span></span>`,
  get fonctions() {
    return [['equerre', 'cnx.f_score'], ['finding', 'cnx.f_ecarts'], ['correction', 'cnx.f_corrections'], ['rule', 'cnx.f_referentiels']]
      .map(([i, k]) => `<svg class="ico" aria-hidden="true"><use href="#i-${i}"/></svg>${esc(t(k))}`);
  },
};

/* ------------------------------------------------------------------ état */
const K = { moi: null, types: null, regles: null, reglages: null, vue: null, seq: 0 };
const GRAVITES = ['critique', 'haute', 'moyenne', 'basse', 'info'];
const STATUTS = ['ecart', 'inconnu', 'exception', 'conforme', 'na'];
const ETATS_CORR = ['proposee', 'validee', 'en_cours', 'appliquee', 'echec', 'refusee', 'annulee'];
const PLATEFORMES = ['vmware', 'proxmox', 'hyperv', 'xcpng', 'kvm', 'linux', 'windows', 'bmc', 'reseau', 'autre'];
const ICONE_PLATEFORME = { vmware: 'vmware', proxmox: 'proxmox', hyperv: 'hyperv', xcpng: 'xcpng', kvm: 'kvm', linux: 'linux', windows: 'windows', bmc: 'bmc', reseau: 'switch', autre: 'autre' };
const ICONE_STATUT = { conforme: 's-conforme', ecart: 's-ecart', inconnu: 's-inconnu', na: 's-na', exception: 's-exception' };
const ICONE_CORR = { proposee: 'clock', validee: 'sceau', en_cours: 'refresh', appliquee: 'check', echec: 'alert', refusee: 'ban', annulee: 'x' };
const LANGAGES = { sh: 'Shell', powershell: 'PowerShell', esxcli: 'ESXCLI', cli: 'CLI', texte: 'texte' };
const PAGE = 50;

/* ------------------------------------------------------------------ DOM */
const SVGNS = 'http://www.w3.org/2000/svg';
const PROPS = new Set(['value', 'checked', 'selected', 'disabled', 'hidden', 'type', 'name', 'min', 'max', 'step', 'title', 'rows', 'htmlFor', 'id', 'required', 'readOnly', 'multiple', 'accept', 'maxLength', 'tabIndex', 'open']);
function attrs(el, a) {
  if (!a) return;
  for (const [k, v] of Object.entries(a)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'class') el.setAttribute('class', v);
    else if (PROPS.has(k) && !(el instanceof SVGElement)) el[k] = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}
function ajouter(el, ...kids) {
  for (const k of kids) {
    if (k === null || k === undefined || k === false || k === true) continue;
    if (Array.isArray(k)) ajouter(el, ...k);
    else if (k instanceof Node) el.appendChild(k);
    else el.appendChild(document.createTextNode(String(k)));
  }
}
function h(tag, a, ...kids) { const el = document.createElement(tag); attrs(el, a); ajouter(el, kids); return el; }
function s(tag, a, ...kids) { const el = document.createElementNS(SVGNS, tag); attrs(el, a); ajouter(el, kids); return el; }
function put(el, ...kids) { el.replaceChildren(); ajouter(el, kids); return el; }
function ic(nom, cls = '') {
  const e = document.createElementNS(SVGNS, 'svg');
  e.setAttribute('class', 'ico' + (cls ? ' ' + cls : ''));
  e.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS(SVGNS, 'use');
  u.setAttribute('href', '#i-' + nom);
  e.appendChild(u);
  return e;
}
function bouton(lib, { ico = null, cls = '', onclick = null, type = 'button', titre = null, disabled = false } = {}) {
  return h('button', { class: 'btn' + (cls ? ' ' + cls : ''), type, onclick, title: titre, disabled }, ico ? ic(ico) : null, lib);
}
function carte(titre, icone, corps, { actions = null, flush = false, cls = '' } = {}) {
  return h('section', { class: 'card' + (cls ? ' ' + cls : '') },
    h('div', { class: 'card-head' }, icone ? ic(icone) : null, h('h2', { class: 'card-title' }, titre), actions ? h('div', { class: 'card-actions' }, actions) : null),
    h('div', { class: 'card-body' + (flush ? ' flush' : '') }, corps));
}
function entete(titre, sous = null, actions = null) {
  return h('div', { class: 'ph' }, h('div', { class: 'ph-txt' }, h('h1', null, titre), sous ? h('div', { class: 'sub' }, sous) : null),
    actions ? h('div', { class: 'ph-actions' }, actions) : null);
}
function vide(txt, ico = 'info') { return h('div', { class: 'vide-bloc' }, ic(ico), h('span', null, txt)); }
function videGrand(ico, titre, texte, action = null) { return h('div', { class: 'vide-grand' }, ic(ico), h('h2', null, titre), h('p', null, texte), action); }
function chargement() { return h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('commun.chargement')); }
function blocErreur(e) { return h('div', { class: 'erreur-carte', role: 'alert' }, ic('alert'), h('span', null, e && e.message ? e.message : String(e))); }
function champ(lib, entree, aide = null, { id = null } = {}) {
  const i = id || entree.id || ('c-' + Math.random().toString(36).slice(2, 9));
  entree.id = i;
  const a = aide ? h('div', { class: 'aide', id: i + '-aide' }, aide) : null;
  if (a) entree.setAttribute('aria-describedby', i + '-aide');
  return h('div', { class: 'champ' }, h('label', { for: i }, lib), entree, a);
}
function entree(a = {}) { return h('input', Object.assign({ class: 'input', type: 'text', autocomplete: 'off', spellcheck: 'false' }, a)); }
function choix(options, valeur, a = {}) {
  const e = h('select', Object.assign({ class: 'input' }, a));
  for (const [v, lib] of options) e.appendChild(h('option', { value: String(v), selected: String(v) === String(valeur) }, lib));
  return e;
}
function caseACocher(lib, coche, a = {}) {
  const i = h('input', Object.assign({ type: 'checkbox', checked: !!coche }, a));
  return { el: h('label', { class: 'case' }, i, h('span', null, lib)), input: i };
}
function mono(txt, cls = '') { return h('span', { class: 'mono' + (cls ? ' ' + cls : '') }, txt); }
function aCle(k) { return Object.prototype.hasOwnProperty.call(I18N.fr, k) && Object.prototype.hasOwnProperty.call(I18N.en, k); }
const estAdmin = () => aLeRole('admin');
const estOperateur = () => aLeRole('operator');
const groupes2 = v => String(v || '').toUpperCase().replace(/(.{2})(?=.)/g, '$1:');
const txt = o => (o && typeof o === 'object' ? (o[LANGUE] || o.fr || o.en || '') : String(o === null || o === undefined ? '' : o));
const pct = v => (v === null || v === undefined ? '—' : `${Number(v).toLocaleString(LOCALE, { maximumFractionDigits: 1 })} %`);
const enEpoch = v => (v === null || v === undefined ? null : Number(v));

/* ------------------------------------------------------------------ libellés */
function libPlateforme(p) { return aCle('plat.' + p) ? t('plat.' + p) : String(p || '—'); }
/* plateforme · type, sans répéter un libellé identique (VMware vSphere · VMware vSphere) */
function libPlateType(c) {
  const p = libPlateforme(c.plateforme), ty = libType(c.type);
  return p === ty ? p : `${p} · ${ty}`;
}
function libType(ty) {
  if (aCle('type.' + ty)) return t('type.' + ty);
  const x = K.types && K.types.types.find(y => y.id === ty);
  return x ? x.libelle : String(ty || '—');
}
function libObjet(ty) {
  const o = K.types && K.types.objets && K.types.objets[ty];
  return o ? txt(o) : String(ty || '—');
}
function icPlateforme(p, cls = '') { return h('span', { class: 'plat-mini' + (cls ? ' ' + cls : ''), title: libPlateforme(p) }, ic(ICONE_PLATEFORME[p] || 'autre')); }
function libGravite(g) { return t('grav.' + (GRAVITES.includes(g) ? g : 'info')); }
function pastilleGravite(g) {
  const v = GRAVITES.includes(g) ? g : 'info';
  return h('span', { class: 'pill grav grav-' + v }, ic('g-' + v), libGravite(v));
}
function libStatut(st) { return t('statut.' + (STATUTS.includes(st) ? st : 'inconnu')); }
function pastilleStatut(st) {
  const v = STATUTS.includes(st) ? st : 'inconnu';
  return h('span', { class: 'pill st st-' + v }, ic(ICONE_STATUT[v]), libStatut(v));
}
function libEtatCorr(e) { return t('corr.e_' + (ETATS_CORR.includes(e) ? e : 'proposee')); }
function pastilleCorr(e) {
  const v = ETATS_CORR.includes(e) ? e : 'proposee';
  return h('span', { class: 'pill corr corr-' + v }, ic(ICONE_CORR[v], v === 'en_cours' ? 'tourne' : ''), libEtatCorr(v));
}
function pastilleCible(c) {
  if (c.etat === 'ok') return h('span', { class: 'pill pill-ok' }, ic('check'), t(c.type === 'import' ? 'cible.e_importe' : 'cible.e_ok'));
  if (c.etat === 'erreur') return h('span', { class: 'pill pill-danger' }, ic('alert'), t('cible.e_erreur'));
  return h('span', { class: 'pill' }, ic('clock'), t('cible.e_jamais'));
}
function libDeclencheur(d) { return aCle('decl.' + d) ? t('decl.' + d) : String(d || '—'); }
/* message d'une clé d'erreur des moteurs (connecteur.<type>.<cas>, collecte.*, import.*, correction.*, kf.*) */
function libErreur(cle) {
  if (!cle) return '';
  const p = String(cle).split('.');
  const essais = ['err.' + cle];
  if (p[0] === 'connecteur' && p.length >= 3) essais.push('err.connecteur.' + p[p.length - 1]);
  essais.push('err.' + p[0]);
  for (const k of essais) if (aCle(k)) return t(k);
  return t('err.inconnue');
}
/* valeur relevée ou visée, lisible (null = non relevée) */
function libValeur(v) {
  if (v === null || v === undefined) return t('val.absent');
  if (v === true) return t('val.vrai');
  if (v === false) return t('val.faux');
  if (Array.isArray(v)) return v.length ? v.map(x => libValeur(x)).join(', ') : t('val.liste_vide');
  if (typeof v === 'number') return v.toLocaleString(LOCALE);
  if (typeof v === 'object') return JSON.stringify(v);
  return v === '' ? t('val.vide') : String(v);
}
function valeurBrute(v) {
  if (v === null || v === undefined) return h('span', { class: 'val val-absent' }, t('val.absent'));
  return h('span', { class: 'val mono' }, libValeur(v));
}
function libAttendu(a) {
  if (!a || !a.op) return '—';
  const op = a.op, v = a.valeur;
  const lv = x => libValeur(x);
  if (op === 'between' && Array.isArray(v)) return t('op.between', { a: lv(v[0]), b: lv(v[1]) });
  if (['present', 'absent', 'empty', 'not_empty'].includes(op)) return t('op.' + op);
  if (aCle('op.' + op)) return t('op.' + op, { v: Array.isArray(v) ? v.map(lv).join(', ') : lv(v) });
  return `${op} ${lv(v)}`;
}
function seuilScore() { return K.dernierTableau ? K.dernierTableau.seuil_score : 80; }
function classeScore(sc, seuil = seuilScore()) {
  if (sc === null || sc === undefined) return 'sc-aucun';
  if (sc >= seuil) return 'sc-bon';
  if (sc >= Math.max(0, seuil - 20)) return 'sc-moyen';
  return 'sc-bas';
}
function barreScore(sc, seuil = seuilScore()) {
  const b = h('span', { class: 'sb-barre' }, h('span', { class: 'sb-plein' }), h('span', { class: 'sb-seuil', title: t('db.seuil', { n: nf(seuil) }) }));
  b.firstChild.style.setProperty('--w', `${Math.max(0, Math.min(100, sc || 0))}%`);
  b.lastChild.style.setProperty('--x', `${seuil}%`);
  return h('span', { class: 'score-barre ' + classeScore(sc, seuil) }, h('span', { class: 'sb-v' }, sc === null || sc === undefined ? '—' : pct(sc)), sc === null || sc === undefined ? null : b);
}

/* ------------------------------------------------------------------ routage */
function lireAncre() {
  const brut = (location.hash || '#/').replace(/^#\/?/, '');
  const [chemin, qs] = brut.split('?');
  return { nom: chemin.replace(/\/$/, ''), params: new URLSearchParams(qs || '') };
}
function ancre(nom, params = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined) q.set(k, v);
  const x = q.toString();
  return '#/' + nom + (x ? '?' + x : '');
}
function remplacerAncre(a) { history.replaceState(null, '', location.pathname + a); }
const ECRANS = {
  '': { fn: ecranTableau, titre: 'nav.tableau' },
  findings: { fn: ecranConstats, titre: 'nav.constats' },
  finding: { fn: ecranConstat, titre: 'fc.titre', nav: 'findings' },
  corrections: { fn: ecranCorrections, titre: 'nav.corrections' },
  correction: { fn: ecranCorrection, titre: 'co.titre', nav: 'corrections' },
  exceptions: { fn: ecranExceptions, titre: 'nav.exceptions' },
  targets: { fn: ecranCibles, titre: 'nav.cibles' },
  objects: { fn: ecranObjets, titre: 'nav.objets' },
  object: { fn: ecranObjet, titre: 'ob.titre', nav: 'objects' },
  audits: { fn: ecranAudits, titre: 'nav.audits' },
  'audit-detail': { fn: ecranDetailAudit, titre: 'au.titre', nav: 'audits' },
  rules: { fn: ecranRegles, titre: 'nav.regles' },
  profiles: { fn: ecranProfils, titre: 'nav.profils' },
  settings: { fn: ecranReglages, titre: 'reg.titre', role: 'admin' },
  ports: { fn: ecranPorts, titre: 'adm.ports' },
};
function marquerNav(nom) {
  $$('.sidenav .nav-item').forEach(a => {
    const r = a.dataset.route;
    a.classList.toggle('active', r === nom);
    if (r === nom) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
}
async function router() {
  if (document.body.classList.contains('mode-plein')) return;
  const { nom, params } = lireAncre();
  const main = $('#main');
  if (K.vue && K.vue.detruire) { try { K.vue.detruire(); } catch (e) { console.error(e); } }
  K.vue = null;
  const jeton = ++K.seq;
  fermerNavMobile();
  $$('.voile-detail, .detail').forEach(x => x.remove());
  const socle = SOCLE_ECRANS[nom];
  const e = ECRANS[nom];
  if (nom === 'audit' && params.get('id')) { remplacerAncre(ancre('audit-detail', Object.fromEntries(params))); return router(); }   // ancien lien
  if (!e && !socle) { remplacerAncre('#/'); return router(); }
  marquerNav(e && e.nav ? e.nav : nom);
  if ((e && e.role && !aLeRole(e.role)) || (socle && !aLeRole(socle.role))) { remplacerAncre('#/'); return router(); }
  if (!e) {                                             // écran du socle : (conteneur, ctx)
    const node = h('div', { class: 'page socle-page' });
    const ctrl = new AbortController();
    const nettoyages = [];
    let actif = true;
    put(main, node);
    document.title = t(socle.titre) + ' — konfora';
    K.vue = { detruire() { actif = false; ctrl.abort(); nettoyages.forEach(fn => { try { fn(); } catch (x) { console.error(x); } }); } };
    socle.fn(node, {
      params, signal: ctrl.signal, actif: () => actif, surNettoyage: fn => nettoyages.push(fn),
      intervalle: (fn, ms) => { const id = setInterval(() => { if (actif && !document.hidden) fn(); }, ms); nettoyages.push(() => clearInterval(id)); },
    });
    window.scrollTo(0, 0);
    return;
  }
  const ctrl = new AbortController();
  put(main, h('div', { class: 'page' }, chargement()));
  try {
    const v = await e.fn(params, ctrl.signal);
    if (jeton !== K.seq) { ctrl.abort(); return; }
    K.vue = { detruire() { ctrl.abort(); if (v.detruire) v.detruire(); } };
    put(main, v.node);
    document.title = (v.titre || t(e.titre)) + ' — konfora';
    if (v.monte) v.monte();
    window.scrollTo(0, 0);
  } catch (ex) {
    if (jeton !== K.seq || estAnnulation(ex) || ex.status === 401) return;
    put(main, h('div', { class: 'page' }, entete(t(e.titre)), blocErreur(ex)));
  }
}

/* ------------------------------------------------------------------ onglets ARIA (onglet gardé dans l'ancre) */
function onglets(prefixe, liste, actif, surChoix) {
  const barre = h('div', { class: 'k-onglets', role: 'tablist', 'aria-label': t('commun.onglets') });
  const panneaux = {};
  const boutons = liste.map(([id, lib, ico, n]) => {
    const b = h('button', { type: 'button', role: 'tab', id: `${prefixe}-t-${id}`, 'aria-controls': `${prefixe}-p-${id}`, 'aria-selected': String(id === actif), tabIndex: id === actif ? 0 : -1, dataset: { onglet: id } },
      ico ? ic(ico) : null, lib, n !== undefined && n !== null ? h('span', { class: 'onglet-n' }, nf(n)) : null);
    panneaux[id] = h('div', { role: 'tabpanel', id: `${prefixe}-p-${id}`, 'aria-labelledby': `${prefixe}-t-${id}`, hidden: id !== actif, tabIndex: 0, class: 'k-panneau' });
    return b;
  });
  ajouter(barre, boutons);
  function choisir(id, focus) {
    boutons.forEach(b => { const on = b.dataset.onglet === id; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; if (on && focus) b.focus(); });
    Object.entries(panneaux).forEach(([k, p]) => { p.hidden = k !== id; });
    surChoix(id);
  }
  barre.addEventListener('click', ev => { const b = ev.target.closest('[role=tab]'); if (b) choisir(b.dataset.onglet, false); });
  barre.addEventListener('keydown', ev => {
    const i = boutons.findIndex(b => b === document.activeElement);
    if (i < 0) return;
    let j = null;
    if (ev.key === 'ArrowRight') j = (i + 1) % boutons.length;
    else if (ev.key === 'ArrowLeft') j = (i - 1 + boutons.length) % boutons.length;
    else if (ev.key === 'Home') j = 0;
    else if (ev.key === 'End') j = boutons.length - 1;
    if (j !== null) { ev.preventDefault(); choisir(boutons[j].dataset.onglet, true); }
  });
  return { barre, panneaux };
}
/* filtre segmenté (statut, état…) : liens dans l'ancre */
function segments(liste, actif, vers) {
  return h('div', { class: 'seg', role: 'group' }, liste.map(([v, lib, n]) => h('a', { class: 'seg-a' + (String(v) === String(actif) ? ' on' : ''), href: vers(v), 'aria-current': String(v) === String(actif) ? 'true' : null },
    lib, n !== undefined && n !== null ? h('span', { class: 'seg-n' }, nf(n)) : null)));
}

/* ------------------------------------------------------------------ fenêtres */
function fenetre(titre, { large = false } = {}) { return dialogue({ titre, large }); }
function erreurForm() { return h('div', { class: 'form-erreur', role: 'alert' }); }
async function envoyer(btn, zoneErr, fn) {
  zoneErr.textContent = '';
  btn.disabled = true;
  try { return await fn(); }
  catch (e) { if (!estAnnulation(e)) zoneErr.textContent = e.message; return undefined; }
  finally { btn.disabled = false; }
}
/* ré-authentification d'un compte OIDC (401 auth.reauth_oidc) : fenêtre à part chez le fournisseur (prompt=login,
   POST /api/v1/auth/reauth/oidc), suivi par GET toutes les 1,5 s (au plus 5 min, arrêt à la fermeture du dialogue).
   Résout true quand le serveur a la preuve (valable 5 min, un seul geste), false si le dialogue est fermé avant. */
const REAUTH_OIDC = '/api/v1/auth/reauth/oidc';
function demanderReauthOidc() {
  return new Promise(res => {
    let confirme = false, minuterie = null, limite = 0, fourn = null, ouvert = true;
    const arreter = () => { if (minuterie) clearInterval(minuterie); minuterie = null; };
    const dl = dialogue({ titre: t('reoidc.titre'), surFermer: () => { ouvert = false; arreter(); res(confirme); } });
    const etat = h('div', { class: 'reoidc-etat', role: 'status', 'aria-live': 'polite' });
    const err = erreurForm();
    const bt = h('button', { class: 'btn btn-primary', type: 'button' }, ic('link'), t('reoidc.confirmer'));
    const echec = (...kids) => { arreter(); etat.replaceChildren(); put(err, ...kids); bt.disabled = false; put(bt, ic('refresh'), t('reoidc.recommencer')); bt.focus(); };
    async function suivre() {
      if (!ouvert) return;
      if (Date.now() > limite) { echec(t('reoidc.expire')); return; }
      let r;
      try { r = await api(REAUTH_OIDC); } catch (e) { if (ouvert) echec(e.message); return; }
      if (!ouvert) return;
      if (r && r.confirme) {
        arreter(); confirme = true;
        put(etat, h('span', { class: 'ok-txt' }, ic('check'), ' ', t('reoidc.confirme')));
        setTimeout(() => dl.fermer(), 400);
      } else if (r && r.echec) echec(r.detail || libErreur(r.echec));
      else if (fourn && fourn.closed) {
        // fenêtre fermée (ou détachée par le fournisseur) : on continue d'écouter, l'utilisateur peut recommencer
        fourn = null; bt.disabled = false; put(bt, ic('refresh'), t('reoidc.recommencer'));
        put(etat, h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('reoidc.fenetre_fermee')));
      }
    }
    bt.addEventListener('click', async () => {
      err.replaceChildren(); arreter();
      // fenêtre ouverte dans le geste de l'utilisateur (sinon bloquée), sans lien vers cette page (opener coupé)
      fourn = window.open('', 'konfora-reauth-oidc', 'popup,width=560,height=720');
      if (fourn) { try { fourn.opener = null; } catch (x) { /* fenêtre déjà ailleurs */ } }
      bt.disabled = true;
      put(etat, h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('reoidc.attente')));
      let url;
      try { url = (await api(REAUTH_OIDC, { method: 'POST', body: {} })).url; }
      catch (e) { if (fourn) fourn.close(); if (ouvert) echec(e.message); return; }
      if (!ouvert) { if (fourn) fourn.close(); return; }
      if (fourn && !fourn.closed) fourn.location.href = url;
      else {
        fourn = null;
        echec(h('span', null, t('reoidc.bloquee'), ' '), h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, t('reoidc.lien')));
        put(etat, h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('reoidc.attente')));
        bt.disabled = false;
      }
      limite = Date.now() + 5 * 60 * 1000;
      minuterie = setInterval(suivre, 1500);
    });
    put(dl.el, h('div', { class: 'form-pile' }, h('p', { class: 'dlg-texte' }, t('reoidc.texte')), h('p', { class: 'aide' }, t('reoidc.aide')), etat, err,
      h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt)));
    setTimeout(() => bt.focus(), 30);
  });
}
/* action sensible : le serveur peut demander le mot de passe ou un code TOTP (401 auth.reauth), ou une confirmation
   chez le fournisseur d'identité pour un compte OIDC (401 auth.reauth_oidc), puis la rejoue */
async function avecReauthKf(appel) {
  const annule = () => { const a = new Error(t('commun.annule')); a.name = 'AbortError'; return a; };
  try { return await appel(null); }
  catch (e) {
    if (e.cle === 'auth.reauth_oidc') {
      if (!await demanderReauthOidc()) throw annule();
      return appel(null);
    }
    if (e.cle !== 'auth.reauth') throw e;
    const v = await demanderReauth();
    if (v === null) throw annule();
    return appel(v);
  }
}
function telechargerBlob(blob, nom) {
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: nom, class: 'hors-ecran' });
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 1000);
}
function nomFichier(r, defaut) {
  const m = /filename="([^"]+)"/.exec(r.headers.get('content-disposition') || '');
  return m ? m[1] : defaut;
}
async function telecharger(btn, url, defaut) {
  btn.disabled = true;
  try {
    const r = await api(url, { brut: true });
    telechargerBlob(await r.blob(), nomFichier(r, defaut));
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}
/* panneau latéral de détail (règle du catalogue…) */
function panneauDetail(titre, corps) {
  $$('.voile-detail, .detail').forEach(x => x.remove());
  const precedent = document.activeElement;
  const voile = h('div', { class: 'voile voile-detail' });
  const fermerB = h('button', { type: 'button', class: 'btn-fermer', title: t('commun.fermer_echap'), 'aria-label': t('commun.fermer') }, '×');
  const d = h('aside', { class: 'detail', role: 'dialog', 'aria-modal': 'true', 'aria-label': titre },
    h('div', { class: 'detail-head' }, h('h2', null, titre), fermerB), h('div', { class: 'detail-body' }, corps));
  function echap(e) { if (e.key === 'Escape') { e.stopPropagation(); fermer(); } }
  function fermer() { document.removeEventListener('keydown', echap, true); voile.remove(); d.remove(); if (precedent && precedent.focus) precedent.focus(); }
  voile.addEventListener('click', fermer);
  fermerB.addEventListener('click', fermer);
  document.addEventListener('keydown', echap, true);
  document.body.append(voile, d);
  setTimeout(() => fermerB.focus(), 30);
  return { fermer };
}
/* équipement visé par une correction : adresse et identité approuvée telles qu'au moment de l'aperçu */
function equipementVise(cb) {
  const id = cb.identite || {};
  const adr = id.hote ? id.hote + (id.port ? ':' + id.port : '') : null;
  const emp = id.cle_hote || (id.empreinte ? groupes2(id.empreinte) : null);
  return [h('div', null, cb.nom ? h('b', null, cb.nom) : null, adr ? [cb.nom ? ' · ' : '', mono(adr)] : null, id.type ? h('span', { class: 'faible' }, ' · ', libType(id.type)) : null),
    emp ? h('div', { class: 'petit' }, h('span', { class: 'faible' }, t(id.cle_hote ? 'cible.empreinte_ssh' : 'cible.empreinte_tls'), ' : '), h('code', { class: 'mono coupe' }, emp)) : null,
    !emp && id.verification === 'autorite' ? h('div', { class: 'petit faible' }, t('co.par_autorite')) : null,
    h('div', { class: 'aide' }, t('co.equipement_aide'))];
}
function blocCode(langage, brut) {
  // texte de la commande, ou { fr, en } quand elle n'a pas été générée (valeur non sûre) : affiché dans la langue
  const texte = txt(brut);
  return h('div', { class: 'code' }, h('div', { class: 'etiq' }, ic('terminal'), ' ', LANGAGES[langage] || langage),
    h('pre', null, h('code', null, texte)),
    (brut && typeof brut === 'object') || /^\s*[#!]/.test(texte) ? null : h('button', { type: 'button', class: 'btn btn-sm copier', onclick: () => copier(texte), 'aria-label': t('commun.copier_cmd', { l: LANGAGES[langage] || langage }) }, ic('copy'), t('commun.copier')));
}
function ligneCliquable(href, cellules, cls = '') {
  const tr = h('tr', { class: 'clic' + (cls ? ' ' + cls : '') }, cellules);
  tr.addEventListener('click', ev => { if (!ev.target.closest('a, button, input, select, label')) location.hash = href; });
  return tr;
}
function enTeteTri(colonnes, f, aller) {
  const sens = f.tri.startsWith('-') ? -1 : 1, triCle = f.tri.replace(/^-/, '');
  return h('thead', null, h('tr', null, colonnes.map(([id, lib, tri, cls]) => {
    if (!tri) return h('th', { scope: 'col', class: cls || null }, lib);
    const on = triCle === tri;
    return h('th', { scope: 'col', class: 'tri' + (cls ? ' ' + cls : ''), 'aria-sort': on ? (sens > 0 ? 'ascending' : 'descending') : 'none' },
      h('button', { type: 'button', class: 'tri-btn', onclick: () => aller({ tri: on && sens > 0 ? '-' + tri : tri, page: '' }) }, lib, on ? h('span', { class: 'sens', 'aria-hidden': 'true' }, sens > 0 ? '▲' : '▼') : null));
  })));
}
function pagination(total, page, aller) {
  const pages = Math.max(1, Math.ceil(total / PAGE));
  return h('div', { class: 'pagination' },
    h('span', { class: 'faible' }, total ? t('liste.plage', { a: nf(page * PAGE + 1), b: nf(Math.min(total, (page + 1) * PAGE)), n: nf(total) }) : ''),
    h('span', { class: 'spacer' }),
    bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-sm btn-ghost', disabled: page <= 0, onclick: () => aller({ page: page - 1 || '' }) }),
    h('span', { class: 'page-n' }, t('liste.page', { p: nf(page + 1), n: nf(pages) })),
    bouton(t('commun.suivant'), { cls: 'btn-sm btn-ghost', disabled: page + 1 >= pages, onclick: () => aller({ page: page + 1 }) }));
}
function champRecherche(id, valeur, lib, surEntree) {
  const i = entree({ type: 'search', value: valeur, 'aria-label': lib, class: 'input input-rech', id });
  const groupe = h('div', { class: 'rech-groupe' + (valeur ? ' rempli' : '') }, ic('search'), i, h('label', { class: 'indice', for: id }, lib));
  i.addEventListener('keydown', ev => { if (ev.key === 'Enter') surEntree(i.value.trim()); });
  i.addEventListener('input', () => groupe.classList.toggle('rempli', !!i.value));
  return { el: groupe, input: i };
}

/* ------------------------------------------------------------------ données partagées (cache) */
async function types() {
  if (!K.types) K.types = await api('/api/v1/types');
  return K.types;
}
async function catalogue() {
  if (!K.regles) K.regles = await api('/api/v1/rules');
  return K.regles;
}
async function reglagesLus() {
  try { K.reglages = await api('/api/v1/settings'); } catch (e) { if (!K.reglages) K.reglages = null; }
  return K.reglages;
}
function regleParId(id) { return K.regles ? K.regles.regles.find(r => r.id === id) || null : null; }
function titreRegle(id, defaut) { const r = regleParId(id); return r ? txt(r.titre) : (defaut ? txt(defaut) : id); }
function couverture(tot) {
  if (!tot) return null;
  if (tot.couverture !== undefined && tot.couverture !== null) return tot.couverture;
  const c = tot.conforme || 0, e = tot.ecart || 0, x = tot.exception || 0, i = tot.inconnu || 0;
  const app = c + e + x + i;
  return app ? Math.round(1000 * (c + e + x) / app) / 10 : null;
}

/* ================================================================== 1. Tableau de bord (#/) */
async function ecranTableau(params, signal) {
  const [d, ty] = await Promise.all([api('/api/v1/dashboard', { signal }), types(), catalogue()]);
  K.dernierTableau = d;
  majCompteurs(d);
  const tot = d.totaux || {};
  const pg = tot.par_gravite || {};
  const seuil = d.seuil_score;
  const cov = couverture(tot);
  const actions = [h('a', { class: 'btn', href: '#/findings?statut=ecart' }, ic('finding'), t('db.voir_ecarts'))];
  if (estOperateur()) actions.push(bouton(t('cible.auditer_tout'), { ico: 'play', onclick: ev => auditerTout(ev.currentTarget) }));
  const audites = d.cibles.filter(c => c.score !== null).length;
  const page = h('div', { class: 'page tableau' }, entete(t('nav.tableau'), t('db.resume', { c: nf(d.cibles.length), a: nf(audites), r: nf(d.catalogue.regles), v: d.catalogue.version }), actions));
  if (!d.cibles.length) {
    page.append(h('section', { class: 'card' }, h('div', { class: 'card-body' }, videGrand('target', t('db.vide_titre'), t('db.vide_texte'),
      estAdmin() ? h('a', { class: 'btn btn-primary', href: '#/targets?ajout=1' }, ic('plus'), t('cible.ajouter')) : null))));
    return { node: page };
  }

  // 1re rangée : score du parc | répartition des résultats + écarts par gravité
  const sc = d.score;
  const carteScore = h('section', { class: 'card db-score ' + classeScore(sc, seuil) },
    h('div', { class: 'card-head' }, ic('equerre'), h('h2', { class: 'card-title' }, t('db.score_parc'))),
    h('div', { class: 'card-body score-corps' },
      jauge(sc, seuil),
      h('div', { class: 'score-infos' },
        h('div', { class: 'score-etat' }, sc === null ? h('span', { class: 'pill' }, t('db.aucun_score')) : sc >= seuil
          ? h('span', { class: 'pill pill-ok' }, ic('check'), t('db.au_dessus', { n: nf(seuil) }))
          : h('span', { class: 'pill pill-danger' }, ic('alert'), h('b', null, t('db.sous_seuil', { n: nf(seuil) })))),
        h('dl', { class: 'champs champs-score' },
          h('dt', null, t('db.couverture')), h('dd', null, h('b', null, pct(cov)), h('div', { class: 'aide' }, t('db.couverture_aide'))),
          h('dt', null, t('db.seuil_lib')), h('dd', null, pct(seuil), estAdmin() ? h('a', { class: 'lien-discret', href: '#/settings' }, ' · ', t('db.regler')) : null),
          h('dt', null, t('db.ponderation')), h('dd', { class: 'petit' }, GRAVITES.filter(g => ty.poids[g]).map((g, i) => [i ? ' · ' : '', h('span', { class: 'nowrap' }, `${libGravite(g)} ${ty.poids[g]}`)]))))));

  const kpis = [['conforme', tot.conforme], ['ecart', tot.ecart], ['inconnu', tot.inconnu], ['exception', tot.exception]];
  const tuiles = h('div', { class: 'kpi-row kpi-statuts' }, kpis.map(([st, n]) => h('a', { class: 'kpi kpi-st kpi-' + st, href: ancre('findings', { statut: st }) },
    h('div', { class: 'top' }, ic(ICONE_STATUT[st]), libStatut(st)),
    h('div', { class: 'big' }, nf(n || 0)),
    h('div', { class: 'sub' }, st === 'exception' ? t('db.exc_vigueur', { n: nf(d.exceptions) }) : t('db.k_' + st)))));
  const maxG = Math.max(1, ...GRAVITES.map(g => (pg[g] || {}).ecart || 0));
  const gravites = h('ul', { class: 'barres-grav' }, GRAVITES.map(g => {
    const n = (pg[g] || {}).ecart || 0;
    const b = h('span', { class: 'bg-plein grav-fond-' + g });
    b.style.setProperty('--w', `${n ? Math.max(2, Math.round(100 * n / maxG)) : 0}%`);
    return h('li', null, h('a', { class: 'bg-lib', href: ancre('findings', { statut: 'ecart', gravite: g }) }, pastilleGravite(g)),
      h('span', { class: 'bg-barre', 'aria-hidden': 'true' }, b),
      h('span', { class: 'bg-n' }, nf(n)), h('span', { class: 'bg-poids faible' }, t('db.poids', { n: nf(ty.poids[g] || 0) })));
  }));
  page.append(h('div', { class: 'grille grille-db' }, carteScore,
    h('div', { class: 'pile' }, tuiles, carte(t('db.ecarts_gravite'), 'g-haute', gravites, { actions: h('span', { class: 'faible petit' }, t('db.na', { n: nf(tot.na || 0) })) }))));

  // 2e rangée : tendance | score par plateforme
  page.append(h('div', { class: 'grille grille-db2' },
    carte(t('db.tendance'), 'history', tendance(d.tendance, seuil)),
    carte(t('db.plateformes'), 'layers', parPlateforme(d.plateformes, seuil))));

  // 3e rangée : principaux écarts | corrections et sauvegarde
  const top = d.principaux_ecarts.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-top' },
    h('caption', { class: 'sr-only' }, t('db.principaux')),
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, t('col.gravite')), h('th', { scope: 'col' }, t('col.regle')), h('th', { scope: 'col', class: 'num' }, t('col.objets')), h('th', { scope: 'col', class: 'num' }, t('col.poids')))),
    h('tbody', null, d.principaux_ecarts.map(x => ligneCliquable(ancre('findings', { statut: 'ecart', regle: x.regle_id }), [
      h('td', null, pastilleGravite(x.gravite)),
      h('td', { class: 'td-nom' }, h('a', { href: ancre('findings', { statut: 'ecart', regle: x.regle_id }) }, txt(x.titre)), h('div', { class: 'faible petit mono' }, x.regle_id)),
      h('td', { class: 'num' }, nf(x.n)), h('td', { class: 'num' }, nf(x.poids))]))))) : vide(t('db.aucun_ecart'), 'check');
  const cor = d.corrections || {};
  const enAttente = (cor.proposee || 0) + (cor.validee || 0) + (cor.en_cours || 0);
  const listeCorr = h('ul', { class: 'specs specs-corr' }, ['proposee', 'validee', 'en_cours', 'echec', 'appliquee'].map(e => h('li', null,
    h('a', { class: 'k', href: ancre('corrections', { etat: e }) }, pastilleCorr(e)), h('span', { class: 'v' }, h('b', null, nf(cor[e] || 0)), ' ', h('span', { class: 'faible' }, t('db.corr_' + e))))));
  const tuileSauv = h('div');
  tuileSauv.innerHTML = htmlTuileSauvegarde();                 // HTML du socle (libellés échappés)
  page.append(h('div', { class: 'grille grille-db3' },
    carte(t('db.principaux'), 'finding', top, { flush: d.principaux_ecarts.length > 0, actions: h('a', { class: 'btn btn-sm', href: '#/findings?statut=ecart' }, t('db.voir_tout')) }),
    h('div', { class: 'pile' },
      carte(t('db.corrections'), 'correction', [enAttente ? h('p', { class: 'note note-warn note-haut' }, ic('clock'), h('span', null, h('b', null, t('db.corr_attente', { n: nf(enAttente) })))) : null, listeCorr],
        { actions: h('a', { class: 'btn btn-sm', href: '#/corrections' }, t('db.voir_tout')) }),
      tuileSauv.firstElementChild)));

  // 4e rangée : cibles
  page.append(carte(t('db.cibles'), 'target', tableCiblesDb(d.cibles, seuil), { flush: true, actions: h('a', { class: 'btn btn-sm', href: '#/targets' }, t('db.voir_cibles')) }));
  return { node: page, monte: () => remplirTuileSauvegarde($('[data-tuile-sauvegarde]', page), signal) };
}
/* jauge circulaire du score (SVG construit) : arc proportionnel, repère du seuil */
function jauge(sc, seuil) {
  const R = 52, C = 2 * Math.PI * R;
  const v = sc === null || sc === undefined ? 0 : Math.max(0, Math.min(100, sc));
  const a = (seuil / 100) * 2 * Math.PI - Math.PI / 2;
  const svg = s('svg', { viewBox: '0 0 128 128', class: 'jauge', role: 'img', 'aria-label': sc === null ? t('db.aucun_score') : t('db.jauge_aria', { s: pct(sc), n: nf(seuil) }) },
    s('circle', { cx: 64, cy: 64, r: R, class: 'jg-fond' }),
    s('circle', { cx: 64, cy: 64, r: R, class: 'jg-arc', 'stroke-dasharray': `${(C * v / 100).toFixed(2)} ${C.toFixed(2)}`, transform: 'rotate(-90 64 64)' }),
    s('line', { x1: (64 + (R - 6) * Math.cos(a)).toFixed(2), y1: (64 + (R - 6) * Math.sin(a)).toFixed(2), x2: (64 + (R + 8) * Math.cos(a)).toFixed(2), y2: (64 + (R + 8) * Math.sin(a)).toFixed(2), class: 'jg-seuil' }));
  return h('div', { class: 'jauge-zone' }, svg, h('div', { class: 'jauge-txt', 'aria-hidden': 'true' },
    h('span', { class: 'jauge-v' }, sc === null || sc === undefined ? '—' : Number(sc).toLocaleString(LOCALE, { maximumFractionDigits: 1 })),
    sc === null || sc === undefined ? null : h('span', { class: 'jauge-u' }, '%')));
}
/* tendance sur 30 jours : score moyen par jour, repère du seuil (SVG construit, une info-bulle par point) */
function tendance(points, seuil) {
  if (!points || !points.length) return vide(t('db.tendance_vide'), 'history');
  const W = 640, H = 210, G = 40, D = 12, HAUT = 14, BAS = 30;
  const auj = new Date(); auj.setHours(12, 0, 0, 0);
  const jour0 = new Date(auj.getTime() - 29 * 86400000);
  const x = j => G + (W - G - D) * Math.max(0, Math.min(29, Math.round((new Date(j + 'T12:00:00') - jour0) / 86400000))) / 29;
  const y = v => HAUT + (H - HAUT - BAS) * (1 - v / 100);
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'tendance', role: 'img', 'aria-label': t('db.tendance_aria', { n: nf(points.length), d: pct(points[points.length - 1].score) }) });
  for (const v of [0, 25, 50, 75, 100]) {
    svg.append(s('line', { x1: G, x2: W - D, y1: y(v), y2: y(v), class: 'tg-grille' }), s('text', { x: G - 8, y: y(v) + 4, class: 'tg-axe', 'text-anchor': 'end' }, String(v)));
  }
  svg.append(s('line', { x1: G, x2: W - D, y1: y(seuil), y2: y(seuil), class: 'tg-seuil' }),
    s('text', { x: G + 6, y: y(seuil) - 6, class: 'tg-seuil-txt', 'text-anchor': 'start' }, t('db.seuil', { n: nf(seuil) })));
  const pts = points.map(p => [x(p.jour), y(p.score), p]);
  const zone = `M${pts[0][0].toFixed(1)},${y(0)} ` + pts.map(([a, b]) => `L${a.toFixed(1)},${b.toFixed(1)}`).join(' ') + ` L${pts[pts.length - 1][0].toFixed(1)},${y(0)} Z`;
  svg.append(s('path', { d: zone, class: 'tg-zone' }), s('polyline', { points: pts.map(([a, b]) => `${a.toFixed(1)},${b.toFixed(1)}`).join(' '), class: 'tg-ligne' }));
  for (const [a, b, p] of pts) {
    svg.append(s('circle', { cx: a.toFixed(1), cy: b.toFixed(1), r: 3.6, class: 'tg-point' + (p.score < seuil ? ' tg-bas' : '') },
      s('title', null, t('db.tendance_point', { d: fmtDate(p.jour + 'T12:00:00'), s: pct(p.score), n: nf(p.audits) }))));
  }
  for (const k of [0, 10, 20, 29]) {
    const dj = new Date(jour0.getTime() + k * 86400000);
    svg.append(s('text', { x: (G + (W - G - D) * k / 29).toFixed(1), y: H - 8, class: 'tg-axe', 'text-anchor': k === 0 ? 'start' : k === 29 ? 'end' : 'middle' }, dj.toLocaleDateString(LOCALE, { day: 'numeric', month: 'short' })));
  }
  const dernier = points[points.length - 1], premier = points[0];
  const ecart = Math.round((dernier.score - premier.score) * 10) / 10;
  return h('div', null, svg, h('div', { class: 'tg-leg faible petit' },
    h('span', { class: 'leg leg-ligne' }), t('db.tendance_leg'), h('span', { class: 'leg leg-seuil' }), t('db.seuil_lib'),
    h('span', { class: 'spacer' }),
    h('span', { class: ecart >= 0 ? 'ok-txt' : 'danger-txt' }, t(ecart >= 0 ? 'db.progres' : 'db.recul', { n: Math.abs(ecart).toLocaleString(LOCALE) }))));
}
function parPlateforme(par, seuil) {
  const cles = Object.keys(par).sort((a, b) => (par[a].score ?? 101) - (par[b].score ?? 101));
  if (!cles.length) return vide(t('db.aucune_cible'), 'target');
  return h('ul', { class: 'repart' }, cles.map(k => {
    const p = par[k];
    return h('li', null,
      h('span', { class: 'rp-tete' }, h('a', { class: 'rp-lib', href: ancre('findings', { statut: 'ecart', plateforme: k }) }, ic(ICONE_PLATEFORME[k] || 'autre'), libPlateforme(k)),
        h('span', { class: 'rp-n faible' }, t('db.plat_info', { c: nf(p.cibles), e: nf(p.ecarts) }))),
      barreScore(p.score, seuil));
  }));
}
function tableCiblesDb(cibles, seuil) {
  const tri = [...cibles].sort((a, b) => (b.critiques - a.critiques) || ((a.score ?? 101) - (b.score ?? 101)));
  return h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-db-cibles' }, h('caption', { class: 'sr-only' }, t('db.cibles')),
    h('thead', null, h('tr', null, [t('col.cible'), t('col.score'), t('col.ecarts'), t('col.critiques'), t('col.etat'), t('col.dernier_audit')].map((x, i) => h('th', { scope: 'col', class: i === 2 || i === 3 ? 'num' : null }, x)))),
    h('tbody', null, tri.map(c => ligneCliquable(ancre('findings', { cible: c.id, statut: 'ecart' }), [
      h('td', { class: 'td-nom' }, icPlateforme(c.plateforme), ' ', h('a', { href: ancre('findings', { cible: c.id, statut: 'ecart' }) }, c.nom), h('div', { class: 'faible petit' }, libPlateType(c))),
      h('td', { class: 'td-score' }, barreScore(c.score, seuil)),
      h('td', { class: 'num' }, nf(c.ecarts)),
      h('td', { class: 'num' }, c.critiques ? h('span', { class: 'compte-crit' }, ic('g-critique'), nf(c.critiques)) : h('span', { class: 'faible' }, '0')),
      h('td', null, pastilleCible(c), c.etat === 'erreur' ? h('div', { class: 'danger-txt petit' }, libErreur(c.erreur_cle)) : null),
      h('td', { class: 'nowrap' }, c.audit ? relatif(c.audit) : '—')])))));
}
async function auditerTout(btn) {
  btn.disabled = true;
  toast(t('cible.audit_lance'));
  try {
    const r = await api('/api/v1/run', { method: 'POST', body: {} });
    toast(t('cible.audit_tout_ok', { ok: nf(r.ok), ko: nf(r.erreur) }), r.erreur ? true : false);
    router();
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}
function majCompteurs(d, cibles) {
  if (d) {
    const tot = d.totaux || {};
    const crit = ((tot.par_gravite || {}).critique || {}).ecart || 0;
    $('#nav-n-ecarts').textContent = tot.ecart ? nf(tot.ecart) : '';
    const al = $('#tb-alerte');
    al.hidden = !crit;
    $('#tb-alerte-n').textContent = crit ? nf(crit) : '';
    al.title = t('tb.alerte', { n: nf(crit) });
    al.setAttribute('aria-label', t('tb.alerte', { n: nf(crit) }));
    const sc = $('#tb-score');
    sc.hidden = d.score === null || d.score === undefined;
    sc.className = 'tb-score ' + classeScore(d.score, d.seuil_score);
    $('#tb-score-v').textContent = pct(d.score);
    sc.title = t('tb.score_titre', { s: pct(d.score), n: nf(d.seuil_score) });
    const cor = d.corrections || {};
    const att = (cor.proposee || 0) + (cor.validee || 0);
    const nc = $('#nav-n-corr');
    nc.textContent = att ? nf(att) : '';
    nc.title = att ? t('nav.corr_attente', { n: nf(att) }) : '';
    $('#nav-n-regles').textContent = d.catalogue && d.catalogue.regles ? nf(d.catalogue.regles) : '';
    const ko = d.cibles.filter(c => c.etat === 'erreur').length;
    const el = $('#nav-n-cibles');
    el.textContent = ko ? nf(ko) : '';
    el.title = ko ? t('nav.cibles_ko', { n: nf(ko) }) : '';
  }
  if (cibles) {
    const ko = cibles.filter(c => c.etat === 'erreur' && c.actif).length;
    const el = $('#nav-n-cibles');
    el.textContent = ko ? nf(ko) : '';
    el.title = ko ? t('nav.cibles_ko', { n: nf(ko) }) : '';
  }
}
async function rafraichirCompteurs() {
  try { const d = await api('/api/v1/dashboard'); K.dernierTableau = d; majCompteurs(d); } catch (e) { /* hors session : ignoré */ }
}

/* ================================================================== 2. Constats (#/findings) */
const TRIS_CONSTATS = ['gravite', 'cible', 'regle'];
async function ecranConstats(params, signal) {
  const f = { q: params.get('q') || '', statut: params.get('statut') || '', gravite: params.get('gravite') || '', plateforme: params.get('plateforme') || '',
    cible: params.get('cible') || '', regle: params.get('regle') || '', tri: params.get('tri') || 'gravite', page: Math.max(0, Number(params.get('page') || 0)) };
  const [cibles] = await Promise.all([api('/api/v1/targets', { signal }), types(), catalogue()]);
  const req = (limite, debut, sansStatut = false) => {
    const q = new URLSearchParams({ tri: f.tri, limite, debut });
    for (const k of ['q', 'gravite', 'plateforme', 'cible', 'regle']) if (f[k]) q.set(k, f[k]);
    if (f.statut && !sansStatut) q.set('statut', f.statut);
    return '/api/v1/findings?' + q.toString();
  };
  const [r, tous] = await Promise.all([api(req(PAGE, f.page * PAGE), { signal }), api(req(2000, 0, true), { signal })]);
  const parStatut = {};
  for (const x of tous.elements) parStatut[x.statut] = (parStatut[x.statut] || 0) + 1;
  const etat = { q: f.q, statut: f.statut, gravite: f.gravite, plateforme: f.plateforme, cible: f.cible, regle: f.regle, tri: f.tri === 'gravite' ? '' : f.tri };
  const aller = chg => { location.hash = ancre('findings', Object.assign({}, etat, chg)); };

  const rech = champRecherche('fd-q', f.q, t('fd.recherche'), v => aller({ q: v, page: '' }));
  const sGrav = choix([['', t('fd.toutes_gravites')], ...GRAVITES.map(g => [g, libGravite(g)])], f.gravite, { 'aria-label': t('col.gravite') });
  sGrav.addEventListener('change', () => aller({ gravite: sGrav.value, page: '' }));
  const sPlat = choix([['', t('fd.toutes_plateformes')], ...PLATEFORMES.map(p => [p, libPlateforme(p)])], f.plateforme, { 'aria-label': t('col.plateforme') });
  sPlat.addEventListener('change', () => aller({ plateforme: sPlat.value, page: '' }));
  const sCible = choix([['', t('fd.toutes_cibles')], ...cibles.map(c => [c.id, c.nom])], f.cible, { 'aria-label': t('col.cible') });
  sCible.addEventListener('change', () => aller({ cible: sCible.value, page: '' }));
  const filtres = f.q || f.gravite || f.plateforme || f.cible || f.regle;
  const segs = segments([['', t('fd.tous'), tous.total], ...STATUTS.map(st => [st, libStatut(st), parStatut[st] || 0])], f.statut,
    v => ancre('findings', Object.assign({}, etat, { statut: v, page: '' })));
  const exp = h('div', { class: 'exports' },
    bouton(t('fd.export_csv'), { ico: 'csv', cls: 'btn-sm', onclick: ev => telecharger(ev.currentTarget, `/api/v1/report?format=csv&langue=${LANGUE}${f.cible ? '&cible=' + f.cible : ''}`, 'konfora.csv') }),
    bouton(t('fd.export_json'), { ico: 'download', cls: 'btn-sm', onclick: ev => telecharger(ev.currentTarget, `/api/v1/report?format=json&langue=${LANGUE}${f.cible ? '&cible=' + f.cible : ''}`, 'konfora.json') }));
  const outils = h('div', { class: 'barre-outils filtres' }, rech.el, sGrav, sPlat, sCible,
    f.regle ? h('span', { class: 'jeton-filtre' }, ic('rule'), titreRegle(f.regle), h('a', { href: ancre('findings', Object.assign({}, etat, { regle: '' })), 'aria-label': t('fd.retirer_regle'), title: t('fd.retirer_regle') }, ic('x'))) : null,
    filtres ? h('a', { class: 'btn btn-ghost btn-sm', href: ancre('findings', { statut: f.statut }) }, ic('x'), t('fd.effacer_filtres')) : null,
    h('span', { class: 'spacer' }), exp);

  const colonnes = [['statut', t('col.statut'), null], ['gravite', t('col.gravite'), 'gravite'], ['regle', t('col.regle'), 'regle'], ['cible', t('col.objet_cible'), 'cible'], ['vu', t('col.vu'), null], ['attendu', t('col.attendu'), null], ['corr', h('span', { class: 'sr-only' }, t('col.correction')), null]];
  const lignes = r.elements.map(x => ligneCliquable(ancre('finding', { id: x.id }), [
    h('td', null, pastilleStatut(x.statut)),
    h('td', null, pastilleGravite(x.gravite)),
    h('td', { class: 'td-regle' }, h('a', { href: ancre('finding', { id: x.id }) }, txt(x.titre)), h('div', { class: 'faible petit mono' }, x.regle_id)),
    h('td', { class: 'td-objet' }, h('b', { class: 'nom-objet', title: x.objet_nom }, x.objet_nom),
      h('div', { class: 'faible petit' }, libObjet(x.objet_type)),
      h('div', { class: 'petit td-cible' }, icPlateforme(x.cible_plateforme), ' ', h('a', { href: ancre('findings', Object.assign({}, etat, { cible: x.cible_id, page: '' })), title: t('fd.filtrer_cible') }, x.objet_nom === x.cible ? t('fd.cette_cible') : x.cible))),
    h('td', { class: 'td-val' }, valeurBrute(x.vu)),
    h('td', { class: 'td-val' }, h('span', { class: 'attendu', title: libAttendu(x.attendu) }, libAttendu(x.attendu))),
    h('td', { class: 'td-corr' }, x.statut === 'ecart' && x.corrigeable ? h('span', { class: 'pill pill-corr', title: t(x.corrigeable === 'api' ? 'fd.corr_api' : 'fd.corr_manuel') }, ic('correction'), t(x.corrigeable === 'api' ? 'fd.c_api' : 'fd.c_manuel')) : null)],
    'st-ligne-' + x.statut));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-constats' }, h('caption', { class: 'sr-only' }, t('nav.constats')), enTeteTri(colonnes, f, aller),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: String(colonnes.length) }, filtres || f.statut ? t('fd.aucun_filtre') : t('fd.aucun'))))));
  const sous = t('fd.sous', { n: nf(r.total) });
  const page = h('div', { class: 'page' }, entete(t('nav.constats'), sous),
    h('section', { class: 'card' }, h('div', { class: 'card-body barre-segs' }, segs), h('div', { class: 'card-body' }, outils), h('div', { class: 'card-body flush' }, table), h('div', { class: 'card-body' }, pagination(r.total, f.page, aller))),
    h('p', { class: 'aide note-bas' }, t('fd.note_export')));
  return { node: page };
}

/* ================================================================== 3. Fiche d'un constat (#/finding?id=) */
async function ecranConstat(params, signal) {
  const id = Number(params.get('id'));
  const [x] = await Promise.all([api('/api/v1/findings/' + id, { signal }), types(), catalogue(), reglagesLus()]);
  const g = x.regle;
  const actif = ['apercu', 'regle', 'historique'].includes(params.get('onglet')) ? params.get('onglet') : 'apercu';
  const titre = txt(x.titre);
  const retour = h('a', { class: 'retour', href: ancre('findings', { statut: 'ecart' }) }, ic('chev-l'), t('fc.retour'));
  const ph = h('div', { class: 'ph ph-pile' }, retour,
    h('div', { class: 'fiche-titre' }, h('h1', null, titre), pastilleStatut(x.statut), pastilleGravite(x.gravite)),
    h('div', { class: 'fiche-sous' }, ic('cube'), ' ', h('a', { href: ancre('object', { id: x.objet_id }) }, x.objet_nom), ' · ', libObjet(x.objet_type), ' · ', ic('target'), ' ',
      h('a', { href: ancre('findings', { cible: x.cible_id, statut: 'ecart' }) }, x.cible), ' · ', mono(x.regle_id)));
  const o = onglets('fc', [['apercu', t('fc.o_apercu'), 'finding'], ['regle', t('fc.o_regle'), 'rule'], ['historique', t('fc.o_historique'), 'history', x.historique.length]], actif,
    id_ => remplacerAncre(ancre('finding', { id, onglet: id_ === 'apercu' ? '' : id_ })));

  // --- vue d'ensemble : relevé / attendu, raison, actions, exception, corrections
  const constat = h('div', { class: 'vu-attendu' },
    h('div', { class: 'va-bloc va-vu st-bord-' + x.statut }, h('div', { class: 'va-lib' }, t('fc.vu')), h('div', { class: 'va-v' }, valeurBrute(x.vu)), h('div', { class: 'va-sous faible' }, t('fc.fait', { f: x.fait || (g && g.fait) || '—' }))),
    h('div', { class: 'va-fleche', 'aria-hidden': 'true' }, ic('fleche')),
    h('div', { class: 'va-bloc va-attendu' }, h('div', { class: 'va-lib' }, t('fc.attendu')), h('div', { class: 'va-v' }, h('span', { class: 'attendu' }, libAttendu(x.attendu))), h('div', { class: 'va-sous faible' }, t('fc.selon_profil'))));
  const texteStatut = h('div', { class: 'note note-statut note-' + x.statut }, ic(ICONE_STATUT[x.statut] || 'info'), h('span', null, t('fc.explique_' + (STATUTS.includes(x.statut) ? x.statut : 'inconnu'))));
  const pourquoi = g ? h('p', { class: 'pourquoi' }, txt(g.pourquoi)) : vide(t('fc.regle_absente'), 'alert');

  const actions = h('div', { class: 'actions-pile' });
  const enCours = (x.corrections || []).find(c => ['proposee', 'validee', 'en_cours'].includes(c.etat));
  if (x.statut === 'ecart') {
    if (enCours) actions.append(h('a', { class: 'btn btn-primary', href: ancre('correction', { id: enCours.id }) }, ic('correction'), t('fc.voir_correction', { n: enCours.id })));
    else if (x.corrigeable && estOperateur()) actions.append(bouton(t('fc.proposer'), { ico: 'correction', cls: 'btn-primary', onclick: ev => proposerCorrection(ev.currentTarget, x) }));
    if (estAdmin() && !x.exception) actions.append(bouton(t('fc.creer_exception'), { ico: 'exception', onclick: () => dialogueException(x) }));
  }
  if (estOperateur()) actions.append(bouton(t('fc.reauditer'), { ico: 'play', cls: 'btn-ghost', onclick: ev => auditerCible(ev.currentTarget, { id: x.cible_id, nom: x.cible }) }));
  const aide = x.statut === 'ecart' ? (x.corrigeable ? t(x.corrigeable === 'api' ? 'fc.aide_api' : 'fc.aide_manuel') : t('fc.aide_sans')) : null;

  const exc = x.exception ? h('dl', { class: 'champs' },
    h('dt', null, t('ex.portee')), h('dd', null, libPortee(x.exception, x.cible)),
    h('dt', null, t('ex.justification')), h('dd', { class: 'justif' }, x.exception.justification),
    h('dt', null, t('ex.auteur')), h('dd', null, x.exception.auteur, ' · ', fmtDate(x.exception.cree)),
    h('dt', null, t('ex.echeance')), h('dd', null, libEcheance(x.exception.expire))) : null;
  const corrs = x.corrections.length ? h('ul', { class: 'liste-evts' }, x.corrections.map(c => h('li', null, pastilleCorr(c.etat),
    h('span', { class: 'evt-txt' }, h('a', { href: ancre('correction', { id: c.id }) }, t('co.numero', { n: c.id })), ' · ', t('co.par', { u: c.demandeur }),
      c.verification ? h('span', { class: 'faible' }, ' · ', t('co.verif_' + c.verification)) : null),
    h('span', { class: 'faible' }, relatif(c.cree))))) : vide(t('fc.aucune_correction'), 'correction');

  ajouter(o.panneaux.apercu, h('div', { class: 'grille grille-fiche' },
    h('div', { class: 'pile' }, carte(t('fc.constat'), 'finding', [constat, texteStatut]), carte(t('fc.pourquoi'), 'info', pourquoi)),
    h('div', { class: 'pile' },
      carte(t('fc.actions'), 'correction', [actions.childNodes.length ? actions : vide(t('fc.aucune_action'), 'check'), aide ? h('p', { class: 'aide' }, aide) : null]),
      x.exception ? carte(t('fc.exception'), 'exception', exc, { cls: 'carte-exception' }) : null,
      carte(t('fc.corrections'), 'history', corrs))));

  // --- règle : références citées, test, paramètres, correction prévue
  if (g) {
    const refs = h('ul', { class: 'refs' }, g.references.map(r => h('li', null,
      h('div', { class: 'ref-tete' }, h('span', { class: 'ref-lib' }, t('rg.correspond')), ' ', h('b', null, r.source.titre || r.ref), ' ', h('span', { class: 'ref-id mono' }, r.id)),
      h('div', { class: 'faible petit' }, [r.source.editeur, r.source.version ? t('rg.version', { v: r.source.version }) : null].filter(Boolean).join(' · '),
        r.source.licence ? h('span', null, ' · ', t('rg.licence', { l: r.source.licence })) : null),
      r.source.url && /^https:\/\//.test(r.source.url) ? h('a', { class: 'petit', href: r.source.url, target: '_blank', rel: 'noopener noreferrer' }, ic('link'), ' ', r.source.url.replace(/^https:\/\//, '')) : null)));
    ajouter(o.panneaux.regle, h('div', { class: 'grille grille-fiche' },
      h('div', { class: 'pile' }, carte(t('rg.references'), 'link', [refs, h('p', { class: 'aide' }, t('rg.mention'))]), carte(t('rg.correction_prevue'), 'correction', blocCorrectionPrevue(g))),
      carte(t('rg.test'), 'rule', descriptionRegle(g, x))));
  } else ajouter(o.panneaux.regle, vide(t('fc.regle_absente'), 'alert'));

  // --- historique sur cet objet
  const hist = x.historique.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, [t('col.audit'), t('col.date'), t('col.statut'), t('col.vu')].map(c => h('th', { scope: 'col' }, c)))),
    h('tbody', null, x.historique.map(e => h('tr', { class: e.audit_id === x.audit_id ? 'courant' : null },
      h('td', null, h('a', { href: ancre('audit-detail', { id: e.audit_id }) }, t('au.numero', { n: e.audit_id }))),
      h('td', { class: 'nowrap' }, fmtDateHeure(e.debut)),
      h('td', null, pastilleStatut(e.statut)),
      h('td', null, valeurBrute(lireJson(e.vu)))))))) : vide(t('fc.aucun_historique'), 'history');
  ajouter(o.panneaux.historique, carte(t('fc.o_historique'), 'history', hist, { flush: x.historique.length > 0 }));
  return { node: h('div', { class: 'page' }, ph, o.barre, ...Object.values(o.panneaux)), titre };
}
function lireJson(v) { if (typeof v !== 'string') return v; try { return JSON.parse(v); } catch (e) { return v; } }
function descriptionRegle(g, x) {
  const params = Object.entries(g.parametres || {});
  const valeurs = (x && x.valeurs) || g.valeurs || {};
  return h('dl', { class: 'champs champs-regle' },
    h('dt', null, t('rg.identifiant')), h('dd', null, mono(g.id)),
    h('dt', null, t('col.plateforme')), h('dd', null, icPlateforme(g.plateforme), ' ', libPlateforme(g.plateforme)),
    h('dt', null, t('col.objet')), h('dd', null, libObjet(g.objet)),
    h('dt', null, t('col.gravite')), h('dd', null, pastilleGravite(g.gravite), ' ', h('span', { class: 'faible' }, t('db.poids', { n: nf(g.poids) }))),
    h('dt', null, t('rg.fait')), h('dd', null, mono(g.fait)),
    h('dt', null, t('rg.attendu')), h('dd', null, libAttendu({ op: g.test.op, valeur: resoudreValeur(g.test.valeur, g, valeurs) })),
    g.quand && g.quand.length ? [h('dt', null, t('rg.quand')), h('dd', null, h('ul', { class: 'liste-simple' }, g.quand.map(c => h('li', null, mono(c.fait), ' : ', libAttendu(c)))))] : null,
    params.length ? [h('dt', null, t('rg.parametres')), h('dd', null, h('ul', { class: 'liste-simple' }, params.map(([k, p]) => h('li', null, txt(p.libelle), ' : ', h('b', null, libValeur(valeurs[k] !== undefined ? valeurs[k] : p.defaut)),
      h('span', { class: 'faible' }, ' (', t('rg.defaut', { v: libValeur(p.defaut) }), p.min !== undefined ? ', ' + t('rg.bornes', { a: nf(p.min), b: nf(p.max) }) : '', ')')))))] : null,
    h('dt', null, t('rg.actif_defaut')), h('dd', null, g.actif_defaut ? t('commun.oui') : t('commun.non')));
}
function resoudreValeur(v, g, valeurs) {
  if (typeof v === 'string' && /^\$[a-z]/.test(v)) { const k = v.slice(1); return valeurs[k] !== undefined ? valeurs[k] : (g.parametres[k] || {}).defaut; }
  if (Array.isArray(v)) return v.map(x => resoudreValeur(x, g, valeurs));
  return v;
}
function blocCorrectionPrevue(g) {
  const c = g.correction;
  if (!c) return vide(t('rg.sans_correction'), 'info');
  return h('div', { class: 'form-pile' },
    h('div', { class: 'mode-corr' }, h('span', { class: 'pill pill-corr' }, ic('correction'), t(c.mode === 'api' ? 'fd.c_api' : 'fd.c_manuel')), h('span', { class: 'aide' }, t(c.mode === 'api' ? 'fd.corr_api' : 'fd.corr_manuel'))),
    c.action ? h('dl', { class: 'champs' }, h('dt', null, t('co.action')), h('dd', null, mono(c.action))) : null,
    c.impact ? h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('co.impact'), ' : '), h('b', null, txt(c.impact)))) : null,
    c.redemarrage ? h('div', { class: 'note note-danger' }, ic('power'), h('b', null, t('co.redemarrage_oui'))) : null,
    c.etapes ? h('p', { class: 'etapes-txt' }, txt(c.etapes)) : null,
    (c.commandes || []).map(x => blocCode(x.langage, x.texte)),
    h('p', { class: 'aide' }, t('rg.modeles')));
}
function libPortee(e, nomCible) {
  if (!e.cible_id) return t('ex.p_toutes');
  if (e.objet_ref) return t('ex.p_objet_lib', { o: e.objet_ref, c: e.cible || nomCible || '#' + e.cible_id });
  return t('ex.p_cible_lib', { c: e.cible || nomCible || '#' + e.cible_id });
}
/* portée d'une exception, en cellule de tableau : type de portée en gras, puis l'objet et la cible */
function porteeCellule(e) {
  const c = e.cible || '#' + e.cible_id;
  if (!e.cible_id) return h('b', null, t('ex.p_toutes'));
  if (e.objet_ref) return [h('b', null, t('ex.k_objet')), h('div', { class: 'mono petit coupe' }, e.objet_ref), h('div', { class: 'faible petit' }, t('ex.sur', { c }))];
  return [h('b', null, t('ex.k_cible')), h('div', { class: 'petit' }, c)];
}
function libEcheance(exp) {
  if (exp === null || exp === undefined) return h('b', { class: 'warn-txt' }, t('ex.sans_echeance'));
  const jours = Math.ceil((exp * 1000 - Date.now()) / 86400000);
  return h('span', { class: jours <= 0 ? 'danger-txt' : jours <= 30 ? 'warn-txt' : null }, fmtDate(exp), ' ', h('span', { class: 'faible' }, '(', relatif(exp), ')'));
}
async function proposerCorrection(btn, x) {
  btn.disabled = true;
  try {
    const c = await api('/api/v1/proposals', { method: 'POST', body: { resultat_id: x.id } });
    toast(t('fc.proposee', { n: c.id }));
    location.hash = ancre('correction', { id: c.id });
  } catch (e) { toast(e.message, true); btn.disabled = false; }
}
async function auditerCible(btn, c) {
  btn.disabled = true;
  try {
    const r = await api(`/api/v1/run/${c.id}`, { method: 'POST', body: {} });
    if (r.etat === 'ok') toast(t('cible.audit_ok', { c: c.nom, s: pct(r.score), n: nf(r.objets || 0) }));
    else toast(t('cible.audit_ko', { c: c.nom, e: libErreur(r.cle) }), true);
    rafraichirCompteurs();
    router();
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}
/* exception : portée, justification (10 caractères au moins), échéance (ou « sans échéance » explicite) */
function dialogueException(x) {
  const dl = fenetre(t('ex.creer_titre'), { large: true });
  const err = erreurForm();
  const radio = (v, lib, aide, coche) => h('label', { class: 'radio-carte' }, h('input', { type: 'radio', name: 'ex-portee', value: v, checked: coche }), h('span', null, h('b', null, lib), h('span', { class: 'aide' }, aide)));
  const portee = h('div', { class: 'radios radios-pile', role: 'radiogroup', 'aria-label': t('ex.portee') },
    radio('objet', t('ex.p_objet', { o: x.objet_nom }), t('ex.p_objet_aide', { c: x.cible }), true),
    radio('cible', t('ex.p_cible', { c: x.cible }), t('ex.p_cible_aide'), false),
    radio('toutes', t('ex.p_toutes'), t('ex.p_toutes_aide'), false));
  const ta = h('textarea', { class: 'input', rows: 4, maxLength: 2000 });
  const compteur = h('span', { class: 'aide compteur' });
  const majCompteur = () => { const n = ta.value.trim().length; compteur.textContent = t('ex.compteur', { n: nf(n) }); compteur.classList.toggle('danger-txt', n > 0 && n < 10); };
  ta.addEventListener('input', majCompteur); majCompteur();
  const d90 = new Date(Date.now() + 90 * 86400000);
  const iDate = entree({ type: 'date', value: `${d90.getFullYear()}-${p2(d90.getMonth() + 1)}-${p2(d90.getDate())}`, class: 'input input-date' });
  const sans = caseACocher(t('ex.sans_echeance_case'), false);
  const avertSans = h('div', { class: 'note note-warn', hidden: true }, ic('alert'), h('b', null, t('ex.sans_echeance_avert')));
  sans.input.addEventListener('change', () => { iDate.disabled = sans.input.checked; avertSans.hidden = !sans.input.checked; });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('exception'), t('ex.creer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'svc-choisi' }, pastilleGravite(x.gravite), h('b', null, txt(x.titre)), h('span', { class: 'faible mono' }, x.regle_id)),
    h('p', { class: 'dlg-texte' }, t('ex.creer_texte')),
    h('fieldset', { class: 'groupe' }, h('legend', null, t('ex.portee')), portee),
    champ(t('ex.justification'), ta, t('ex.justification_aide')), compteur,
    h('div', { class: 'form-2' }, champ(t('ex.echeance'), iDate, t('ex.echeance_aide')), h('div', { class: 'champ champ-case' }, sans.el)), avertSans,
    err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const just = ta.value.trim();
    if (just.length < 10) { err.textContent = t('ex.err_justif'); ta.focus(); return; }
    const p = $('input[name=ex-portee]:checked', form).value;
    const corps = { regle_id: x.regle_id, justification: just };
    if (p !== 'toutes') corps.cible_id = x.cible_id;
    if (p === 'objet') corps.objet_ref = x.objet_ref;
    if (sans.input.checked) corps.sans_echeance = true;
    else {
      if (!iDate.value || new Date(iDate.value + 'T23:59:59') <= new Date()) { err.textContent = t('ex.err_date'); iDate.focus(); return; }
      corps.expire = iDate.value;
    }
    envoyer(bt, err, async () => {
      await api('/api/v1/exceptions', { method: 'POST', body: corps });
      toast(t('ex.creee'));
      dl.fermer();
      if (estOperateur()) {
        try { await api(`/api/v1/run/${x.cible_id}`, { method: 'POST', body: {} }); } catch (e) { /* audit relancé plus tard */ }
      }
      rafraichirCompteurs();
      location.hash = '#/exceptions';
    });
  });
  put(dl.el, form);
  setTimeout(() => ta.focus(), 30);
}

/* ================================================================== 4. Corrections (#/corrections, #/correction?id=) */
async function ecranCorrections(params, signal) {
  const etat = params.get('etat') || '';
  const [liste] = await Promise.all([api('/api/v1/corrections?limite=1000', { signal }), catalogue()]);
  const n = {};
  for (const c of liste) n[c.etat] = (n[c.etat] || 0) + 1;
  const vues = liste.filter(c => !etat || c.etat === etat);
  const segs = segments([['', t('co.toutes'), liste.length], ...ETATS_CORR.map(e => [e, libEtatCorr(e), n[e] || 0])], etat, v => ancre('corrections', { etat: v }));
  const lignes = vues.map(c => {
    const a = c.apercu || {};
    return ligneCliquable(ancre('correction', { id: c.id }), [
      h('td', { class: 'num' }, h('a', { href: ancre('correction', { id: c.id }) }, '#' + c.id)),
      h('td', null, pastilleCorr(c.etat)),
      h('td', { class: 'td-regle' }, h('b', null, titreRegle(c.regle_id, a.regle && a.regle.titre)), h('div', { class: 'faible petit mono' }, c.regle_id)),
      h('td', null, h('b', null, c.objet_nom), h('div', { class: 'faible petit' }, c.cible || '—')),
      h('td', { class: 'td-va' }, valeurBrute(a.avant), ' ', ic('fleche', 'faible'), ' ', valeurBrute(a.apres)),
      h('td', null, h('span', { class: 'pill pill-corr' }, t(c.mode === 'api' ? 'fd.c_api' : 'fd.c_manuel'))),
      h('td', { class: 'nowrap' }, c.demandeur, h('div', { class: 'faible petit' }, relatif(c.cree))),
      h('td', { class: 'nowrap' }, c.expire ? libDelai(c.expire) : c.applique_le ? h('span', { class: 'faible' }, fmtDateHeure(c.applique_le)) : '—')]);
  });
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-corr' }, h('caption', { class: 'sr-only' }, t('nav.corrections')),
    h('thead', null, h('tr', null, [['#', 'num'], [t('col.etat')], [t('col.regle')], [t('col.objet')], [t('co.avant_apres')], [t('co.mode')], [t('co.demandeur')], [t('co.echeance')]].map(([c, cl]) => h('th', { scope: 'col', class: cl || null }, c)))),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '8' }, etat ? t('co.aucune_etat') : t('co.aucune'))))));
  const page = h('div', { class: 'page' }, entete(t('nav.corrections'), t('co.sous', { n: nf((n.proposee || 0) + (n.validee || 0)) })),
    h('div', { class: 'note note-bandeau' }, ic('sceau'), h('span', null, h('b', null, t('co.principe')), ' ', t('co.principe_suite'))),
    h('section', { class: 'card' }, h('div', { class: 'card-body barre-segs' }, segs), h('div', { class: 'card-body flush' }, table)));
  return { node: page };
}
function libDelai(exp) {
  const reste = exp * 1000 - Date.now();
  const cls = reste <= 0 ? 'danger-txt' : reste < 2 * 3600000 ? 'warn-txt' : null;
  return h('span', { class: cls, title: fmtDateHeure(exp) }, reste <= 0 ? t('co.expiree') : t('co.expire_dans', { d: relatif(exp) }));
}
async function ecranCorrection(params, signal) {
  const id = Number(params.get('id'));
  const [c, reg] = await Promise.all([api('/api/v1/corrections/' + id, { signal }), reglagesLus(), types(), catalogue()]);
  const a = c.apercu || {};
  const titre = t('co.numero', { n: c.id });
  const ph = h('div', { class: 'ph ph-pile' }, h('a', { class: 'retour', href: '#/corrections' }, ic('chev-l'), t('co.retour')),
    h('div', { class: 'fiche-titre' }, h('h1', null, titre), pastilleCorr(c.etat), a.regle ? pastilleGravite(a.regle.gravite) : null),
    h('div', { class: 'fiche-sous' }, h('b', null, titreRegle(c.regle_id, a.regle && a.regle.titre)), ' · ', ic('cube'), ' ', c.objet_id ? h('a', { href: ancre('object', { id: c.objet_id }) }, c.objet_nom) : c.objet_nom,
      ' · ', ic('target'), ' ', c.cible || '—', ' · ', mono(c.regle_id)));

  // ---- l'aperçu : avant → après en grand
  const avApr = h('div', { class: 'avant-apres' },
    h('div', { class: 'aa-bloc aa-avant' }, h('div', { class: 'aa-lib' }, t('co.avant')), h('div', { class: 'aa-v' }, valeurBrute(a.avant)),
      h('div', { class: 'aa-source' }, a.lu_en_direct ? h('span', { class: 'pill pill-ok' }, ic('eye'), t('co.lu_direct')) : h('span', { class: 'pill' }, ic('history'), t('co.lu_audit')))),
    h('div', { class: 'aa-fleche', 'aria-hidden': 'true' }, ic('fleche')),
    h('div', { class: 'aa-bloc aa-apres' }, h('div', { class: 'aa-lib' }, t('co.apres')), h('div', { class: 'aa-v' }, valeurBrute(a.apres)),
      h('div', { class: 'aa-source faible' }, t('co.attendu_regle', { a: libAttendu(a.attendu) }))));
  const params_ = Object.entries(a.parametres || {});
  const details = h('dl', { class: 'champs champs-apercu' },
    h('dt', null, t('co.mode')), h('dd', null, h('span', { class: 'pill pill-corr' }, ic('correction'), t(a.mode === 'api' ? 'fd.c_api' : 'fd.c_manuel')), h('div', { class: 'aide' }, t(a.mode === 'api' ? 'fd.corr_api' : 'fd.corr_manuel'))),
    a.action ? [h('dt', null, t('co.action')), h('dd', null, mono(a.action))] : null,
    params_.length ? [h('dt', null, t('co.parametres')), h('dd', null, h('table', { class: 'tbl tbl-params' }, h('tbody', null, params_.map(([k, v]) => h('tr', null, h('th', { scope: 'row', class: 'mono' }, k), h('td', null, valeurBrute(v)))))))] : null,
    h('dt', null, t('co.redemarrage')), h('dd', null, a.redemarrage ? h('b', { class: 'danger-txt' }, ic('power'), ' ', t('co.redemarrage_oui')) : t('co.redemarrage_non')),
    h('dt', null, t('co.objet')), h('dd', null, c.objet_nom, ' ', h('span', { class: 'faible' }, '· ', libObjet(a.objet && a.objet.type), ' · ', mono(c.objet_ref))),
    a.cible && a.cible.identite ? [h('dt', null, t('co.equipement')), h('dd', null, equipementVise(a.cible))] : null,
    h('dt', null, t('co.catalogue')), h('dd', null, mono(a.catalogue || '—')),
    h('dt', null, t('co.sceau')), h('dd', null, h('span', { class: 'sceau-ligne' }, ic('sceau'), mono(String(c.sceau).slice(0, 16) + '…', 'sceau'), h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => copier(c.sceau) }, ic('copy'), t('commun.copier'))),
      h('div', { class: 'aide' }, t('co.sceau_aide'))));
  const impact = a.impact ? h('div', { class: 'note note-warn note-impact' }, ic('alert'), h('div', null, h('div', { class: 'impact-lib' }, t('co.impact')), h('b', null, txt(a.impact)))) : h('div', { class: 'note' }, ic('info'), h('span', null, t('co.impact_absent')));
  const etapes = a.etapes ? carte(t('co.etapes'), 'audit', h('p', { class: 'etapes-txt' }, txt(a.etapes))) : null;
  const cmds = (a.commandes || []).length ? carte(t('co.commandes'), 'terminal', [h('p', { class: 'aide' }, t(a.mode === 'api' ? 'co.commandes_api' : 'co.commandes_manuel')), a.commandes.map(x => blocCode(x.langage, x.texte))]) : null;
  const apercu = h('section', { class: 'card carte-apercu' },
    h('div', { class: 'card-head' }, ic('eye'), h('h2', { class: 'card-title' }, t('co.apercu')), h('span', { class: 'faible petit' }, t('co.apercu_fige', { d: fmtDateHeure(c.cree) }))),
    h('div', { class: 'card-body form-pile' }, avApr, impact, details));

  // ---- validation : frise et gestes
  const quatre = !!(reg && reg.quatre_yeux);
  const moi = K.moi && K.moi.utilisateur;
  const frise = h('ol', { class: 'cycle' },
    etapeCycle(t('co.c_proposee'), true, c.demandeur ? t('co.par_le', { u: c.demandeur, d: fmtDateHeure(c.cree) }) : null),
    etapeCycle(c.etat === 'refusee' ? t('co.c_refusee') : t('co.c_validee'), !!c.valide_le, c.valide_le ? t('co.par_le', { u: c.valideur || '—', d: fmtDateHeure(c.valide_le) }) : null, c.etat === 'refusee' ? 'ko' : ''),
    etapeCycle(c.mode === 'api' ? t('co.c_appliquee') : t('co.c_faite'), ['appliquee', 'echec'].includes(c.etat), c.applique_le ? t('co.par_le', { u: c.applique_par || '—', d: fmtDateHeure(c.applique_le) }) : null, c.etat === 'echec' ? 'ko' : ''),
    etapeCycle(t('co.c_verifiee'), !!c.verification, c.verification ? t('co.verif_' + c.verification) : null, c.verification && c.verification !== 'conforme' ? 'ko' : ''));
  const gestes = h('div', { class: 'actions-pile' });
  const note = h('div');
  if (c.expire && ['proposee', 'validee'].includes(c.etat)) note.append(h('div', { class: 'note' + (c.expire * 1000 - Date.now() < 2 * 3600000 ? ' note-warn' : '') }, ic('clock'), h('span', null, t(c.etat === 'proposee' ? 'co.valable_prop' : 'co.valable_val', { d: fmtDateHeure(c.expire) }), ' (', libDelai(c.expire), ')')));
  if (c.etat === 'proposee') {
    if (estAdmin()) {
      const bloque = quatre && moi === c.demandeur;
      gestes.append(bouton(t('co.valider'), { ico: 'sceau', cls: 'btn-primary', disabled: bloque, onclick: () => dialogueValider(c) }));
      if (bloque) note.append(h('div', { class: 'note note-warn' }, ic('user'), h('b', null, t('co.quatre_yeux_bloque'))));
      else if (quatre) note.append(h('div', { class: 'note' }, ic('user'), h('span', null, t('co.quatre_yeux_actif'))));
      gestes.append(bouton(t('co.refuser'), { ico: 'ban', cls: 'btn-danger', onclick: () => dialogueRefuser(c) }));
    } else note.append(h('div', { class: 'note' }, ic('info'), h('span', null, t('co.attente_admin'))));
  }
  if (c.etat === 'validee' && estAdmin()) {
    if (c.mode === 'api') gestes.append(bouton(t('co.appliquer'), { ico: 'play', cls: 'btn-primary', onclick: () => dialogueAppliquer(c) }));
    else {
      note.append(h('div', { class: 'note' }, ic('terminal'), h('span', null, h('b', null, t('co.manuel_a_faire')), ' ', t('co.manuel_a_faire_suite'))));
      gestes.append(bouton(t('co.verifier'), { ico: 'refresh', cls: 'btn-primary', onclick: ev => verifierCorrection(ev.currentTarget, c) }));
    }
    gestes.append(bouton(t('co.refuser'), { ico: 'ban', cls: 'btn-danger', onclick: () => dialogueRefuser(c) }));
  }
  if (['proposee', 'validee'].includes(c.etat) && (estAdmin() || (estOperateur() && moi === c.demandeur))) gestes.append(bouton(t('co.annuler'), { ico: 'x', cls: 'btn-ghost', onclick: () => annulerCorrection(c) }));
  if (c.etat === 'appliquee' && estAdmin()) gestes.append(bouton(t('co.reverifier'), { ico: 'refresh', onclick: ev => verifierCorrection(ev.currentTarget, c) }));
  if (c.etat === 'en_cours') note.append(h('div', { class: 'note' }, h('span', { class: 'roue' }), h('span', null, t('co.en_cours_texte'))));
  if (c.etat === 'echec') note.append(h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('div', null, h('b', null, libErreur(c.erreur_cle)), c.erreur ? h('div', { class: 'petit' }, c.erreur) : null,
    c.erreur_cle === 'correction.etat_change' ? h('div', { class: 'petit' }, h('b', null, t('co.rien_applique'))) : null)));
  if (c.etat === 'appliquee') note.append(h('div', { class: 'resultat ' + (c.verification === 'conforme' ? 'ok' : 'attention') }, ic(c.verification === 'conforme' ? 'check' : 'alert'),
    h('div', null, h('b', null, t('co.verif_' + (c.verification || 'inconnu'))), c.message ? h('div', { class: 'petit' }, t('co.retour_eq', { m: txt(c.message) })) : null)));
  if (c.etat === 'refusee') note.append(h('div', { class: 'resultat ko' }, ic('ban'), h('div', null, h('b', null, t('co.refusee_par', { u: c.valideur || '—' })), c.message ? h('div', { class: 'petit' }, t('co.motif_lib', { m: txt(c.message) })) : null)));
  if (c.etat === 'annulee') note.append(h('div', { class: 'resultat attention' }, ic('x'), h('b', null, t('co.annulee_texte'))));
  if (['echec', 'refusee', 'annulee'].includes(c.etat)) gestes.append(h('a', { class: 'btn', href: ancre('findings', { cible: c.cible_id, regle: c.regle_id }) }, ic('finding'), t('co.voir_constat')));
  const validation = h('section', { class: 'card carte-validation' }, h('div', { class: 'card-head' }, ic('sceau'), h('h2', { class: 'card-title' }, t('co.validation'))),
    h('div', { class: 'card-body form-pile' }, frise, note, gestes.childNodes.length ? gestes : null, h('p', { class: 'aide' }, t('co.garde_fous'))));
  const page = h('div', { class: 'page' }, ph, h('div', { class: 'grille grille-corr' }, h('div', { class: 'pile' }, apercu, etapes, cmds), h('div', { class: 'pile' }, validation)));
  return { node: page, titre };
}
function etapeCycle(lib, fait, detail, cls = '') {
  return h('li', { class: 'cy' + (fait ? ' fait' : '') + (cls ? ' ' + cls : '') }, h('span', { class: 'cy-n', 'aria-hidden': 'true' }, fait ? ic(cls === 'ko' ? 'x' : 'check') : null),
    h('span', { class: 'cy-txt' }, h('b', null, lib), h('span', { class: 'faible petit' }, detail || t('co.c_attente'))));
}
/* rappel de l'aperçu dans les fenêtres de validation / application */
function rappelApercu(c) {
  const a = c.apercu || {};
  return h('div', { class: 'rappel' },
    h('div', { class: 'svc-choisi' }, a.regle ? pastilleGravite(a.regle.gravite) : null, h('b', null, titreRegle(c.regle_id, a.regle && a.regle.titre))),
    h('div', { class: 'avant-apres avant-apres-mini' },
      h('div', { class: 'aa-bloc' }, h('div', { class: 'aa-lib' }, t('co.avant')), h('div', { class: 'aa-v' }, valeurBrute(a.avant))),
      h('div', { class: 'aa-fleche', 'aria-hidden': 'true' }, ic('fleche')),
      h('div', { class: 'aa-bloc aa-apres' }, h('div', { class: 'aa-lib' }, t('co.apres')), h('div', { class: 'aa-v' }, valeurBrute(a.apres)))),
    a.impact ? h('div', { class: 'note note-warn' }, ic('alert'), h('b', null, txt(a.impact))) : null,
    a.redemarrage ? h('div', { class: 'note note-danger' }, ic('power'), h('b', null, t('co.redemarrage_oui'))) : null);
}
function champConfirmation(nom, bt, libelle = 'co.retaper') {
  const i = entree({ class: 'input mono', autocomplete: 'off' });
  const etat = h('span', { class: 'aide' });
  const maj = () => { const ok = i.value.trim() === nom; bt.disabled = !ok; etat.textContent = ok ? t('co.conf_ok') : ''; i.setAttribute('aria-invalid', String(!!i.value && !ok)); };
  i.addEventListener('input', maj); maj();
  return { el: h('div', { class: 'champ' }, h('label', { for: (i.id = 'conf-' + Math.random().toString(36).slice(2, 8)) }, t(libelle), ' ', h('b', { class: 'mono a-retaper' }, nom)), i, etat), input: i };
}
function dialogueValider(c) {
  const dl = fenetre(t('co.valider_titre', { n: c.id }), { large: true });
  const err = erreurForm();
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('sceau'), t('co.valider'));
  const conf = champConfirmation(c.objet_nom, bt);
  // envoi du journal vers un autre serveur : l'adresse se retape aussi
  const dest = String((c.parametres || {}).destination || ''), conf2 = dest ? champConfirmation(dest, bt, 'co.retaper_destination') : null;
  const juste = () => conf.input.value.trim() === c.objet_nom && (!conf2 || conf2.input.value.trim() === dest);
  if (conf2) [conf, conf2].forEach(x => x.input.addEventListener('input', () => { bt.disabled = !juste(); }));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, h('b', null, t('co.valider_texte', { o: c.objet_nom }))), rappelApercu(c), conf.el, conf2 && conf2.el,
    h('p', { class: 'aide' }, t('co.valider_aide')), err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (!juste()) return;
    envoyer(bt, err, async () => {
      await avecReauthKf(re => api(`/api/v1/corrections/${c.id}/approve`, { method: 'POST', body: Object.assign({ sceau: c.sceau, confirmation: conf.input.value.trim() }, dest ? { destination: dest } : {}, re ? { reauth: re } : {}) }));
      toast(t('co.validee_ok', { n: c.id }));
      dl.fermer(); rafraichirCompteurs(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => conf.input.focus(), 30);
}
function dialogueAppliquer(c) {
  const dl = fenetre(t('co.appliquer_titre', { n: c.id }), { large: true });
  const err = erreurForm();
  const bt = h('button', { class: 'btn btn-danger-plein', type: 'submit' }, ic('play'), t('co.appliquer_maintenant'));
  const conf = champConfirmation(c.objet_nom, bt);
  const zone = h('div', { class: 'form-pile' });
  const form = h('form', { class: 'form-pile', novalidate: true }, h('div', { class: 'note note-danger' }, ic('alert'), h('b', null, t('co.appliquer_texte', { o: c.objet_nom, c: c.cible || '' }))),
    rappelApercu(c), h('p', { class: 'aide' }, t('co.appliquer_aide')), conf.el, err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (conf.input.value.trim() !== c.objet_nom) return;
    envoyer(bt, err, async () => {
      put(zone, h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('co.application_en_cours')));
      form.hidden = true; zone.hidden = false;
      let r;
      try { r = await avecReauthKf(re => api(`/api/v1/corrections/${c.id}/apply`, { method: 'POST', body: re ? { reauth: re } : {} })); }
      catch (e) { form.hidden = false; zone.hidden = true; throw e; }
      const ok = r.etat === 'appliquee';
      put(zone, h('div', { class: 'resultat ' + (ok && r.verification === 'conforme' ? 'ok' : ok ? 'attention' : 'ko') }, ic(ok ? 'check' : 'alert'),
        h('div', null, h('b', null, ok ? t('co.appliquee_ok', { v: t('co.verif_' + (r.verification || 'inconnu')) }) : libErreur(r.erreur_cle)), r.erreur ? h('div', { class: 'petit' }, r.erreur) : null,
          !ok && r.erreur_cle === 'correction.etat_change' ? h('div', { class: 'petit' }, h('b', null, t('co.rien_applique'))) : null)),
        h('div', { class: 'btn-ligne' }, bouton(t('commun.fermer'), { cls: 'btn-primary', onclick: () => { dl.fermer(); rafraichirCompteurs(); router(); } })));
    });
  });
  zone.hidden = true;
  put(dl.el, h('div', { class: 'form-pile dlg-pad-large' }, form, zone));
  setTimeout(() => conf.input.focus(), 30);
}
function dialogueRefuser(c) {
  const dl = fenetre(t('co.refuser_titre', { n: c.id }));
  const err = erreurForm();
  const ta = h('textarea', { class: 'input', rows: 3, maxLength: 500 });
  const bt = h('button', { class: 'btn btn-danger-plein', type: 'submit' }, ic('ban'), t('co.refuser'));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, t('co.refuser_texte', { o: c.objet_nom, r: titreRegle(c.regle_id) })),
    champ(t('co.motif'), ta, t('co.motif_aide')), err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (ta.value.trim().length < 3) { err.textContent = t('co.err_motif'); ta.focus(); return; }
    envoyer(bt, err, async () => {
      await api(`/api/v1/corrections/${c.id}/reject`, { method: 'POST', body: { motif: ta.value.trim() } });
      toast(t('co.refusee_ok', { n: c.id })); dl.fermer(); rafraichirCompteurs(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => ta.focus(), 30);
}
async function annulerCorrection(c) {
  if (!await confirmer(t('co.annuler_titre', { n: c.id }), t('co.annuler_texte', { o: c.objet_nom, r: titreRegle(c.regle_id) }), t('co.annuler'))) return;
  try { await api(`/api/v1/corrections/${c.id}/cancel`, { method: 'POST', body: {} }); toast(t('co.annulee_ok', { n: c.id })); rafraichirCompteurs(); router(); }
  catch (e) { toast(e.message, true); }
}
async function verifierCorrection(btn, c) {
  btn.disabled = true;
  toast(t('co.verif_lancee', { c: c.cible || '' }));
  try {
    const r = await api(`/api/v1/corrections/${c.id}/verify`, { method: 'POST', body: {} });
    toast(t('co.verif_resultat', { v: t('co.verif_' + (r.verification || 'inconnu')) }), r.verification !== 'conforme');
    rafraichirCompteurs(); router();
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}

/* ================================================================== 5. Exceptions (#/exceptions?vue=) */
async function ecranExceptions(params, signal) {
  const vue = ['vigueur', 'expirees', 'retirees', 'toutes'].includes(params.get('vue')) ? params.get('vue') : 'vigueur';
  const [liste] = await Promise.all([api('/api/v1/exceptions', { signal }), catalogue()]);
  const now = Date.now() / 1000;
  const classe = e => (!e.actif ? 'retirees' : e.en_vigueur ? 'vigueur' : 'expirees');
  const n = { vigueur: 0, expirees: 0, retirees: 0, toutes: liste.length };
  for (const e of liste) n[classe(e)]++;
  const vues = liste.filter(e => vue === 'toutes' || classe(e) === vue);
  const pastilleEx = e => { const c = classe(e); return h('span', { class: 'pill ' + (c === 'vigueur' ? 'pill-exc' : c === 'expirees' ? 'pill-warn' : '') }, ic(c === 'vigueur' ? 's-exception' : c === 'expirees' ? 'clock' : 'x'), t('ex.e_' + c)); };
  const lignes = vues.map(e => {
    const g = regleParId(e.regle_id);
    const bientot = e.en_vigueur && e.expire && e.expire - now < 30 * 86400;
    return h('tr', { class: bientot ? 'muet' : null },
      h('td', null, pastilleEx(e)),
      h('td', { class: 'td-regle' }, h('a', { href: ancre('findings', { regle: e.regle_id }) }, titreRegle(e.regle_id)), h('div', { class: 'faible petit mono' }, e.regle_id), g ? h('div', { class: 'td-grav' }, pastilleGravite(g.gravite)) : null),
      h('td', { class: 'td-portee' }, porteeCellule(e)),
      h('td', { class: 'td-justif' }, e.justification),
      h('td', { class: 'nowrap' }, e.auteur, h('div', { class: 'faible petit' }, fmtDate(e.cree))),
      h('td', { class: 'nowrap' }, libEcheance(e.expire)),
      h('td', { class: 'td-actions' }, estAdmin() && e.actif ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('ex.retirer'), 'aria-label': t('ex.retirer_de', { r: titreRegle(e.regle_id) }), onclick: () => retirerException(e) }, ic('trash')) : null));
  });
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-exc' }, h('caption', { class: 'sr-only' }, t('nav.exceptions')),
    h('thead', null, h('tr', null, [t('col.etat'), t('col.regle'), t('ex.portee'), t('ex.justification'), t('ex.auteur'), t('ex.echeance')].map(c => h('th', { scope: 'col' }, c)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '7' }, t('ex.aucune'))))));
  const segs = segments(['vigueur', 'expirees', 'retirees', 'toutes'].map(v => [v, t('ex.v_' + v), n[v]]), vue, v => ancre('exceptions', { vue: v === 'vigueur' ? '' : v }));
  return { node: h('div', { class: 'page' }, entete(t('nav.exceptions'), t('ex.sous', { n: nf(n.vigueur) })),
    h('div', { class: 'note note-bandeau' }, ic('exception'), h('span', null, t('ex.principe'))),
    h('section', { class: 'card' }, h('div', { class: 'card-body barre-segs' }, segs), h('div', { class: 'card-body flush' }, table))) };
}
async function retirerException(e) {
  const texte = t('ex.retirer_texte', { r: titreRegle(e.regle_id), p: libPortee(e) });
  if (!await confirmer(t('ex.retirer_titre'), texte, t('ex.retirer'))) return;
  try { await api('/api/v1/exceptions/' + e.id, { method: 'DELETE' }); toast(t('ex.retiree')); router(); }
  catch (x) { toast(x.message, true); }
}

/* ================================================================== 6. Cibles (#/targets) */
async function ecranCibles(params, signal) {
  const [cibles, ty, profils] = await Promise.all([api('/api/v1/targets', { signal }), types(), api('/api/v1/profiles', { signal })]);
  majCompteurs(null, cibles);
  const nomProfil = id => { const p = profils.find(x => x.id === id) || profils.find(x => x.defaut); return p ? p.nom : '—'; };
  const actions = [];
  if (estOperateur()) actions.push(bouton(t('cible.auditer_tout'), { ico: 'play', onclick: ev => auditerTout(ev.currentTarget) }));
  if (estAdmin()) actions.push(bouton(t('cible.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => assistantCible(ty, profils) }));
  const lignes = cibles.map(c => h('tr', { class: c.actif ? null : 'inactive' },
    h('td', null, pastilleCible(c), c.actif ? null : h('div', { class: 'faible petit' }, t('commun.inactif'))),
    h('td', { class: 'td-nom' }, icPlateforme(c.plateforme), ' ', h('b', null, c.nom), h('div', { class: 'faible petit' }, libPlateType(c)),
      c.type === 'import' ? null : h('div', { class: 'petit nowrap mono' }, c.hote + (c.port ? ':' + c.port : ''))),
    h('td', null, pastilleIdentite(c), c.type !== 'import' ? h('div', { class: 'faible petit' }, c.identifiants ? t('cible.ident_oui') : h('span', { class: 'warn-txt' }, t('cible.ident_non'))) : null),
    h('td', null, nomProfil(c.profil_id)),
    h('td', { class: 'td-score' }, barreScore(c.score)),
    h('td', { class: 'num' }, c.nb_objets ? h('a', { href: ancre('objects', { cible: c.id }) }, nf(c.nb_objets)) : '0'),
    h('td', null, h('span', { class: 'nowrap' }, c.derniere_collecte ? relatif(c.derniere_collecte) : '—'),
      c.etat === 'erreur' ? h('div', { class: 'danger-txt petit erreur-cible', title: c.erreur || '' }, libErreur(c.erreur_cle)) : null),
    h('td', { class: 'td-actions' }, actionsCible(c, ty, profils))));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-cibles' }, h('caption', { class: 'sr-only' }, t('nav.cibles')),
    h('thead', null, h('tr', null, [t('col.etat'), t('col.cible_adresse'), t('col.identite'), t('col.profil'), t('col.score')].map(x => h('th', { scope: 'col' }, x)), h('th', { scope: 'col', class: 'num' }, t('col.objets')), h('th', { scope: 'col' }, t('col.dernier_audit')), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes)));
  const corps = cibles.length ? table : videGrand('target', t('cible.vide_titre'), t('cible.vide_texte'),
    estAdmin() ? bouton(t('cible.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => assistantCible(ty, profils) }) : null);
  const ko = cibles.filter(c => c.etat === 'erreur').length;
  const page = h('div', { class: 'page' }, entete(t('nav.cibles'), t('cible.sous', { n: nf(cibles.length), k: nf(ko) }), actions), h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, corps)));
  return { node: page, monte: () => { if (params.get('ajout') === '1' && estAdmin()) { remplacerAncre('#/targets'); assistantCible(ty, profils); } } };
}
function pastilleIdentite(c) {
  if (c.type === 'import') return h('span', { class: 'pill' }, ic('file'), t('cible.id_fichier'));
  if (c.cle_hote) return h('span', { class: 'pill pill-ok', title: c.cle_hote }, ic('key'), t('cible.id_ssh'));
  if (c.verification === 'autorite') return h('span', { class: 'pill pill-ok' }, ic('lock'), t('cible.id_autorite'));
  if (c.empreinte) return h('span', { class: 'pill pill-ok', title: groupes2(c.empreinte) }, ic('lock'), t('cible.id_epingle'));
  return h('span', { class: 'pill pill-warn' }, ic('alert'), t('cible.id_aucune'));
}
function actionsCible(c, ty, profils) {
  const z = h('div', { class: 'actions-ligne' });
  if (estOperateur() && c.type !== 'import') z.appendChild(h('button', { type: 'button', class: 'btn btn-sm', title: t('cible.auditer'), 'aria-label': t('cible.auditer_de', { c: c.nom }), onclick: ev => auditerCible(ev.currentTarget, c) }, ic('play')));
  if (estOperateur() && c.type === 'import') z.appendChild(h('button', { type: 'button', class: 'btn btn-sm', title: t('cible.importer'), 'aria-label': t('cible.importer_de', { c: c.nom }), onclick: () => dialogueImport(c, ty) }, ic('upload')));
  z.appendChild(h('a', { class: 'btn btn-sm btn-ghost', href: ancre('findings', { cible: c.id, statut: 'ecart' }), title: t('cible.voir_ecarts'), 'aria-label': t('cible.voir_ecarts_de', { c: c.nom }) }, ic('finding')));
  if (estAdmin()) {
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('commun.modifier'), 'aria-label': t('cible.modifier_de', { c: c.nom }), onclick: () => dialogueModifierCible(c, ty, profils) }, ic('edit')));
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('cible.supprimer_de', { c: c.nom }), onclick: () => supprimerCible(c) }, ic('trash')));
  }
  return z;
}
async function supprimerCible(c) {
  const texte = t('cible.suppr_texte', { c: c.nom, n: nf(c.nb_objets) });
  if (!await confirmer(t('cible.suppr_titre', { c: c.nom }), texte, t('commun.supprimer'))) return;
  try { await api('/api/v1/targets/' + c.id, { method: 'DELETE' }); toast(t('cible.supprimee', { c: c.nom })); rafraichirCompteurs(); router(); }
  catch (e) { toast(e.message, true); }
}
/* import d'un fichier de collecte : 1. télécharger le script, 2. l'exécuter sur le système, 3. envoyer le fichier */
function dialogueImport(c, ty) {
  const dl = fenetre(t('imp.titre', { c: c.nom }), { large: true });
  const err = erreurForm();
  const analyseurs = ty.analyseurs.filter(a => !a.plateformes.length || a.plateformes.includes(c.plateforme));
  // seuls les formats qui couvrent la plateforme de la cible (le serveur refuse les autres : import.format_plateforme)
  const sFormat = choix(analyseurs.map(a => [a.id, aCle('ana.' + a.id) ? t('ana.' + a.id) : a.libelle]), analyseurs.some(a => a.id === 'konfora') ? 'konfora' : (analyseurs[0] || {}).id);
  const aucunFormat = !analyseurs.length;
  const fichier = h('input', { type: 'file', class: 'input input-fichier', accept: '.json,.txt,.cfg,.conf' });
  // empreinte SHA-256 de chaque script, à comparer avant de le lancer en administrateur
  const scripts = ty.collecteurs.length ? [h('ul', { class: 'scripts' }, ty.collecteurs.map(s_ => h('li', null, ic('terminal'),
    h('span', { class: 'sc-txt' }, h('span', { class: 'mono' }, s_.nom), s_.sha256 ? h('code', { class: 'mono sc-sha', title: 'SHA-256' }, 'SHA-256 ', s_.sha256) : null),
    h('span', { class: 'faible petit' }, octets(s_.taille)),
    bouton(t('commun.telecharger'), { ico: 'download', cls: 'btn-sm', onclick: ev => telecharger(ev.currentTarget, '/api/v1/collectors/' + encodeURIComponent(s_.nom), s_.nom) })))),
    h('p', { class: 'aide' }, t('imp.comparer_sha'))] : vide(t('imp.aucun_script'), 'info');
  const bt = h('button', { class: 'btn btn-primary', type: 'submit', disabled: aucunFormat || null }, ic('upload'), t('imp.envoyer'));
  if (aucunFormat) err.textContent = t('imp.aucun_format', { p: libPlateforme(c.plateforme) });
  const zone = h('div');
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('ol', { class: 'etapes-import' },
      h('li', null, h('b', null, t('imp.e1')), h('p', { class: 'aide' }, t('imp.e1_aide')), scripts),
      h('li', null, h('b', null, t('imp.e2')), h('p', { class: 'aide' }, t('imp.e2_aide'))),
      h('li', null, h('b', null, t('imp.e3')), h('div', { class: 'form-2' }, champ(t('imp.format'), sFormat, t('imp.format_aide')), champ(t('imp.fichier'), fichier, t('imp.fichier_aide'))))),
    h('div', { class: 'note' }, ic('lock'), h('span', null, t('imp.note'))),
    err, zone, h('div', { class: 'btn-ligne' }, bouton(t('commun.fermer'), { cls: 'btn-ghost', onclick: () => { dl.fermer(); router(); } }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const f = fichier.files[0];
    if (!f) { err.textContent = t('imp.err_fichier'); return; }
    if (f.size > 8 * 1024 * 1024) { err.textContent = t('imp.err_taille'); return; }
    envoyer(bt, err, async () => {
      const nomF = f.name.replace(/[^\x20-\x7e]/g, '_').slice(0, 120);
      const r = await api(`/api/v1/imports/${c.id}?format=${encodeURIComponent(sFormat.value)}`, { method: 'POST', corpsBrut: await f.arrayBuffer(), headers: { 'X-Nom-Fichier': nomF } });
      const ok = r.audit && r.audit.etat === 'ok';
      put(zone, h('div', { class: 'resultat ' + (ok ? 'ok' : 'attention') }, ic(ok ? 'check' : 'alert'),
        h('span', null, h('b', null, t('imp.ok', { n: nf(r.import.objets), k: nf(r.import.nouveaux) })), ' ', ok ? t('imp.score', { s: pct(r.audit.score) }) : libErreur(r.audit && r.audit.cle))));
      rafraichirCompteurs();
    });
  });
  put(dl.el, form);
}
/* relevé puis approbation de l'identité présentée (certificat TLS ou clé d'hôte SSH) : aucun identifiant envoyé */
function blocApprobation(lire) {
  const zone = h('div', { class: 'approbation' });
  const etat = { identite: null };
  const caseOk = caseACocher('', false);
  const bt = bouton(t('cible.relever'), { ico: 'search', cls: 'btn-primary' });
  const res = h('div', { class: 'releve-res', 'aria-live': 'polite' });
  bt.addEventListener('click', async () => {
    etat.identite = null; caseOk.input.checked = false;
    put(res, chargement());
    bt.disabled = true;
    try {
      const f = await lire();
      etat.identite = f;
      const ssh = f.transport === 'ssh';
      put(caseOk.el.lastChild, t(ssh ? 'cible.approuver_ssh' : 'cible.approuver_tls'));
      // TLS : coupure de ligne seulement entre deux octets
      const empreinte = ssh ? f.empreinte : groupes2(f.empreinte).split(':').flatMap((g, i) => (i ? [':', h('wbr'), g] : [g]));
      const lignes = ssh ? [[t('cible.cle_type'), f.type || '—'], [t('cible.cle_bits'), f.bits ? nf(f.bits) : '—']]
        : [[t('cible.sujet'), f.sujet || '—'], [t('cible.noms'), (f.noms || []).join(', ') || '—'], [t('cible.emetteur'), (f.emetteur || '—') + (f.auto_signe ? ' — ' + t('cible.auto_signe') : '')],
          [t('cible.validite'), t('cible.du_au', { d1: fmtDate(f.debut), d2: fmtDate(f.fin) })], [t('cible.version_tls'), f.version_tls || '—']];
      put(res, h('div', { class: 'releve-carte' },
        h('div', { class: 'releve-emp' }, h('span', { class: 'lbl' }, t(ssh ? 'cible.empreinte_ssh' : 'cible.empreinte_tls')), h('code', { class: 'empreinte-grande' }, empreinte),
          h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => copier(ssh ? f.empreinte : groupes2(f.empreinte)) }, ic('copy'), t('commun.copier'))),
        h('dl', { class: 'champs' }, lignes.map(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
        h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('cible.approuver_avert')), ' ', t(ssh ? 'cible.approuver_avert_ssh' : 'cible.approuver_avert_tls'))),
        caseOk.el));
    } catch (e) { put(res, h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('span', null, e.message))); }
    finally { bt.disabled = false; }
  });
  ajouter(zone, h('div', { class: 'btn-ligne btn-ligne-g' }, bt, h('span', { class: 'aide' }, t('cible.relever_aide'))), res);
  return {
    el: zone,
    approuvee: () => (etat.identite && caseOk.input.checked ? etat.identite : null),
    relevee: () => !!etat.identite,
    reinitialiser: () => { etat.identite = null; put(res); },
  };
}
/* identifiants selon le type : jeton (Proxmox) ou utilisateur + mot de passe ; clé privée SSH pour les cibles SSH */
function champsIdentifiants(typ, existe) {
  const z = { el: h('div', { class: 'form-pile' }), lire: () => null, complet: () => true };
  const garde = existe ? t('cible.ident_garde') : null;
  const u = entree({ autocomplete: 'off', class: 'input' }), mdp = entree({ type: 'password', autocomplete: 'new-password' });
  if (typ.transport === 'ssh') {
    const cle = h('textarea', { class: 'input mono', rows: 4, spellcheck: false }), phrase = entree({ type: 'password', autocomplete: 'new-password' });
    ajouter(z.el, h('div', { class: 'form-2' }, champ(t('cible.utilisateur'), u, t('cible.utilisateur_ssh_aide')), champ(t('cible.mdp'), mdp, garde || t('cible.mdp_ssh_aide'))),
      champ(t('cible.cle_privee'), cle, garde || t('cible.cle_privee_aide')), champ(t('cible.phrase'), phrase, t('cible.phrase_aide')));
    z.lire = () => (u.value.trim() || mdp.value || cle.value.trim() ? Object.assign({ utilisateur: u.value.trim() }, mdp.value ? { mot_de_passe: mdp.value } : {}, cle.value.trim() ? { cle_privee: cle.value.trim() + '\n' } : {}, phrase.value ? { phrase: phrase.value } : {}) : null);
    z.complet = () => !!(u.value.trim() && (mdp.value || cle.value.trim()));
    return z;
  }
  if (typ.id === 'proxmox') {
    const mode = choix([['jeton', t('cible.m_jeton')], ['mdp', t('cible.m_mdp')]], 'jeton');
    const jid = entree({ class: 'input mono' }), jet = entree({ type: 'password', autocomplete: 'new-password', class: 'input mono' });
    const zJ = h('div', { class: 'form-2' }, champ(t('cible.jeton_id'), jid, t('cible.jeton_id_aide')), champ(t('cible.jeton'), jet, garde || t('cible.jeton_aide')));
    const zM = h('div', { class: 'form-2', hidden: true }, champ(t('cible.utilisateur'), u, t('cible.utilisateur_aide_proxmox')), champ(t('cible.mdp'), mdp, garde || t('cible.mdp_aide')));
    mode.addEventListener('change', () => { zJ.hidden = mode.value !== 'jeton'; zM.hidden = mode.value === 'jeton'; });
    ajouter(z.el, champ(t('cible.m_auth'), mode), zJ, zM);
    z.lire = () => (mode.value === 'jeton' ? (jid.value.trim() || jet.value ? { jeton_id: jid.value.trim(), jeton: jet.value } : null) : (u.value.trim() || mdp.value ? { utilisateur: u.value.trim(), mot_de_passe: mdp.value } : null));
    z.complet = () => (mode.value === 'jeton' ? !!(jid.value.trim() && jet.value) : !!(u.value.trim() && mdp.value));
    return z;
  }
  ajouter(z.el, h('div', { class: 'form-2' }, champ(t('cible.utilisateur'), u, aCle('cible.utilisateur_aide_' + typ.id) ? t('cible.utilisateur_aide_' + typ.id) : t('cible.utilisateur_aide')), champ(t('cible.mdp'), mdp, garde || t('cible.mdp_aide'))));
  z.lire = () => (u.value.trim() || mdp.value ? { utilisateur: u.value.trim(), mot_de_passe: mdp.value } : null);
  z.complet = () => !!(u.value.trim() && mdp.value);
  return z;
}
function choixProfil(profils, valeur) {
  return choix([['', t('cible.profil_defaut', { p: (profils.find(p => p.defaut) || {}).nom || '—' })], ...profils.filter(p => !p.defaut).map(p => [p.id, p.nom])], valeur || '');
}
/* ajout guidé : 1. type → 2. adresse → 3. identité (relever, approuver) → 4. identifiants et profil ; import : 1 → 2 */
function assistantCible(ty, profils) {
  const dl = fenetre(t('cible.ajout_titre'), { large: true });
  const etat = { etape: 0, typ: null, cible: null };
  const corps = h('div', { class: 'assistant' });
  const frise = h('ol', { class: 'frise' });
  const zone = h('div', { class: 'assistant-zone' });
  ajouter(corps, frise, zone);
  put(dl.el, corps);
  const ETAPES = () => (etat.typ && etat.typ.id === 'import' ? ['cible.e_type', 'cible.e_import'] : ['cible.e_type', 'cible.e_adresse', 'cible.e_identite', 'cible.e_identifiants']);
  const dessinerFrise = () => put(frise, ETAPES().map((k, i) => h('li', { class: i === etat.etape ? 'cur' : i < etat.etape ? 'fait' : '', 'aria-current': i === etat.etape ? 'step' : null }, h('span', { class: 'n' }, i < etat.etape ? ic('check') : String(i + 1)), t(k))));
  function etape1() {
    etat.etape = 0; dessinerFrise();
    const ORDRE = ['vsphere', 'proxmox', 'xapi', 'redfish', 'ssh_linux', 'ssh_switch'];   // fichier importé et types inconnus en dernier
    const rang = x => (ORDRE.indexOf(x.id) < 0 ? ORDRE.length + (x.id === 'import' ? 1 : 0) : ORDRE.indexOf(x.id));
    const cartes = [...ty.types].sort((a, b) => rang(a) - rang(b)).map(x => h('button', { type: 'button', class: 'svc' + (x.id === 'import' ? ' svc-import' : ''), onclick: () => { etat.typ = x; x.id === 'import' ? etapeImport() : etape2(); } },
      ic(x.id === 'import' ? 'upload' : ICONE_PLATEFORME[x.plateformes[0]] || 'autre'),
      h('span', { class: 'svc-txt' }, h('b', null, libType(x.id)), h('span', null, aCle('type.' + x.id + '_d') ? t('type.' + x.id + '_d') : x.plateformes.map(libPlateforme).join(', '))),
      x.port ? h('span', { class: 'svc-port mono' }, String(x.port)) : null,
      h('span', { class: 'pill svc-api ' + (x.transport === 'aucun' ? '' : 'pill-ok') }, t(x.transport === 'ssh' ? 'cible.par_ssh' : x.transport === 'tls' ? 'cible.par_api' : 'cible.par_fichier'))));
    put(zone, h('p', { class: 'wiz-lead' }, t('cible.type_lead')), h('div', { class: 'services' }, cartes), h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() })));
    setTimeout(() => { const b = $('.svc', zone); if (b) b.focus(); }, 30);
  }
  function enTeteType() { return h('div', { class: 'svc-choisi' }, ic(etat.typ.id === 'import' ? 'upload' : ICONE_PLATEFORME[etat.typ.plateformes[0]] || 'autre'), h('b', null, libType(etat.typ.id)), h('span', { class: 'faible' }, aCle('type.' + etat.typ.id + '_d') ? t('type.' + etat.typ.id + '_d') : '')); }
  function etape2() {
    etat.etape = 1; dessinerFrise();
    const x = etat.typ;
    const err = erreurForm();
    const prec = etat.cible || {};
    const iHote = entree({ class: 'input mono', required: true, value: prec.hote || '' });
    const iPort = entree({ type: 'number', min: 1, max: 65535, value: prec.port || x.port || '' });
    const iNom = entree({ maxLength: 80, value: prec.nom || '' });
    const sPlat = choix(x.plateformes.map(p => [p, libPlateforme(p)]), prec.plateforme || x.plateformes[0]);
    let nomTouche = !!prec.nom;
    iNom.addEventListener('input', () => { nomTouche = true; });
    iHote.addEventListener('input', () => { if (!nomTouche) iNom.value = iHote.value.trim(); });
    const suivant = bouton(t('commun.suivant'), { ico: 'chev-r', cls: 'btn-primary', type: 'submit' });
    const form = h('form', { class: 'form-pile', novalidate: true }, enTeteType(),
      h('div', { class: 'form-3' }, champ(t('cible.hote'), iHote, t('cible.hote_aide')), champ(t('cible.port'), iPort, t('cible.port_aide', { p: x.port || '—' })), champ(t('cible.nom'), iNom, t('cible.nom_aide'))),
      x.plateformes.length > 1 ? champ(t('col.plateforme'), sPlat) : null,
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape1 }), suivant));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      const hote = iHote.value.trim(), port = iPort.value ? Number(iPort.value) : null;
      if (!/^[A-Za-z0-9:.[\]-]{1,253}$/.test(hote)) { err.textContent = t('cible.err_hote'); iHote.focus(); return; }
      if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) { err.textContent = t('cible.err_port'); iPort.focus(); return; }
      etat.cible = { nom: iNom.value.trim() || hote, type: x.id, plateforme: sPlat.value, hote, port };
      etape3();
    });
    put(zone, form);
    setTimeout(() => iHote.focus(), 30);
  }
  function etape3() {
    etat.etape = 2; dessinerFrise();
    const x = etat.typ, c = etat.cible;
    const err = erreurForm();
    const tls = x.transport === 'tls';
    const sVerif = choix([['epingle', t('cible.v_epingle_long')], ['autorite', t('cible.v_autorite_long')]], 'epingle');
    const taPem = h('textarea', { class: 'input mono', rows: 4 });
    const zPem = champ(t('cible.autorites_pem'), taPem, t('cible.autorites_pem_aide'));
    const appro = blocApprobation(() => api('/api/v1/targets/read-identity', { method: 'POST', body: c }));
    const maj = () => { zPem.hidden = sVerif.value !== 'autorite'; appro.el.hidden = tls && sVerif.value !== 'epingle'; };
    sVerif.addEventListener('change', maj); maj();
    const suivant = bouton(t('commun.suivant'), { ico: 'chev-r', cls: 'btn-primary', type: 'submit' });
    const form = h('form', { class: 'form-pile', novalidate: true }, enTeteType(),
      h('div', { class: 'cible-resume mono' }, c.hote + (c.port ? ':' + c.port : '')),
      h('p', { class: 'wiz-lead' }, t(tls ? 'cible.identite_lead_tls' : 'cible.identite_lead_ssh')),
      tls ? champ(t('cible.verification'), sVerif, t('cible.verification_aide')) : null, tls ? zPem : null, appro.el,
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape2 }), suivant));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      err.textContent = '';
      delete c.empreinte; delete c.cle_hote; delete c.autorites_pem;
      if (tls && sVerif.value === 'autorite') {
        if (!taPem.value.includes('-----BEGIN CERTIFICATE-----')) { err.textContent = t('cible.err_pem'); taPem.focus(); return; }
        c.verification = 'autorite'; c.autorites_pem = taPem.value.trim();
      } else {
        if (!appro.relevee()) { err.textContent = t('cible.err_relever'); return; }
        const id = appro.approuvee();
        if (!id) { err.textContent = t('cible.err_approuver'); return; }
        if (tls) { c.verification = 'epingle'; c.empreinte = id.empreinte; } else c.cle_hote = id.empreinte;
      }
      etape4();
    });
    put(zone, form);
  }
  function etape4() {
    etat.etape = 3; dessinerFrise();
    const c = etat.cible;
    const err = erreurForm();
    const ids = champsIdentifiants(etat.typ, false);
    const sProfil = choixProfil(profils, '');
    const bt = bouton(t('cible.ajouter_auditer'), { ico: 'check', cls: 'btn-primary', type: 'submit' });
    const form = h('form', { class: 'form-pile', novalidate: true }, enTeteType(),
      h('div', { class: 'resultat ok' }, ic('lock'), h('span', null, h('b', null, t('cible.identite_approuvee')), ' ', mono(c.cle_hote || (c.empreinte ? groupes2(c.empreinte).slice(0, 23) + '…' : t('cible.id_autorite'))))),
      h('p', { class: 'wiz-lead' }, t('cible.ident_lead')), ids.el,
      h('div', { class: 'note' }, ic('info'), h('span', null, t('cible.ident_note'))),
      champ(t('col.profil'), sProfil, t('cible.profil_aide')),
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape3 }), bt));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      if (!ids.complet()) { err.textContent = t('cible.err_ident'); return; }
      creer(Object.assign({}, c, { identifiants: ids.lire(), profil_id: sProfil.value || null }), bt, err, true);
    });
    put(zone, form);
    setTimeout(() => { const i = $('input', form); if (i) i.focus(); }, 30);
  }
  function etapeImport() {
    etat.etape = 1; dessinerFrise();
    const err = erreurForm();
    const iNom = entree({ maxLength: 80 });
    const sPlat = choix(PLATEFORMES.map(p => [p, libPlateforme(p)]), 'windows');
    const sProfil = choixProfil(profils, '');
    const bt = bouton(t('cible.ajouter'), { ico: 'check', cls: 'btn-primary', type: 'submit' });
    const form = h('form', { class: 'form-pile', novalidate: true }, enTeteType(), h('p', { class: 'wiz-lead' }, t('cible.import_lead')),
      h('div', { class: 'form-3' }, champ(t('cible.nom'), iNom, t('cible.nom_import_aide')), champ(t('col.plateforme'), sPlat), champ(t('col.profil'), sProfil)),
      h('div', { class: 'note' }, ic('info'), h('span', null, t('cible.import_note'))),
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape1 }), bt));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      if (!iNom.value.trim()) { err.textContent = t('cible.err_nom'); iNom.focus(); return; }
      creer({ nom: iNom.value.trim(), type: 'import', plateforme: sPlat.value, profil_id: sProfil.value || null }, bt, err, false);
    });
    put(zone, form);
    setTimeout(() => iNom.focus(), 30);
  }
  async function creer(c, bt, err, auditer) {
    const cree = await envoyer(bt, err, () => api('/api/v1/targets', { method: 'POST', body: c }));
    if (!cree) return;
    if (!auditer) { dl.fermer(); toast(t('cible.creee', { c: cree.nom })); router(); dialogueImport(cree, ty); return; }
    put(zone, h('div', { class: 'dlg-pad' }, chargement(), h('p', { class: 'faible' }, t('cible.audit_en_cours', { c: cree.nom }))));
    let r;
    try { r = await api(`/api/v1/run/${cree.id}`, { method: 'POST', body: {} }); } catch (e) { r = { etat: 'erreur', detail: e.message }; }
    const ok = r.etat === 'ok';
    put(zone, h('div', { class: 'form-pile' },
      h('div', { class: 'resultat ' + (ok ? 'ok' : 'attention') }, ic(ok ? 'check' : 'alert'), h('span', null, h('b', null, t('cible.creee', { c: cree.nom })), ' ',
        ok ? t('cible.audit_ok_court', { s: pct(r.score), n: nf(r.objets || 0) }) : t('cible.audit_ko_court', { e: r.cle ? libErreur(r.cle) : r.detail }))),
      h('div', { class: 'btn-ligne' }, bouton(t('cible.autre'), { ico: 'plus', onclick: () => { etat.cible = null; etape1(); } }),
        ok ? h('a', { class: 'btn', href: ancre('findings', { cible: cree.id, statut: 'ecart' }), onclick: () => dl.fermer() }, ic('finding'), t('cible.voir_ecarts')) : null,
        bouton(t('commun.fermer'), { cls: 'btn-primary', onclick: () => { dl.fermer(); rafraichirCompteurs(); router(); } }))));
  }
  etape1();
}
function dialogueModifierCible(c, ty, profils) {
  const dl = fenetre(t('cible.modif_titre', { c: c.nom }), { large: true });
  const err = erreurForm();
  const typ = ty.types.find(x => x.id === c.type) || { id: c.type, transport: c.cle_hote ? 'ssh' : 'tls', plateformes: [c.plateforme] };
  const reseau = c.type !== 'import';
  const iNom = entree({ value: c.nom, maxLength: 80 }), iHote = entree({ value: c.hote || '', class: 'input mono' }), iPort = entree({ type: 'number', min: 1, max: 65535, value: c.port || '' });
  const sPlat = choix((c.type === 'import' ? PLATEFORMES : typ.plateformes).map(p => [p, libPlateforme(p)]), c.plateforme);
  const sProfil = choixProfil(profils, c.profil_id);
  const cActif = caseACocher(t('cible.actif_lib'), c.actif);
  const ids = reseau ? champsIdentifiants(typ, c.identifiants) : null;
  const lireBase = () => ({ nom: iNom.value.trim(), plateforme: sPlat.value, profil_id: sProfil.value || null, actif: cActif.input.checked });
  const appro = reseau ? blocApprobation(() => api('/api/v1/targets/read-identity', { method: 'POST', body: Object.assign({ type: c.type, hote: iHote.value.trim(), port: Number(iPort.value) || null }, lireBase()) })) : null;
  const zIdent = reseau ? h('fieldset', { class: 'groupe', hidden: true }, h('legend', null, t('cible.nouvelle_identite')),
    h('div', { class: 'note note-danger' }, ic('alert'), h('b', null, t('cible.ident_effaces'))), appro.el) : null;
  const relire = caseACocher(t('cible.relire_identite'), false);
  const change = () => reseau && (iHote.value.trim() !== (c.hote || '') || String(Number(iPort.value) || '') !== String(c.port || ''));
  const maj = () => { if (!reseau) return; const ch = change() || relire.input.checked; zIdent.hidden = !ch; if (ch) appro.reinitialiser(); };
  if (reseau) { iHote.addEventListener('change', maj); iPort.addEventListener('change', maj); relire.input.addEventListener('change', maj); }
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('commun.enregistrer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'svc-choisi' }, ic(ICONE_PLATEFORME[c.plateforme] || 'autre'), h('b', null, libType(c.type)), pastilleIdentite(c)),
    h('div', { class: 'form-3' }, champ(t('cible.nom'), iNom), reseau ? champ(t('cible.hote'), iHote) : null, reseau ? champ(t('cible.port'), iPort) : null),
    h('div', { class: 'form-3' }, champ(t('col.plateforme'), sPlat), champ(t('col.profil'), sProfil), h('div', { class: 'champ champ-case' }, cActif.el)),
    reseau ? h('div', { class: 'note note-warn' }, ic('alert'), h('b', null, t('cible.modif_avert'))) : null,
    reseau ? relire.el : null, zIdent,
    reseau ? h('fieldset', { class: 'groupe' }, h('legend', null, t('cible.e_identifiants')), h('p', { class: 'aide' }, c.identifiants ? t('cible.ident_garde_long') : h('span', { class: 'warn-txt' }, t('cible.ident_non'))), ids.el) : null,
    err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const corps = lireBase();
    if (!corps.nom) { err.textContent = t('cible.err_nom'); iNom.focus(); return; }
    if (reseau) {
      corps.hote = iHote.value.trim(); corps.port = Number(iPort.value) || null;
      if (!zIdent.hidden) {
        const id = appro.approuvee();
        if (!id) { err.textContent = appro.relevee() ? t('cible.err_approuver') : t('cible.err_relever'); return; }
        if (typ.transport === 'ssh') corps.cle_hote = id.empreinte; else { corps.empreinte = id.empreinte; corps.verification = 'epingle'; }
      }
      const nouveaux = ids.lire();
      if (nouveaux) { if (!ids.complet()) { err.textContent = t('cible.err_ident'); return; } corps.identifiants = nouveaux; }
    }
    envoyer(bt, err, async () => {
      const r = await api('/api/v1/targets/' + c.id, { method: 'PUT', body: corps });
      toast(c.identifiants && !r.identifiants ? t('cible.modifiee_sans_ident', { c: r.nom }) : t('cible.modifiee', { c: r.nom }), c.identifiants && !r.identifiants);
      dl.fermer(); router();
    });
  });
  put(dl.el, form);
}

/* ================================================================== 7. Objets (#/objects, #/object?id=) */
async function ecranObjets(params, signal) {
  const f = { cible: params.get('cible') || '', type: params.get('type') || '', q: params.get('q') || '' };
  const [cibles] = await Promise.all([api('/api/v1/targets', { signal }), types()]);
  const liste = await api('/api/v1/objects' + (f.cible ? '?cible=' + encodeURIComponent(f.cible) : ''), { signal });
  const aller = chg => { location.hash = ancre('objects', Object.assign({}, f, chg)); };
  const typesVus = [...new Set(liste.map(o => o.type))].sort();
  const q = f.q.toLowerCase();
  const vus = liste.filter(o => (!f.type || o.type === f.type) && (!q || (o.nom + ' ' + o.ref + ' ' + o.cible).toLowerCase().includes(q)));
  const rech = champRecherche('ob-q', f.q, t('ob.recherche'), v => aller({ q: v }));
  const sCible = choix([['', t('fd.toutes_cibles')], ...cibles.map(c => [c.id, c.nom])], f.cible, { 'aria-label': t('col.cible') });
  sCible.addEventListener('change', () => aller({ cible: sCible.value, type: '' }));
  const sType = choix([['', t('ob.tous_types')], ...typesVus.map(x => [x, libObjet(x)])], f.type, { 'aria-label': t('col.type') });
  sType.addEventListener('change', () => aller({ type: sType.value }));
  const lignes = vus.slice(0, 1000).map(o => ligneCliquable(ancre('object', { id: o.id }), [
    h('td', { class: 'td-nom' }, h('a', { href: ancre('object', { id: o.id }) }, o.nom), h('div', { class: 'faible petit mono' }, o.ref)),
    h('td', null, libObjet(o.type)),
    h('td', null, o.cible),
    h('td', null, o.present ? h('span', { class: 'pill pill-ok' }, t('ob.present')) : h('span', { class: 'pill pill-warn' }, t('ob.absent'))),
    h('td', { class: 'nowrap' }, fmtDate(o.premier_vu)),
    h('td', { class: 'nowrap' }, relatif(o.dernier_vu))], o.present ? '' : 'inactive'));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('caption', { class: 'sr-only' }, t('nav.objets')),
    h('thead', null, h('tr', null, [t('col.nom'), t('col.type'), t('col.cible'), t('col.etat'), t('ob.premier_vu'), t('ob.dernier_vu')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '6' }, t('ob.aucun'))))));
  return { node: h('div', { class: 'page' }, entete(t('nav.objets'), t('ob.sous', { n: nf(vus.length) })),
    h('section', { class: 'card' }, h('div', { class: 'card-body' }, h('div', { class: 'barre-outils filtres' }, rech.el, sCible, sType)), h('div', { class: 'card-body flush' }, table))) };
}
async function ecranObjet(params, signal) {
  const id = Number(params.get('id'));
  const [o] = await Promise.all([api('/api/v1/objects/' + id, { signal }), types(), catalogue()]);
  const constats = await api(`/api/v1/findings?cible=${o.cible_id}&limite=2000&tri=gravite`, { signal });
  const miens = constats.elements.filter(x => x.objet_id === o.id);
  const n = {};
  for (const x of miens) n[x.statut] = (n[x.statut] || 0) + 1;
  const faits = Object.entries(o.faits || {}).sort(([a], [b]) => a.localeCompare(b));
  const actif = params.get('onglet') === 'faits' ? 'faits' : 'constats';
  const ob = onglets('ob', [['constats', t('ob.o_constats'), 'finding', miens.length], ['faits', t('ob.o_faits'), 'layers', faits.length]], actif, x => remplacerAncre(ancre('object', { id, onglet: x === 'constats' ? '' : x })));
  const tabC = miens.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, [t('col.statut'), t('col.gravite'), t('col.regle'), t('col.vu'), t('col.attendu')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, miens.map(x => ligneCliquable(ancre('finding', { id: x.id }), [h('td', null, pastilleStatut(x.statut)), h('td', null, pastilleGravite(x.gravite)),
      h('td', { class: 'td-regle' }, h('a', { href: ancre('finding', { id: x.id }) }, txt(x.titre)), h('div', { class: 'faible petit mono' }, x.regle_id)), h('td', null, valeurBrute(x.vu)), h('td', null, libAttendu(x.attendu))]))))) : vide(t('ob.aucun_constat'), 'finding');
  ajouter(ob.panneaux.constats, carte(t('ob.o_constats'), 'finding', tabC, { flush: miens.length > 0 }));
  const filtre = champRecherche('ob-f', '', t('ob.filtre_faits'), () => {});
  const corps = h('tbody');
  const dessiner = () => {
    const q = filtre.input.value.trim().toLowerCase();
    const l = faits.filter(([k, v]) => !q || k.toLowerCase().includes(q) || libValeur(v).toLowerCase().includes(q));
    put(corps, l.length ? l.map(([k, v]) => h('tr', null, h('td', { class: 'mono td-fait' }, k), h('td', null, valeurBrute(v)))) : h('tr', null, h('td', { class: 'vide', colspan: '2' }, t('ob.aucun_fait'))));
  };
  filtre.input.addEventListener('input', dessiner); dessiner();
  ajouter(ob.panneaux.faits, h('section', { class: 'card' }, h('div', { class: 'card-body' }, h('div', { class: 'barre-outils' }, filtre.el, h('span', { class: 'faible petit' }, t('ob.faits_aide')))),
    h('div', { class: 'card-body flush' }, h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-faits' }, h('thead', null, h('tr', null, h('th', { scope: 'col' }, t('ob.cle')), h('th', { scope: 'col' }, t('ob.valeur')))), corps)))));
  const resume = h('div', { class: 'resume-statuts' }, STATUTS.filter(st => n[st]).map(st => h('span', { class: 'resume-st' }, pastilleStatut(st), ' ', h('b', null, nf(n[st])))));
  const ph = h('div', { class: 'ph ph-pile' }, h('a', { class: 'retour', href: ancre('objects', { cible: o.cible_id }) }, ic('chev-l'), t('ob.retour')),
    h('div', { class: 'fiche-titre' }, h('h1', null, o.nom), o.present ? null : h('span', { class: 'pill pill-warn' }, t('ob.absent'))),
    h('div', { class: 'fiche-sous' }, libObjet(o.type), ' · ', ic('target'), ' ', h('a', { href: ancre('findings', { cible: o.cible_id, statut: 'ecart' }) }, o.cible), ' · ', mono(o.ref), ' · ', t('ob.vu_le', { d: fmtDateHeure(o.dernier_vu) })), resume);
  return { node: h('div', { class: 'page' }, ph, ob.barre, ...Object.values(ob.panneaux)), titre: o.nom };
}

/* ================================================================== 8. Audits (#/audits, #/audit-detail?id=) */
async function ecranAudits(params, signal) {
  const cible = params.get('cible') || '';
  const [liste, cibles] = await Promise.all([api('/api/v1/audits?limite=500' + (cible ? '&cible=' + encodeURIComponent(cible) : ''), { signal }), api('/api/v1/targets', { signal })]);
  const sCible = choix([['', t('fd.toutes_cibles')], ...cibles.map(c => [c.id, c.nom])], cible, { 'aria-label': t('col.cible') });
  sCible.addEventListener('change', () => { location.hash = ancre('audits', { cible: sCible.value }); });
  const lignes = liste.map(a => ligneCliquable(ancre('audit-detail', { id: a.id }), [
    h('td', { class: 'num' }, h('a', { href: ancre('audit-detail', { id: a.id }) }, '#' + a.id)),
    h('td', null, a.cible || '—'),
    h('td', { class: 'nowrap' }, fmtDateHeure(a.debut), h('div', { class: 'faible petit' }, a.fin ? t('au.duree', { s: nf(Math.max(0, Math.round(a.fin - a.debut))) }) : '')),
    h('td', null, pastilleAudit(a), a.etat === 'erreur' ? h('div', { class: 'danger-txt petit' }, libErreur(a.erreur_cle)) : null),
    h('td', null, libDeclencheur(a.declencheur), a.auteur ? h('div', { class: 'faible petit' }, a.auteur) : null),
    h('td', { class: 'td-score' }, a.etat === 'ok' ? barreScore(a.score) : '—'),
    h('td', { class: 'num' }, a.etat === 'ok' ? nf(a.totaux.ecart || 0) : '—'),
    h('td', { class: 'num' }, a.etat === 'ok' ? pct(couverture(a.totaux)) : '—')]));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-audits' }, h('caption', { class: 'sr-only' }, t('nav.audits')),
    h('thead', null, h('tr', null, [['#', 'num'], [t('col.cible')], [t('col.date')], [t('col.etat')], [t('au.declencheur')], [t('col.score')], [t('col.ecarts'), 'num'], [t('db.couverture'), 'num']].map(([c, cl]) => h('th', { scope: 'col', class: cl || null }, c)))),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '8' }, t('au.aucun'))))));
  return { node: h('div', { class: 'page' }, entete(t('nav.audits'), t('au.sous', { n: nf(liste.length) })),
    h('section', { class: 'card' }, h('div', { class: 'card-body' }, h('div', { class: 'barre-outils filtres' }, sCible)), h('div', { class: 'card-body flush' }, table))) };
}
function pastilleAudit(a) {
  if (a.etat === 'ok') return h('span', { class: 'pill pill-ok' }, ic('check'), t('au.e_ok'));
  if (a.etat === 'erreur') return h('span', { class: 'pill pill-danger' }, ic('alert'), t('au.e_erreur'));
  return h('span', { class: 'pill' }, ic('refresh', 'tourne'), t('au.e_en_cours'));
}
async function ecranDetailAudit(params, signal) {
  const id = Number(params.get('id'));
  if (!(id > 0)) { location.replace('#/audits'); return { node: chargement() }; }
  const statut = params.get('statut') || '';
  const [a] = await Promise.all([api('/api/v1/audits/' + id, { signal }), types(), catalogue()]);
  const tot = a.totaux || {};
  const n = {};
  for (const r of a.resultats) n[r.statut] = (n[r.statut] || 0) + 1;
  const segs = segments([['', t('fd.tous'), a.resultats.length], ...STATUTS.map(st => [st, libStatut(st), n[st] || 0])], statut, v => ancre('audit-detail', { id, statut: v }));
  const rang = { ecart: 0, inconnu: 1, exception: 2, conforme: 3, na: 4 };
  const res = a.resultats.filter(r => !statut || r.statut === statut).sort((x, y) => (rang[x.statut] - rang[y.statut]) || (GRAVITES.indexOf(x.gravite) - GRAVITES.indexOf(y.gravite)));
  const lignes = res.slice(0, 2000).map(r => ligneCliquable(ancre('finding', { id: r.id }), [h('td', null, pastilleStatut(r.statut)), h('td', null, pastilleGravite(r.gravite)),
    h('td', { class: 'td-regle' }, h('a', { href: ancre('finding', { id: r.id }) }, txt(r.titre)), h('div', { class: 'faible petit mono' }, r.regle_id)),
    h('td', { class: 'nowrap' }, r.objet_nom), h('td', { class: 'td-val' }, valeurBrute(r.vu)), h('td', null, libAttendu(r.attendu))]));
  const pg = tot.par_gravite || {};
  const parG = h('table', { class: 'tbl tbl-grav' }, h('thead', null, h('tr', null, h('th', { scope: 'col' }, t('col.gravite')), STATUTS.map(st => h('th', { scope: 'col', class: 'num' }, libStatut(st))))),
    h('tbody', null, GRAVITES.map(g => h('tr', null, h('td', null, pastilleGravite(g)), STATUTS.map(st => h('td', { class: 'num' }, nf((pg[g] || {})[st] || 0)))))));
  const ph = h('div', { class: 'ph ph-pile' }, h('a', { class: 'retour', href: ancre('audits', { cible: a.cible_id }) }, ic('chev-l'), t('au.retour')),
    h('div', { class: 'fiche-titre' }, h('h1', null, t('au.numero', { n: a.id })), pastilleAudit(a)),
    h('div', { class: 'fiche-sous' }, ic('target'), ' ', a.cible || '—', ' · ', fmtDateHeure(a.debut), ' · ', libDeclencheur(a.declencheur), a.auteur ? ' · ' + a.auteur : '', ' · ', t('au.catalogue', { v: a.catalogue || '—' })));
  const kpis = h('div', { class: 'kpi-row kpi-audit' },
    h('div', { class: 'kpi ' + classeScore(a.score) }, h('div', { class: 'top' }, ic('equerre'), t('col.score')), h('div', { class: 'big score-v' }, pct(a.score))),
    h('div', { class: 'kpi' }, h('div', { class: 'top' }, ic('layers'), t('db.couverture')), h('div', { class: 'big' }, pct(couverture(tot)))),
    ['conforme', 'ecart', 'inconnu'].map(st => h('div', { class: 'kpi kpi-st kpi-' + st }, h('div', { class: 'top' }, ic(ICONE_STATUT[st]), libStatut(st)), h('div', { class: 'big' }, nf(tot[st] || 0)))));
  const page = h('div', { class: 'page' }, ph,
    a.etat === 'erreur' ? h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('div', null, h('b', null, libErreur(a.erreur_cle)), a.erreur ? h('div', { class: 'petit' }, a.erreur) : null, h('div', { class: 'petit' }, t('au.erreur_note')))) : [kpis,
      carte(t('au.par_gravite'), 'g-haute', h('div', { class: 'tbl-wrap' }, parG), { flush: true }),
      h('section', { class: 'card' }, h('div', { class: 'card-body barre-segs' }, segs), h('div', { class: 'card-body flush' }, h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
        h('thead', null, h('tr', null, [t('col.statut'), t('col.gravite'), t('col.regle'), t('col.objet'), t('col.vu'), t('col.attendu')].map(x => h('th', { scope: 'col' }, x)))),
        h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '6' }, t('au.aucun_resultat'))))))))]);
  return { node: page, titre: t('au.numero', { n: a.id }) };
}

/* ================================================================== 9. Règles du catalogue (#/rules) */
async function ecranRegles(params, signal) {
  const f = { profil: params.get('profil') || '', plateforme: params.get('plateforme') || '', gravite: params.get('gravite') || '', objet: params.get('objet') || '', q: params.get('q') || '', actif: params.get('actif') || '' };
  const [cat, profils] = await Promise.all([api('/api/v1/rules' + (f.profil ? '?profil=' + encodeURIComponent(f.profil) : ''), { signal }), api('/api/v1/profiles', { signal }), types()]);
  if (!f.profil) K.regles = cat;
  const aller = chg => { location.hash = ancre('rules', Object.assign({}, f, chg)); };
  const q = f.q.toLowerCase();
  const vues = cat.regles.filter(r => (!f.plateforme || r.plateforme === f.plateforme) && (!f.gravite || r.gravite === f.gravite) && (!f.objet || r.objet === f.objet)
    && (!f.actif || (f.actif === 'oui') === r.actif)
    && (!q || [r.id, txt(r.titre), txt(r.pourquoi), ...r.references.map(x => x.id + ' ' + (x.source.titre || ''))].join(' ').toLowerCase().includes(q)))
    .sort((a, b) => (GRAVITES.indexOf(a.gravite) - GRAVITES.indexOf(b.gravite)) || a.id.localeCompare(b.id));
  const plats = [...new Set(cat.regles.map(r => r.plateforme))];
  const objs = [...new Set(cat.regles.filter(r => !f.plateforme || r.plateforme === f.plateforme).map(r => r.objet))].sort();
  const rech = champRecherche('rg-q', f.q, t('rg.recherche'), v => aller({ q: v }));
  const sel = (opts, v, cle, aria) => { const e = choix(opts, v, { 'aria-label': aria }); e.addEventListener('change', () => aller({ [cle]: e.value })); return e; };
  const sProfil = sel(profils.map(p => [p.defaut ? '' : p.id, p.nom + (p.defaut ? ' — ' + t('pr.defaut') : '')]), f.profil, 'profil', t('col.profil'));
  const outils = h('div', { class: 'barre-outils filtres' }, rech.el,
    sel([['', t('fd.toutes_plateformes')], ...plats.map(p => [p, libPlateforme(p)])], f.plateforme, 'plateforme', t('col.plateforme')),
    sel([['', t('fd.toutes_gravites')], ...GRAVITES.map(g => [g, libGravite(g)])], f.gravite, 'gravite', t('col.gravite')),
    sel([['', t('ob.tous_types')], ...objs.map(o => [o, libObjet(o)])], f.objet, 'objet', t('col.objet')),
    sel([['', t('rg.actives_toutes')], ['oui', t('rg.actives')], ['non', t('rg.inactives')]], f.actif, 'actif', t('rg.actif')),
    h('span', { class: 'spacer' }), h('span', { class: 'champ-inline' }, h('span', { class: 'faible petit' }, t('rg.dans_profil')), sProfil));
  const lignes = vues.map(r => {
    const tr = h('tr', { class: 'clic' + (r.actif ? '' : ' inactive') },
      h('td', null, pastilleGravite(r.gravite)),
      h('td', { class: 'td-regle' }, h('button', { type: 'button', class: 'lien-btn' }, txt(r.titre)), h('div', { class: 'faible petit mono' }, r.id)),
      h('td', null, icPlateforme(r.plateforme), ' ', libPlateforme(r.plateforme), h('div', { class: 'faible petit' }, libObjet(r.objet))),
      h('td', { class: 'td-refs' }, r.references.slice(0, 3).map(x => h('span', { class: 'ref-puce', title: (x.source.titre || x.ref) + ' ' + x.id }, h('b', null, abrSource(x)), ' ', x.id)), r.references.length > 3 ? h('span', { class: 'faible petit' }, '+' + (r.references.length - 3)) : null),
      h('td', null, r.correction ? h('span', { class: 'pill pill-corr' }, ic('correction'), t(r.correction.mode === 'api' ? 'fd.c_api' : 'fd.c_manuel')) : h('span', { class: 'faible' }, '—')),
      h('td', null, r.actif ? h('span', { class: 'pill pill-ok' }, ic('check'), t('rg.active')) : h('span', { class: 'pill' }, ic('x'), t('rg.inactive'))));
    tr.addEventListener('click', () => detailRegle(r, cat));
    return tr;
  });
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-regles' }, h('caption', { class: 'sr-only' }, t('nav.regles')),
    h('thead', null, h('tr', null, [t('col.gravite'), t('col.regle'), t('col.plateforme'), t('rg.references'), t('col.correction'), t('rg.actif')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: '6' }, t('rg.aucune'))))));
  const actives = cat.regles.filter(r => r.actif).length;
  return { node: h('div', { class: 'page' }, entete(t('nav.regles'), t('rg.sous', { n: nf(cat.regles.length), a: nf(actives), p: cat.profil.nom, v: cat.version })),
    h('div', { class: 'note note-bandeau' }, ic('info'), h('span', null, t('rg.mention'))),
    h('section', { class: 'card' }, h('div', { class: 'card-body' }, outils), h('div', { class: 'card-body flush' }, table), h('div', { class: 'card-body' }, h('span', { class: 'faible petit' }, t('rg.compte', { n: nf(vues.length) }))))) };
}
/* abréviation d'un référentiel pour les puces : famille connue d'après le titre, sinon l'éditeur en un mot */
function abrSource(x) {
  const src = x.source || {}, t_ = src.titre || '';
  if (/Security Technical Implementation Guide|\bSTIG\b/i.test(t_)) return 'STIG';
  const m = /\b(CIS|ANSSI|NIST|BSI)\b/.exec(t_);
  if (m) return m[1];
  const ed = (src.editeur || '').trim();
  if (/^Hewlett Packard Enterprise/i.test(ed)) return 'HPE';
  const mots = ed.split(/[\s(]+/).filter(Boolean);
  if (mots.length > 1 && /^(projet|project|the|le|la|l’|fondation|foundation)$/i.test(mots[0])) return mots[1];
  return mots.length ? mots[0] : x.ref;
}
function detailRegle(r, cat) {
  const corps = h('div', { class: 'form-pile' },
    h('div', { class: 'fiche-titre' }, pastilleGravite(r.gravite), r.actif ? h('span', { class: 'pill pill-ok' }, ic('check'), t('rg.active_dans', { p: cat.profil.nom })) : h('span', { class: 'pill' }, t('rg.inactive_dans', { p: cat.profil.nom }))),
    h('p', { class: 'pourquoi' }, txt(r.pourquoi)),
    h('h3', null, t('rg.references')),
    h('ul', { class: 'refs' }, r.references.map(x => h('li', null, h('div', { class: 'ref-tete' }, h('span', { class: 'ref-lib' }, t('rg.correspond')), ' ', h('b', null, x.source.titre || x.ref), ' ', h('span', { class: 'ref-id mono' }, x.id)),
      h('div', { class: 'faible petit' }, [x.source.editeur, x.source.version ? t('rg.version', { v: x.source.version }) : null, x.source.licence ? t('rg.licence', { l: x.source.licence }) : null].filter(Boolean).join(' · '))))),
    h('h3', null, t('rg.test')), descriptionRegle(r, { valeurs: r.valeurs }),
    h('h3', null, t('rg.correction_prevue')), blocCorrectionPrevue(r),
    h('div', { class: 'btn-ligne btn-ligne-g' }, h('a', { class: 'btn', href: ancre('findings', { regle: r.id }) }, ic('finding'), t('rg.voir_constats')),
      estAdmin() ? h('a', { class: 'btn btn-ghost', href: '#/profiles' }, ic('profile'), t('rg.regler_profil')) : null));
  panneauDetail(txt(r.titre), corps);
}

/* ================================================================== 10. Profils (#/profiles?id=) */
async function ecranProfils(params, signal) {
  const [profils, cibles] = await Promise.all([api('/api/v1/profiles', { signal }), api('/api/v1/targets', { signal }), types()]);
  // cibles qui suivent un profil : explicitement, ou sans profil choisi pour le profil par défaut
  for (const x of profils) x.cibles = cibles.filter(c => c.profil_id === x.id || (!c.profil_id && x.defaut)).length;
  const id = Number(params.get('id')) || (profils[0] && profils[0].id);
  const p = profils.find(x => x.id === id) || profils[0];
  const cat = await api('/api/v1/rules?profil=' + p.id, { signal });
  const liste = h('ul', { class: 'liste-profils', role: 'list' }, profils.map(x => h('li', null, h('a', { class: 'lp' + (x.id === p.id ? ' on' : ''), href: ancre('profiles', { id: x.id }), 'aria-current': x.id === p.id ? 'true' : null },
    ic('profile'), h('span', { class: 'lp-txt' }, h('b', null, x.nom), h('span', { class: 'faible petit' }, t('pr.cibles', { n: nf(x.cibles) }), x.defaut ? ' · ' + t('pr.defaut') : ''))))));
  const actionsListe = estAdmin() ? h('div', { class: 'btn-ligne btn-ligne-g' }, bouton(t('pr.nouveau'), { ico: 'plus', cls: 'btn-sm', onclick: () => dialogueProfil(null, profils) })) : null;
  // état modifiable : choix du profil (seulement les écarts au catalogue sont envoyés)
  const choixP = JSON.parse(JSON.stringify(p.choix || {}));
  const etat = { modifie: false };
  const indic = h('span', { class: 'pill pill-warn', hidden: true }, ic('edit'), t('pr.non_enregistre'));
  const btSauver = bouton(t('commun.enregistrer'), { ico: 'check', cls: 'btn-primary', disabled: true });
  const marquer = () => { etat.modifie = true; indic.hidden = false; btSauver.disabled = false; };
  const f = { q: '', plateforme: '' };
  const corps = h('tbody');
  const plats = [...new Set(cat.regles.map(r => r.plateforme))];
  const admin = estAdmin();
  const dessiner = () => {
    const q = f.q.toLowerCase();
    const l = cat.regles.filter(r => (!f.plateforme || r.plateforme === f.plateforme) && (!q || (r.id + ' ' + txt(r.titre)).toLowerCase().includes(q)))
      .sort((a, b) => a.plateforme.localeCompare(b.plateforme) || (GRAVITES.indexOf(a.gravite) - GRAVITES.indexOf(b.gravite)) || a.id.localeCompare(b.id));
    put(corps, l.length ? l.map(r => ligneProfil(r, choixP, admin, marquer)) : h('tr', null, h('td', { class: 'vide', colspan: '4' }, t('rg.aucune'))));
  };
  const rech = champRecherche('pr-q', '', t('rg.recherche'), () => {});
  rech.input.addEventListener('input', () => { f.q = rech.input.value.trim(); dessiner(); });
  const sPlat = choix([['', t('fd.toutes_plateformes')], ...plats.map(x => [x, libPlateforme(x)])], '', { 'aria-label': t('col.plateforme') });
  sPlat.addEventListener('change', () => { f.plateforme = sPlat.value; dessiner(); });
  dessiner();
  btSauver.addEventListener('click', async () => {
    btSauver.disabled = true;
    try { await api('/api/v1/profiles/' + p.id, { method: 'PUT', body: { choix: choixP } }); etat.modifie = false; toast(t('pr.enregistre', { p: p.nom })); router(); }
    catch (e) { toast(e.message, true); btSauver.disabled = false; }
  });
  const actives = () => cat.regles.filter(r => estActive(r, choixP)).length;
  const gestes = admin ? h('div', { class: 'btn-ligne btn-ligne-g' }, indic, h('span', { class: 'spacer' }),
    bouton(t('pr.dupliquer'), { ico: 'copy', cls: 'btn-sm btn-ghost', onclick: () => dialogueProfil(null, profils, { nom: t('pr.copie_de', { p: p.nom }), choix: choixP, description: p.description }) }),
    bouton(t('pr.renommer'), { ico: 'edit', cls: 'btn-sm btn-ghost', onclick: () => dialogueProfil(p, profils) }),
    p.defaut ? null : bouton(t('commun.supprimer'), { ico: 'trash', cls: 'btn-sm btn-ghost btn-danger', onclick: () => supprimerProfil(p) }),
    bouton(t('pr.reinitialiser'), { ico: 'refresh', cls: 'btn-sm', onclick: () => { for (const k of Object.keys(choixP)) delete choixP[k]; marquer(); dessiner(); } }), btSauver) : null;
  const editeur = h('section', { class: 'card' }, h('div', { class: 'card-head' }, ic('profile'), h('h2', { class: 'card-title' }, p.nom), p.defaut ? h('span', { class: 'pill' }, t('pr.defaut')) : null,
    h('span', { class: 'faible petit' }, t('pr.resume', { a: nf(actives()), n: nf(cat.regles.length), c: nf(p.cibles) }))),
    h('div', { class: 'card-body' }, p.description ? h('p', { class: 'faible pr-desc' }, p.description) : null, h('div', { class: 'barre-outils' }, rech.el, sPlat), gestes),
    h('div', { class: 'card-body flush' }, h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-profil' }, h('thead', null, h('tr', null, h('th', { scope: 'col' }, t('rg.actif')), h('th', { scope: 'col' }, t('col.regle')), h('th', { scope: 'col' }, t('col.gravite')), h('th', { scope: 'col' }, t('rg.parametres')))), corps))));
  const page = h('div', { class: 'page' }, entete(t('nav.profils'), t('pr.sous')), h('div', { class: 'grille grille-profils' }, h('section', { class: 'card' }, h('div', { class: 'card-head' }, ic('layers'), h('h2', { class: 'card-title' }, t('pr.liste'))), h('div', { class: 'card-body flush' }, liste), actionsListe ? h('div', { class: 'card-body' }, actionsListe) : null), editeur));
  const avant = ev => { if (etat.modifie) { ev.preventDefault(); ev.returnValue = ''; } };
  window.addEventListener('beforeunload', avant);
  return { node: page, detruire: () => window.removeEventListener('beforeunload', avant) };
}
function estActive(r, choixP) { const c = choixP[r.id]; return c && c.actif !== undefined ? c.actif : r.actif_defaut; }
function ligneProfil(r, choixP, admin, marquer) {
  const c = choixP[r.id] || {};
  const bascule = h('input', { type: 'checkbox', class: 'interrupteur', checked: estActive(r, choixP), disabled: !admin, 'aria-label': t('pr.activer', { r: txt(r.titre) }) });
  const tr = h('tr', { class: estActive(r, choixP) ? null : 'inactive' });
  bascule.addEventListener('change', () => {
    const x = choixP[r.id] = choixP[r.id] || {};
    if (bascule.checked === r.actif_defaut) delete x.actif; else x.actif = bascule.checked;
    if (!Object.keys(x).length) delete choixP[r.id];
    tr.classList.toggle('inactive', !bascule.checked);
    marquer();
  });
  const params = Object.entries(r.parametres || {}).map(([k, p]) => {
    const v = c.parametres && c.parametres[k] !== undefined ? c.parametres[k] : p.defaut;
    let e;
    if (p.type === 'booleen') e = h('input', { type: 'checkbox', checked: !!v, disabled: !admin });
    else if (p.type === 'entier') e = entree({ type: 'number', value: v, min: p.min, max: p.max, class: 'input input-court', disabled: !admin });
    else if (p.choix && p.type !== 'liste') e = choix(p.choix.map(x => [x, String(x)]), v, { disabled: !admin });
    else e = entree({ value: Array.isArray(v) ? v.join(', ') : v, class: 'input', disabled: !admin });
    const err = h('span', { class: 'danger-txt petit' });
    e.addEventListener('change', () => {
      err.textContent = '';
      let val;
      if (p.type === 'booleen') val = e.checked;
      else if (p.type === 'entier') {
        val = Number(e.value);
        if (!Number.isInteger(val) || (p.min !== undefined && val < p.min) || (p.max !== undefined && val > p.max)) { err.textContent = t('pr.err_borne', { a: nf(p.min ?? 0), b: nf(p.max ?? 0) }); return; }
      } else if (p.type === 'liste') val = e.value.split(',').map(x => x.trim()).filter(Boolean).map(x => (/^-?\d+$/.test(x) && typeof (p.defaut || [])[0] === 'number' ? Number(x) : x));
      else val = e.value;
      const x = choixP[r.id] = choixP[r.id] || {};
      x.parametres = x.parametres || {};
      if (JSON.stringify(val) === JSON.stringify(p.defaut)) delete x.parametres[k]; else x.parametres[k] = val;
      if (!Object.keys(x.parametres).length) delete x.parametres;
      if (!Object.keys(x).length) delete choixP[r.id];
      marquer();
    });
    const id_ = 'p-' + r.id.replace(/[^a-z0-9]/gi, '-') + '-' + k;
    e.id = id_;
    return h('div', { class: 'param' }, h('label', { for: id_ }, txt(p.libelle)), e,
      h('span', { class: 'faible petit' }, p.type === 'entier' && p.min !== undefined ? t('rg.bornes', { a: nf(p.min), b: nf(p.max) }) + ' · ' : '', t('rg.defaut', { v: libValeur(p.defaut) })), err);
  });
  ajouter(tr, h('td', null, h('label', { class: 'bascule' }, bascule, h('span', { class: 'sr-only' }, t('rg.actif')))),
    h('td', { class: 'td-regle' }, h('b', null, txt(r.titre)), h('div', { class: 'faible petit mono' }, r.id, ' · ', libPlateforme(r.plateforme))),
    h('td', null, pastilleGravite(r.gravite)),
    h('td', null, params.length ? h('div', { class: 'td-params' }, params) : h('span', { class: 'faible' }, '—')));
  return tr;
}
function dialogueProfil(p, profils, modele = null) {
  const dl = fenetre(p ? t('pr.renommer_titre', { p: p.nom }) : t('pr.nouveau_titre'));
  const err = erreurForm();
  const iNom = entree({ value: p ? p.nom : (modele ? modele.nom : ''), maxLength: 80 });
  const ta = h('textarea', { class: 'input', rows: 3, maxLength: 500, value: p ? p.description : (modele ? modele.description || '' : '') });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), p ? t('commun.enregistrer') : t('pr.creer'));
  const form = h('form', { class: 'form-pile', novalidate: true }, modele ? h('p', { class: 'aide' }, t('pr.copie_aide')) : (p ? null : h('p', { class: 'aide' }, t('pr.nouveau_aide'))),
    champ(t('pr.nom'), iNom), champ(t('pr.description'), ta), err, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() }), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const nom = iNom.value.trim();
    if (!nom) { err.textContent = t('pr.err_nom'); iNom.focus(); return; }
    envoyer(bt, err, async () => {
      const r = p ? await api('/api/v1/profiles/' + p.id, { method: 'PUT', body: { nom, description: ta.value.trim() } })
        : await api('/api/v1/profiles', { method: 'POST', body: { nom, description: ta.value.trim(), choix: modele ? modele.choix : {} } });
      toast(t(p ? 'pr.renomme' : 'pr.cree', { p: r.nom })); dl.fermer(); location.hash = ancre('profiles', { id: r.id }); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => iNom.focus(), 30);
}
async function supprimerProfil(p) {
  const texte = p.cibles ? t('pr.suppr_texte_cibles', { p: p.nom, n: nf(p.cibles) }) : t('pr.suppr_texte', { p: p.nom });
  if (!await confirmer(t('pr.suppr_titre', { p: p.nom }), texte, t('commun.supprimer'))) return;
  try { await api('/api/v1/profiles/' + p.id, { method: 'DELETE' }); toast(t('pr.supprime', { p: p.nom })); location.hash = '#/profiles'; }
  catch (e) { toast(e.message, true); }
}

/* ================================================================== 11. Réglages (#/settings) */
const REGLAGES = [
  ['audit', 'audit', [['intervalle_audit_h', 'entier', 1, 720], ['delai_connexion_s', 'entier', 2, 120]]],
  ['score', 'equerre', [['seuil_score', 'entier', 0, 100], ['alerte_critique', 'bool']]],
  ['corrections', 'sceau', [['quatre_yeux', 'bool'], ['validite_proposition_h', 'entier', 1, 168], ['validite_validation_h', 'entier', 1, 72]]],
  ['conservation', 'history', [['conservation_jours', 'entier', 30, 3650]]],
];
async function ecranReglages(params, signal) {
  const r = await api('/api/v1/settings', { signal });
  K.reglages = r;
  const err = erreurForm();
  const champs = {};
  const cartes = REGLAGES.map(([id, ico, liste]) => carte(t('reg.c_' + id), ico, h('div', { class: 'form-pile' }, liste.map(([k, ty, a, b]) => {
    if (ty === 'bool') { const c = caseACocher(t('reg.' + k), r[k]); champs[k] = () => c.input.checked; return h('div', { class: 'champ' }, c.el, h('div', { class: 'aide' }, t('reg.' + k + '_aide'))); }
    const i = entree({ type: 'number', min: a, max: b, value: r[k], class: 'input input-court' });
    champs[k] = () => Number(i.value);
    champs[k].bornes = [a, b, i];
    return champ(t('reg.' + k), i, t('reg.' + k + '_aide') + ' ' + t('reg.bornes', { a: nf(a), b: nf(b) }));
  }))));
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('commun.enregistrer'));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('div', { class: 'grille grille-reglages' }, cartes), err, h('div', { class: 'btn-ligne btn-ligne-g' }, bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const corps = {};
    for (const [k, fn] of Object.entries(champs)) {
      const v = fn();
      if (fn.bornes) { const [a, b, i] = fn.bornes; if (!Number.isInteger(v) || v < a || v > b) { err.textContent = t('reg.err_borne', { c: t('reg.' + k), a: nf(a), b: nf(b) }); i.focus(); return; } }
      corps[k] = v;
    }
    envoyer(bt, err, async () => {
      // désactiver « quatre yeux » : le serveur redemande le mot de passe ou le code TOTP (401 auth.reauth)
      K.reglages = await avecReauthKf(v => api('/api/v1/settings', { method: 'PUT', body: v ? Object.assign({}, corps, { reauth: v }) : corps }));
      toast(t('reg.enregistres')); rafraichirCompteurs();
    });
  });
  return { node: h('div', { class: 'page' }, entete(t('reg.titre'), t('reg.sous')), form) };
}

/* ================================================================== 12. Ports (#/ports, composant commun ports-view.js) */
async function ecranPorts() {
  if (!window.PORTS_DATA || !window.PortsView) throw new Error(t('ports.absent'));
  const zone = h('div', { class: 'card ports-vue' });
  const page = h('div', { class: 'page ports-page' }, entete(t('adm.ports')), zone);
  const theme = () => (document.documentElement.getAttribute('data-theme') === 'clair' ? 'light' : 'dark');
  let courant = theme();
  const rendre = () => window.PortsView.render(zone, window.PORTS_DATA, LANGUE === 'en' ? 'en' : 'fr', courant);
  const obs = new MutationObserver(() => { if (theme() !== courant) { courant = theme(); rendre(); } });
  obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return { node: page, monte: rendre, detruire: () => obs.disconnect() };
}
function traduirePage() {
  $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-attr]').forEach(el => el.dataset.i18nAttr.split(/\s+/).forEach(p => { const [a, k] = p.split(':'); if (a && k) el.setAttribute(a, t(k)); }));
}
function majUtilisateur(moi) {
  K.moi = moi;
  MOI = moi;
  const nom = (moi && moi.utilisateur) || '?';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = moi ? libRole(moi.role) : '';
  $('#tb-avatar').textContent = nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?';
  $('#tb-user').title = t('tb.connecte', { u: nom });
  const adm = $('#nav-admin');
  adm.innerHTML = socleNavAdmin();                      // HTML du socle (libellés échappés par esc())
  adm.hidden = false;
  remplirMenuUtilisateur($('#menu-user'), moi);
}
function basculerMenu(ouvrir) {
  const menu = $('#menu-user'), bt = $('#tb-user');
  const ouvert = ouvrir === undefined ? menu.hidden : ouvrir;
  menu.hidden = !ouvert;
  bt.setAttribute('aria-expanded', String(ouvert));
  if (ouvert) { const p = $('[role="menuitem"]', menu); if (p) p.focus(); }
}
function fermerNavMobile() { document.body.classList.remove('nav-open'); $('#nav-scrim').hidden = true; }
let appliLancee = false, sessionExpiree = false, ancreRetour = '';
function entrerAppli(moi, a) {
  if (!moi) { afficherAcces(false, true); return; }
  sessionExpiree = false;
  majUtilisateur(moi);
  put($('#plein'));
  $('#plein').hidden = true;
  document.body.classList.remove('mode-plein');
  if (a && a !== '#' && a !== '#/' && location.hash !== a) history.replaceState(null, '', location.pathname + a);
  if (!appliLancee) {
    appliLancee = true;
    window.addEventListener('hashchange', () => { basculerMenu(false); router(); });
    setInterval(() => { if (!sessionExpiree && !document.hidden) rafraichirCompteurs(); }, 300000);
    setInterval(() => { if (!sessionExpiree && estAdmin()) chargerMaj(); }, 3600000);
  }
  if (estAdmin()) chargerMaj();
  api('/api/v1/health').then(s => { $('#tb-ver').textContent = 'v' + (s.version || '?'); put($('#nav-foot'), t('nav.version', { v: s.version || '?' })); }).catch(() => {});
  rafraichirCompteurs();
  router();
}
function sessionPerdue() {
  if (sessionExpiree || document.body.classList.contains('mode-plein')) return;
  sessionExpiree = true;
  ancreRetour = location.hash;
  if (K.vue && K.vue.detruire) K.vue.detruire();
  K.vue = null; K.seq++;
  basculerMenu(false);
  $$('.voile-dlg, .dlg').forEach(x => x.remove());
  afficherAcces(true);
}
async function afficherAcces(expiree = false, forcerConnexion = false) {
  document.body.classList.add('mode-plein');
  const plein = $('#plein');
  plein.hidden = false;
  let etat, statut = null;
  try {
    etat = await api('/api/v1/auth/methods', { publique: true });
    if (etat.needs_enrollment && !etat.connecte && !forcerConnexion) statut = await api('/api/v1/setup/status', { publique: true });
  } catch (e) {
    put(plein, h('div', { class: 'plein-erreur' }, blocErreur(e), bouton(t('commun.reessayer'), { ico: 'refresh', cls: 'btn-primary', onclick: () => afficherAcces(expiree) })));
    return;
  }
  const a = ancreRetour || location.hash;
  ancreRetour = '';
  if (etat.connecte) { entrerAppli(etat.connecte, a); return; }
  document.title = (statut ? t('wiz.titre_page') : t('cnx.titre')) + ' — konfora';
  if (statut) ecranAssistant(plein, statut, { methodes: etat, surFin: (moi, vers) => entrerAppli(moi, vers || a) });
  else ecranConnexion(plein, etat, { ancre: a, expiree, surConnecte: moi => entrerAppli(moi, a) });
}
function demarrer() {
  traduirePage();
  const q = $('#tb-q');
  const indice = () => $('#tb-search').classList.toggle('rempli', !!q.value);
  q.addEventListener('input', indice);
  $('#tb-search').addEventListener('submit', ev => { ev.preventDefault(); const v = q.value.trim(); location.hash = ancre('findings', { q: v }); });
  $('#nav-toggle').addEventListener('click', () => { const on = !document.body.classList.contains('nav-open'); document.body.classList.toggle('nav-open', on); $('#nav-scrim').hidden = !on; });
  $('#nav-scrim').addEventListener('click', fermerNavMobile);
  $('#nav-maj').addEventListener('click', () => { location.hash = '#/updates'; });
  $('#tb-user').addEventListener('click', ev => { ev.stopPropagation(); basculerMenu(); });
  $('#menu-user').addEventListener('click', ev => {
    ev.stopPropagation();
    const b = ev.target.closest('[data-act]');
    if (!b) return;
    basculerMenu(false);
    if (b.dataset.act === 'deconnexion') deconnecterSocle();
    else if (b.dataset.act === 'compte') ouvrirMonCompte();
    else if (b.dataset.act === 'apropos') location.hash = '#/about';
  });
  document.addEventListener('click', () => { if (!$('#menu-user').hidden) basculerMenu(false); });
  document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && !$('#menu-user').hidden) { basculerMenu(false); $('#tb-user').focus(); } });
  const meta = () => { const m = document.querySelector('meta[name="color-scheme"]'); if (m) m.setAttribute('content', kyTheme.actuel() === 'clair' ? 'light' : 'dark'); };
  kyTheme.surChangement(meta); meta();
  const erreur = new URLSearchParams(location.search).get('erreur');
  if (erreur !== null) { ERREUR_RETOUR = erreur; history.replaceState(null, '', location.pathname + location.hash); }
  afficherAcces();
}

window.KONFORA = { sessionPerdue };
document.addEventListener('DOMContentLoaded', demarrer);
})();
