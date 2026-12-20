//! Local Privacy-Preserving In-Place Web Page Translator
//!
//! - Auto-detects page language locally (`en`, `it`, `es`, `fr`, `de`, `pt`)
//! - Never alters URLs or redirects traffic through third-party proxies
//! - Translates visible DOM Text nodes in-place via `TreeWalker` without breaking layouts/SPAs
//! - English (`en`) is built-in and pre-installed by default; extra language packs can be installed/removed
//!
//! Copyright (C) 2026 d4ruerk <https://github.com/d4ruerk/IlPanda>
//! Licensed under the GNU General Public License v3.0.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanguagePackInfo {
    pub code: String,
    pub name: String,
    pub installed: bool,
    pub builtin: bool,
    pub entries_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredLanguagePack {
    pub code: String,
    pub name: String,
    /// Map of normalized foreign phrase/word -> Italian translation
    pub to_it: BTreeMap<String, String>,
    /// Map of normalized foreign phrase/word -> English translation
    pub to_en: BTreeMap<String, String>,
}

struct PackCatalogItem {
    code: &'static str,
    name: &'static str,
    builtin: bool,
}

const CATALOG: &[PackCatalogItem] = &[
    PackCatalogItem {
        code: "en",
        name: "Inglese",
        builtin: true,
    },
    PackCatalogItem {
        code: "es",
        name: "Spagnolo",
        builtin: false,
    },
    PackCatalogItem {
        code: "fr",
        name: "Francese",
        builtin: false,
    },
    PackCatalogItem {
        code: "de",
        name: "Tedesco",
        builtin: false,
    },
    PackCatalogItem {
        code: "pt",
        name: "Portoghese",
        builtin: false,
    },
];

fn sanitize_lang_code(raw: &str) -> Option<&'static str> {
    match raw.trim().to_lowercase().as_str() {
        "en" => Some("en"),
        "es" => Some("es"),
        "fr" => Some("fr"),
        "de" => Some("de"),
        "pt" => Some("pt"),
        "it" => Some("it"),
        _ => None,
    }
}

fn builtin_english_pack() -> StoredLanguagePack {
    let pairs: &[(&str, &str)] = &[
        // Common UI, navigation & web article phrases/words (EN -> IT)
        ("sign in", "accedi"),
        ("log in", "accedi"),
        ("sign up", "registrati"),
        ("create account", "crea account"),
        ("learn more", "scopri di piu"),
        ("read more", "leggi di piu"),
        ("get started", "inizia"),
        ("download", "scarica"),
        ("settings", "impostazioni"),
        ("privacy policy", "informativa privacy"),
        ("terms of service", "termini di servizio"),
        ("open source", "open source"),
        ("home", "pagina iniziale"),
        ("search", "cerca"),
        ("menu", "menu"),
        ("about", "informazioni"),
        ("contact", "contatti"),
        ("support", "supporto"),
        ("documentation", "documentazione"),
        ("news", "notizie"),
        ("articles", "articoli"),
        ("features", "funzionalita"),
        ("security", "sicurezza"),
        ("performance", "prestazioni"),
        ("releases", "rilasci"),
        ("version", "versione"),
        ("latest", "piu recente"),
        ("next", "avanti"),
        ("previous", "indietro"),
        ("save", "salva"),
        ("cancel", "annulla"),
        ("close", "chiudi"),
        ("delete", "elimina"),
        ("install", "installa"),
        ("update", "aggiorna"),
        ("overview", "panoramica"),
        ("examples", "esempi"),
        ("getting started", "primi passi"),
        ("quick start", "avvio rapido"),
        ("what's new", "novita"),
        ("welcome", "benvenuto"),
        ("subscribe", "iscriviti"),
        ("share", "condividi"),
        ("comments", "commenti"),
        ("loading", "caricamento"),
        ("error", "errore"),
        ("success", "completato"),
        ("warning", "avviso"),
        ("the", "il"),
        ("and", "e"),
        ("with", "con"),
        ("for", "per"),
        ("from", "da"),
        ("that", "che"),
        ("this", "questo"),
        ("your", "tuo"),
        ("you", "tu"),
        ("are", "sono"),
        ("is", "e"),
        ("can", "puo"),
        ("more", "piu"),
        ("new", "nuovo"),
        ("all", "tutti"),
        ("free", "gratuito"),
        ("browser", "browser"),
        ("page", "pagina"),
        ("website", "sito web"),
        ("user", "utente"),
        ("profile", "profilo"),
        ("password", "password"),
        ("language", "lingua"),
        ("today", "oggi"),
        ("yesterday", "ieri"),
        ("world", "mondo"),
        ("technology", "tecnologia"),
        ("science", "scienza"),
        ("community", "comunita"),
        ("project", "progetto"),
        ("license", "licenza"),
        ("system", "sistema"),
        ("memory", "memoria"),
        ("fast", "veloce"),
        ("simple", "semplice"),
        ("private", "privato"),
        ("built", "costruito"),
        ("written", "scritto"),
        ("data", "dati"),
        ("files", "file"),
        ("help", "aiuto"),
        ("how to", "come"),
    ];
    let mut to_it = BTreeMap::new();
    let mut to_en = BTreeMap::new();
    for (en, it) in pairs {
        to_it.insert((*en).to_string(), (*it).to_string());
        to_en.insert((*it).to_string(), (*en).to_string());
    }
    StoredLanguagePack {
        code: "en".to_string(),
        name: "Inglese".to_string(),
        to_it,
        to_en,
    }
}

fn curated_extra_pack(code: &str) -> Option<StoredLanguagePack> {
    let (name, rows): (&str, &[(&str, &str, &str)]) = match code {
        "es" => (
            "Spagnolo",
            &[
                ("iniciar sesion", "accedi", "sign in"),
                ("registrarse", "registrati", "sign up"),
                ("buscar", "cerca", "search"),
                ("configuracion", "impostazioni", "settings"),
                ("inicio", "pagina iniziale", "home"),
                ("noticias", "notizie", "news"),
                ("tecnologia", "tecnologia", "technology"),
                ("ciencia", "scienza", "science"),
                ("mundo", "mondo", "world"),
                ("seguridad", "sicurezza", "security"),
                ("privacidad", "privacy", "privacy"),
                ("descargar", "scarica", "download"),
                ("guardar", "salva", "save"),
                ("cerrar", "chiudi", "close"),
                ("leer mas", "leggi di piu", "read more"),
                ("mas informacion", "scopri di piu", "learn more"),
                ("idioma", "lingua", "language"),
                ("proyecto", "progetto", "project"),
                ("version", "versione", "version"),
                ("pagina", "pagina", "page"),
                ("usuario", "utente", "user"),
                ("gracias", "grazie", "thanks"),
                ("nuevo", "nuovo", "new"),
                ("todos", "tutti", "all"),
                ("con", "con", "with"),
                ("para", "per", "for"),
                ("desde", "da", "from"),
            ],
        ),
        "fr" => (
            "Francese",
            &[
                ("se connecter", "accedi", "sign in"),
                ("s'inscrire", "registrati", "sign up"),
                ("rechercher", "cerca", "search"),
                ("parametres", "impostazioni", "settings"),
                ("accueil", "pagina iniziale", "home"),
                ("actualites", "notizie", "news"),
                ("technologie", "tecnologia", "technology"),
                ("science", "scienza", "science"),
                ("monde", "mondo", "world"),
                ("securite", "sicurezza", "security"),
                ("confidentialite", "privacy", "privacy"),
                ("telecharger", "scarica", "download"),
                ("enregistrer", "salva", "save"),
                ("fermer", "chiudi", "close"),
                ("lire la suite", "leggi di piu", "read more"),
                ("en savoir plus", "scopri di piu", "learn more"),
                ("langue", "lingua", "language"),
                ("projet", "progetto", "project"),
                ("utilisateur", "utente", "user"),
                ("merci", "grazie", "thanks"),
                ("nouveau", "nuovo", "new"),
                ("tous", "tutti", "all"),
                ("avec", "con", "with"),
                ("pour", "per", "for"),
            ],
        ),
        "de" => (
            "Tedesco",
            &[
                ("anmelden", "accedi", "sign in"),
                ("registrieren", "registrati", "sign up"),
                ("suchen", "cerca", "search"),
                ("einstellungen", "impostazioni", "settings"),
                ("startseite", "pagina iniziale", "home"),
                ("nachrichten", "notizie", "news"),
                ("technologie", "tecnologia", "technology"),
                ("wissenschaft", "scienza", "science"),
                ("welt", "mondo", "world"),
                ("sicherheit", "sicurezza", "security"),
                ("datenschutz", "privacy", "privacy"),
                ("herunterladen", "scarica", "download"),
                ("speichern", "salva", "save"),
                ("schliessen", "chiudi", "close"),
                ("weiterlesen", "leggi di piu", "read more"),
                ("mehr erfahren", "scopri di piu", "learn more"),
                ("sprache", "lingua", "language"),
                ("projekt", "progetto", "project"),
                ("benutzer", "utente", "user"),
                ("danke", "grazie", "thanks"),
                ("neu", "nuovo", "new"),
                ("alle", "tutti", "all"),
                ("mit", "con", "with"),
                ("fur", "per", "for"),
            ],
        ),
        "pt" => (
            "Portoghese",
            &[
                ("entrar", "accedi", "sign in"),
                ("cadastrar", "registrati", "sign up"),
                ("pesquisar", "cerca", "search"),
                ("configuracoes", "impostazioni", "settings"),
                ("inicio", "pagina iniziale", "home"),
                ("noticias", "notizie", "news"),
                ("tecnologia", "tecnologia", "technology"),
                ("ciencia", "scienza", "science"),
                ("mundo", "mondo", "world"),
                ("seguranca", "sicurezza", "security"),
                ("privacidade", "privacy", "privacy"),
                ("baixar", "scarica", "download"),
                ("salvar", "salva", "save"),
                ("fechar", "chiudi", "close"),
                ("leia mais", "leggi di piu", "read more"),
                ("saiba mais", "scopri di piu", "learn more"),
                ("idioma", "lingua", "language"),
                ("projeto", "progetto", "project"),
                ("usuario", "utente", "user"),
                ("obrigado", "grazie", "thanks"),
                ("novo", "nuovo", "new"),
                ("todos", "tutti", "all"),
                ("com", "con", "with"),
                ("para", "per", "for"),
            ],
        ),
        _ => return None,
    };
    let mut to_it = BTreeMap::new();
    let mut to_en = BTreeMap::new();
    for (src, it, en) in rows {
        to_it.insert((*src).to_string(), (*it).to_string());
        to_en.insert((*src).to_string(), (*en).to_string());
    }
    Some(StoredLanguagePack {
        code: code.to_string(),
        name: name.to_string(),
        to_it,
        to_en,
    })
}

pub struct LocalTranslatorManager {
    packs_dir: PathBuf,
}

impl LocalTranslatorManager {
    pub fn new(packs_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&packs_dir);
        Self { packs_dir }
    }

    fn pack_path(&self, code: &str) -> Option<PathBuf> {
        let safe = sanitize_lang_code(code)?;
        Some(self.packs_dir.join(format!("{}.json", safe)))
    }

    pub fn list_packs(&self) -> Vec<LanguagePackInfo> {
        let en = builtin_english_pack();
        let mut out = Vec::with_capacity(CATALOG.len());
        for item in CATALOG {
            if item.builtin {
                out.push(LanguagePackInfo {
                    code: item.code.to_string(),
                    name: item.name.to_string(),
                    installed: true,
                    builtin: true,
                    entries_count: en.to_it.len(),
                });
                continue;
            }
            let path = self.pack_path(item.code);
            let loaded = path
                .as_ref()
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|raw| serde_json::from_str::<StoredLanguagePack>(&raw).ok());
            out.push(LanguagePackInfo {
                code: item.code.to_string(),
                name: item.name.to_string(),
                installed: loaded.is_some(),
                builtin: false,
                entries_count: loaded.map(|p| p.to_it.len()).unwrap_or(0),
            });
        }
        out
    }

    pub fn install_pack(&self, code: &str) -> Result<(), String> {
        let Some(safe) = sanitize_lang_code(code) else {
            return Err("Codice lingua non supportato".to_string());
        };
        if safe == "en" || safe == "it" {
            return Ok(());
        }
        let pack = curated_extra_pack(safe)
            .ok_or_else(|| format!("Pacchetto lingua '{}' non disponibile", safe))?;
        fs::create_dir_all(&self.packs_dir).map_err(|e| e.to_string())?;
        let path = self
            .pack_path(safe)
            .ok_or_else(|| "Percorso pacchetto non valido".to_string())?;
        let json = serde_json::to_string_pretty(&pack).map_err(|e| e.to_string())?;
        fs::write(&path, json).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn uninstall_pack(&self, code: &str) -> Result<(), String> {
        let Some(safe) = sanitize_lang_code(code) else {
            return Err("Codice lingua non supportato".to_string());
        };
        if safe == "en" || safe == "it" {
            return Err("Il pacchetto preinstallato non puo essere rimosso".to_string());
        }
        if let Some(path) = self.pack_path(safe) {
            if Path::new(&path).exists() {
                fs::remove_file(&path).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// Lightweight offline language detector over common stopwords.
    pub fn detect_language(sample: &str) -> &'static str {
        let lower = format!(" {} ", sample.to_lowercase());
        let markers: &[(&str, &[&str])] = &[
            (
                "it",
                &[
                    " il ", " la ", " che ", " per ", " con ", " della ", " gli ",
                ],
            ),
            (
                "en",
                &[
                    " the ", " and ", " with ", " that ", " from ", " this ", " for ",
                ],
            ),
            (
                "es",
                &[
                    " el ", " los ", " las ", " para ", " que ", " una ", " pero ",
                ],
            ),
            (
                "fr",
                &[
                    " le ", " les ", " des ", " pour ", " avec ", " dans ", " est ",
                ],
            ),
            (
                "de",
                &[
                    " der ", " die ", " das ", " und ", " mit ", " ist ", " fur ",
                ],
            ),
            (
                "pt",
                &[
                    " os ", " das ", " para ", " com ", " uma ", " nao ", " que ",
                ],
            ),
        ];
        let mut best = ("en", 0usize);
        for (lang, words) in markers {
            let score = words.iter().filter(|w| lower.contains(**w)).count();
            if score > best.1 {
                best = (*lang, score);
            }
        }
        best.0
    }

    /// Exports installed offline dictionaries targeting `target_lang` as JSON (reused by video subtitles §10.4).
    pub fn export_packs_json_for_target(&self, target_lang: &str) -> String {
        let target = if target_lang.eq_ignore_ascii_case("en") {
            "en"
        } else {
            "it"
        };
        let mut merged_packs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let en_pack = builtin_english_pack();
        merged_packs.insert("en".to_string(), en_pack.to_it.clone());
        merged_packs.insert("it".to_string(), en_pack.to_en);

        for item in CATALOG.iter().filter(|c| !c.builtin) {
            if let Some(path) = self.pack_path(item.code) {
                if let Ok(raw) = fs::read_to_string(path) {
                    if let Ok(pack) = serde_json::from_str::<StoredLanguagePack>(&raw) {
                        let map = if target == "en" {
                            pack.to_en
                        } else {
                            pack.to_it
                        };
                        merged_packs.insert(pack.code, map);
                    }
                }
            }
        }

        serde_json::to_string(&merged_packs).unwrap_or_else(|_| "{}".to_string())
    }

    /// Builds a self-contained, URL-preserving DOM TreeWalker translator script.
    /// Precompiles phrase regexes once outside the DOM walk (IND-03) and keeps state closure-scoped.
    pub fn generate_in_place_translator_js(&self, target_lang: &str, auto_detect: bool) -> String {
        let target = if target_lang.eq_ignore_ascii_case("en") {
            "en"
        } else {
            "it"
        };
        let packs_json = self.export_packs_json_for_target(target);
        let auto_flag = if auto_detect { "true" } else { "false" };

        format!(
            r##"(function(){{
  var TARGET = "{target}";
  var AUTO = {auto_flag};
  var PACKS = {packs_json};
  var SKIP = {{SCRIPT:1,STYLE:1,CODE:1,PRE:1,TEXTAREA:1,INPUT:1,SELECT:1,OPTION:1,SVG:1,NOSCRIPT:1}};
  var STATE_KEY = "__ilpandaTxState";
  var st = (typeof globalThis === "object" ? globalThis : window)[STATE_KEY];
  if (!st) {{
    st = {{ orig: new WeakMap(), active: false }};
    try {{ Object.defineProperty(globalThis, STATE_KEY, {{ value: st, enumerable: false, configurable: true }}); }} catch (_) {{ window[STATE_KEY] = st; }}
  }}

  function detectLang() {{
    if (AUTO) {{
      var htmlLang = ((document.documentElement && document.documentElement.lang) || "").toLowerCase().slice(0,2);
      if (htmlLang && PACKS[htmlLang]) return htmlLang;
    }}
    var txt = (" " + ((document.body && document.body.innerText) || "").slice(0, 1200).toLowerCase() + " ");
    var scores = {{
      en: [" the ", " and ", " with ", " that ", " from ", " this "],
      it: [" il ", " la ", " che ", " per ", " con ", " della "],
      es: [" el ", " los ", " las ", " para ", " una "],
      fr: [" le ", " les ", " des ", " pour ", " avec "],
      de: [" der ", " die ", " das ", " und ", " mit "],
      pt: [" os ", " das ", " para ", " com ", " uma "]
    }};
    var best = "en", bestScore = 0;
    Object.keys(scores).forEach(function(k) {{
      var s = 0;
      scores[k].forEach(function(w) {{ if (txt.indexOf(w) !== -1) s++; }});
      if (s > bestScore) {{ bestScore = s; best = k; }}
    }});
    return best;
  }}

  function matchCase(src, rep) {{
    if (!src) return rep;
    if (src.toUpperCase() === src && src.toLowerCase() !== src) return rep.toUpperCase();
    var first = src.charAt(0);
    if (first === first.toUpperCase() && first !== first.toLowerCase()) {{
      return rep.charAt(0).toUpperCase() + rep.slice(1);
    }}
    return rep;
  }}

  function translateSentence(text, compiled) {{
    var out = text;
    for (var i = 0; i < compiled.length; i++) {{
      var entry = compiled[i];
      out = out.replace(entry.re, function(m) {{ return matchCase(m, entry.rep); }});
    }}
    return out;
  }}

  function removeBanner() {{
    var b = document.getElementById("__ilpanda_tx_bar");
    if (b && b.parentNode) b.parentNode.removeChild(b);
  }}

  function restoreOriginal() {{
    if (!document.body) return;
    var w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
    var n;
    while ((n = w.nextNode())) {{
      var orig = st.orig.get(n);
      if (orig !== undefined) n.nodeValue = orig;
    }}
    st.active = false;
    removeBanner();
  }}

  function showBanner(srcLang, count) {{
    removeBanner();
    var bar = document.createElement("div");
    bar.id = "__ilpanda_tx_bar";
    bar.style.cssText = "position:fixed;top:12px;right:14px;z-index:2147483647;display:flex;align-items:center;gap:10px;background:#191A20;color:#F3F4F6;border:1px solid rgba(123,140,255,0.45);border-radius:10px;padding:7px 12px;font:600 12px/1.3 'Inter',system-ui,sans-serif;";
    var lbl = document.createElement("span");
    lbl.textContent = "Tradotto localmente (" + srcLang.toUpperCase() + " \u2192 " + TARGET.toUpperCase() + ", " + count + ")";
    var btnOrig = document.createElement("button");
    btnOrig.textContent = "Originale";
    btnOrig.style.cssText = "background:#262938;color:#fff;border:1px solid rgba(255,255,255,0.14);border-radius:6px;padding:3px 9px;cursor:pointer;font-size:11px;font-weight:600;";
    btnOrig.onclick = restoreOriginal;
    var btnClose = document.createElement("button");
    btnClose.textContent = "\u00d7";
    btnClose.style.cssText = "background:transparent;color:#9CA3AF;border:none;cursor:pointer;font-size:15px;line-height:1;padding:0 4px;";
    btnClose.onclick = removeBanner;
    bar.appendChild(lbl);
    bar.appendChild(btnOrig);
    bar.appendChild(btnClose);
    document.body && document.body.appendChild(bar);
  }}

  if (st.active) {{
    restoreOriginal();
    return;
  }}

  var srcLang = detectLang();
  if (srcLang === TARGET) {{
    showBanner(srcLang, 0);
    return;
  }}
  var dict = PACKS[srcLang] || PACKS["en"] || {{}};
  var phrases = Object.keys(dict).sort(function(a,b) {{ return b.length - a.length; }});
  if (!document.body || !phrases.length) {{
    showBanner(srcLang, 0);
    return;
  }}
  var compiled = phrases.map(function(p) {{
    return {{
      re: new RegExp("\\b" + p.replace(/[.*+?^${{}}()|[\]\\]/g, "\\$&") + "\\b", "gi"),
      rep: dict[p]
    }};
  }});

  var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {{
    acceptNode: function(node) {{
      var p = node.parentElement;
      if (!p || SKIP[p.tagName] || p.closest("#__ilpanda_tx_bar") || p.isContentEditable) return NodeFilter.FILTER_REJECT;
      if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
      return NodeFilter.FILTER_ACCEPT;
    }}
  }});

  var changed = 0, nodes = [], cur;
  while ((cur = walker.nextNode())) nodes.push(cur);
  for (var i = 0; i < nodes.length; i++) {{
    var n = nodes[i];
    if (!st.orig.has(n)) st.orig.set(n, n.nodeValue);
    var orig = st.orig.get(n);
    var rep = translateSentence(orig, compiled);
    if (rep !== orig) {{
      n.nodeValue = rep;
      changed++;
    }}
  }}
  st.active = true;
  showBanner(srcLang, changed);
}})();"##,
            target = target,
            auto_flag = auto_flag,
            packs_json = packs_json,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_is_preinstalled_and_extra_packs_install_cleanly() {
        let dir = std::env::temp_dir().join(format!("ilpanda-tx-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mgr = LocalTranslatorManager::new(dir.clone());

        let initial = mgr.list_packs();
        let en = initial.iter().find(|p| p.code == "en").unwrap();
        assert!(en.builtin && en.installed && en.entries_count > 30);
        let es_before = initial.iter().find(|p| p.code == "es").unwrap();
        assert!(!es_before.installed);

        assert!(mgr.uninstall_pack("en").is_err());
        mgr.install_pack("es").unwrap();
        let after = mgr.list_packs();
        let es_after = after.iter().find(|p| p.code == "es").unwrap();
        assert!(es_after.installed && es_after.entries_count > 10);

        assert_eq!(
            LocalTranslatorManager::detect_language("The quick browser with privacy and security"),
            "en"
        );
        let js = mgr.generate_in_place_translator_js("it", true);
        assert!(js.contains("TreeWalker"));
        assert!(!js.contains("translate.google"));
        assert!(!js.contains("window.location.href"));

        mgr.uninstall_pack("es").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
