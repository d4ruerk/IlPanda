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
        code: "it",
        name: "Italiano",
        builtin: true,
    },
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
        code: "ru",
        name: "Russo",
        builtin: false,
    },
    PackCatalogItem {
        code: "ja",
        name: "Giapponese",
        builtin: false,
    },
    PackCatalogItem {
        code: "hi",
        name: "Indiano (Hindi)",
        builtin: false,
    },
    PackCatalogItem {
        code: "ar",
        name: "Arabo",
        builtin: false,
    },
    PackCatalogItem {
        code: "zh",
        name: "Cinese",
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
        "it" => Some("it"),
        "en" => Some("en"),
        "es" => Some("es"),
        "fr" => Some("fr"),
        "de" => Some("de"),
        "ru" => Some("ru"),
        "ja" => Some("ja"),
        "hi" => Some("hi"),
        "ar" => Some("ar"),
        "zh" => Some("zh"),
        "pt" => Some("pt"),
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
        "ru" => (
            "Russo",
            &[
                ("войти", "accedi", "sign in"),
                ("регистрация", "registrati", "sign up"),
                ("поиск", "cerca", "search"),
                ("настройки", "impostazioni", "settings"),
                ("главная", "pagina iniziale", "home"),
                ("новости", "notizie", "news"),
                ("технологии", "tecnologia", "technology"),
                ("наука", "scienza", "science"),
                ("мир", "mondo", "world"),
                ("безопасность", "sicurezza", "security"),
                ("конфиденциальность", "privacy", "privacy"),
                ("скачать", "scarica", "download"),
                ("сохранить", "salva", "save"),
                ("закрыть", "chiudi", "close"),
                ("отмена", "annulla", "cancel"),
                ("удалить", "elimina", "delete"),
                ("читать далее", "leggi di piu", "read more"),
                ("узнать больше", "scopri di piu", "learn more"),
                ("язык", "lingua", "language"),
                ("проект", "progetto", "project"),
                ("версия", "versione", "version"),
                ("страница", "pagina", "page"),
                ("пользователь", "utente", "user"),
                ("спасибо", "grazie", "thanks"),
                ("новый", "nuovo", "new"),
                ("все", "tutti", "all"),
                ("поддержка", "supporto", "support"),
                ("документация", "documentazione", "documentation"),
                ("меню", "menu", "menu"),
                ("о нас", "informazioni", "about"),
                ("контакты", "contatti", "contact"),
                ("помощь", "aiuto", "help"),
                ("память", "memoria", "memory"),
                ("система", "sistema", "system"),
                ("файл", "file", "file"),
                ("данные", "dati", "data"),
                ("ошибка", "errore", "error"),
                ("загрузка", "caricamento", "loading"),
                ("профиль", "profilo", "profile"),
                ("браузер", "browser", "browser"),
            ],
        ),
        "ja" => (
            "Giapponese",
            &[
                ("ログイン", "accedi", "sign in"),
                ("登録", "registrati", "sign up"),
                ("検索", "cerca", "search"),
                ("設定", "impostazioni", "settings"),
                ("ホーム", "pagina iniziale", "home"),
                ("ニュース", "notizie", "news"),
                ("テクノロジー", "tecnologia", "technology"),
                ("科学", "scienza", "science"),
                ("世界", "mondo", "world"),
                ("セキュリティ", "sicurezza", "security"),
                ("プライバシー", "privacy", "privacy"),
                ("ダウンロード", "scarica", "download"),
                ("保存", "salva", "save"),
                ("閉じる", "chiudi", "close"),
                ("キャンセル", "annulla", "cancel"),
                ("削除", "elimina", "delete"),
                ("続きを読む", "leggi di piu", "read more"),
                ("詳細", "scopri di piu", "learn more"),
                ("言語", "lingua", "language"),
                ("プロジェクト", "progetto", "project"),
                ("バージョン", "versione", "version"),
                ("ページ", "pagina", "page"),
                ("ユーザー", "utente", "user"),
                ("ありがとう", "grazie", "thanks"),
                ("新しい", "nuovo", "new"),
                ("すべて", "tutti", "all"),
                ("サポート", "supporto", "support"),
                ("ドキュメント", "documentazione", "documentation"),
                ("メニュー", "menu", "menu"),
                ("概要", "panoramica", "overview"),
                ("お問い合わせ", "contatti", "contact"),
                ("ヘルプ", "aiuto", "help"),
                ("メモリ", "memoria", "memory"),
                ("システム", "sistema", "system"),
                ("ファイル", "file", "file"),
                ("データ", "dati", "data"),
                ("エラー", "errore", "error"),
                ("読み込み中", "caricamento", "loading"),
                ("プロフィール", "profilo", "profile"),
                ("ブラウザ", "browser", "browser"),
            ],
        ),
        "hi" => (
            "Indiano (Hindi)",
            &[
                ("लॉग इन", "accedi", "sign in"),
                ("साइन इन", "accedi", "sign in"),
                ("रजिस्टर", "registrati", "sign up"),
                ("खोजें", "cerca", "search"),
                ("सेटिंग्स", "impostazioni", "settings"),
                ("होम", "pagina iniziale", "home"),
                ("समाचार", "notizie", "news"),
                ("प्रौद्योगिकी", "tecnologia", "technology"),
                ("विज्ञान", "scienza", "science"),
                ("दुनिया", "mondo", "world"),
                ("सुरक्षा", "sicurezza", "security"),
                ("गोपनीयता", "privacy", "privacy"),
                ("डाउनलोड", "scarica", "download"),
                ("सहेजें", "salva", "save"),
                ("बंद करें", "chiudi", "close"),
                ("रद्द करें", "annulla", "cancel"),
                ("हटाएं", "elimina", "delete"),
                ("अधिक पढ़ें", "leggi di piu", "read more"),
                ("अधिक जानें", "scopri di piu", "learn more"),
                ("भाषा", "lingua", "language"),
                ("परियोजना", "progetto", "project"),
                ("संस्करण", "versione", "version"),
                ("पृष्ठ", "pagina", "page"),
                ("उपयोगकर्ता", "utente", "user"),
                ("धन्यवाद", "grazie", "thanks"),
                ("नया", "nuovo", "new"),
                ("सभी", "tutti", "all"),
                ("सहायता", "supporto", "support"),
                ("दस्तावेज़", "documentazione", "documentation"),
                ("मेन्यू", "menu", "menu"),
                ("परिचय", "panoramica", "overview"),
                ("संपर्क", "contatti", "contact"),
                ("मदद", "aiuto", "help"),
                ("मेमोरी", "memoria", "memory"),
                ("सिस्टम", "sistema", "system"),
                ("फ़ाइल", "file", "file"),
                ("डेटा", "dati", "data"),
                ("त्रुटि", "errore", "error"),
                ("लोड हो रहा है", "caricamento", "loading"),
                ("प्रोफ़ाइल", "profilo", "profile"),
            ],
        ),
        "ar" => (
            "Arabo",
            &[
                ("تسجيل الدخول", "accedi", "sign in"),
                ("إنشاء حساب", "registrati", "sign up"),
                ("بحث", "cerca", "search"),
                ("الإعدادات", "impostazioni", "settings"),
                ("الرئيسية", "pagina iniziale", "home"),
                ("الأخبار", "notizie", "news"),
                ("التكنولوجيا", "tecnologia", "technology"),
                ("العلوم", "scienza", "science"),
                ("العالم", "mondo", "world"),
                ("الأمان", "sicurezza", "security"),
                ("الخصوصية", "privacy", "privacy"),
                ("تحميل", "scarica", "download"),
                ("حفظ", "salva", "save"),
                ("إغلاق", "chiudi", "close"),
                ("إلغاء", "annulla", "cancel"),
                ("حذف", "elimina", "delete"),
                ("اقرأ المزيد", "leggi di piu", "read more"),
                ("اعرف المزيد", "scopri di piu", "learn more"),
                ("اللغة", "lingua", "language"),
                ("المشروع", "progetto", "project"),
                ("الإصدار", "versione", "version"),
                ("صفحة", "pagina", "page"),
                ("المستخدم", "utente", "user"),
                ("شكرا", "grazie", "thanks"),
                ("جديد", "nuovo", "new"),
                ("الكل", "tutti", "all"),
                ("الدعم", "supporto", "support"),
                ("التوثيق", "documentazione", "documentation"),
                ("القائمة", "menu", "menu"),
                ("حول", "informazioni", "about"),
                ("اتصل بنا", "contatti", "contact"),
                ("مساعدة", "aiuto", "help"),
                ("الذاكرة", "memoria", "memory"),
                ("النظام", "sistema", "system"),
                ("ملف", "file", "file"),
                ("البيانات", "dati", "data"),
                ("خطأ", "errore", "error"),
                ("جار التحميل", "caricamento", "loading"),
                ("الملف الشخصي", "profilo", "profile"),
                ("المتصفح", "browser", "browser"),
            ],
        ),
        "zh" => (
            "Cinese",
            &[
                ("登录", "accedi", "sign in"),
                ("注册", "registrati", "sign up"),
                ("搜索", "cerca", "search"),
                ("设置", "impostazioni", "settings"),
                ("首页", "pagina iniziale", "home"),
                ("新闻", "notizie", "news"),
                ("科技", "tecnologia", "technology"),
                ("科学", "scienza", "science"),
                ("世界", "mondo", "world"),
                ("安全", "sicurezza", "security"),
                ("隐私", "privacy", "privacy"),
                ("下载", "scarica", "download"),
                ("保存", "salva", "save"),
                ("关闭", "chiudi", "close"),
                ("取消", "annulla", "cancel"),
                ("删除", "elimina", "delete"),
                ("阅读更多", "leggi di piu", "read more"),
                ("了解更多", "scopri di piu", "learn more"),
                ("语言", "lingua", "language"),
                ("项目", "progetto", "project"),
                ("版本", "versione", "version"),
                ("页面", "pagina", "page"),
                ("用户", "utente", "user"),
                ("谢谢", "grazie", "thanks"),
                ("新", "nuovo", "new"),
                ("全部", "tutti", "all"),
                ("支持", "supporto", "support"),
                ("文档", "documentazione", "documentation"),
                ("菜单", "menu", "menu"),
                ("关于", "informazioni", "about"),
                ("联系我们", "contatti", "contact"),
                ("帮助", "aiuto", "help"),
                ("内存", "memoria", "memory"),
                ("系统", "sistema", "system"),
                ("文件", "file", "file"),
                ("数据", "dati", "data"),
                ("错误", "errore", "error"),
                ("加载中", "caricamento", "loading"),
                ("个人资料", "profilo", "profile"),
                ("浏览器", "browser", "browser"),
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

    /// Lightweight offline language detector supporting Latin stopwords and Unicode scripts
    /// (`ru` Cyrillic, `ja` Kana, `zh` CJK, `hi` Devanagari, `ar` Arabic).
    pub fn detect_language(sample: &str) -> &'static str {
        let mut cyr = 0usize;
        let mut kana = 0usize;
        let mut cjk = 0usize;
        let mut dev = 0usize;
        let mut ara = 0usize;
        for ch in sample.chars().take(1200) {
            match ch as u32 {
                0x0400..=0x04FF => cyr += 1,
                0x3040..=0x30FF => kana += 1,
                0x4E00..=0x9FFF => cjk += 1,
                0x0900..=0x097F => dev += 1,
                0x0600..=0x06FF => ara += 1,
                _ => {}
            }
        }
        if kana >= 2 {
            return "ja";
        }
        if cjk >= 2 {
            return "zh";
        }
        if cyr >= 3 {
            return "ru";
        }
        if dev >= 3 {
            return "hi";
        }
        if ara >= 3 {
            return "ar";
        }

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

    /// Translates a batch of visible text strings via the free MyMemory HTTPS API (system `curl`,
    /// no API key, no shell interpolation) for full-page natural translation. Falls back cleanly
    /// if offline or rate-limited so the caller can use the built-in local dictionary packs.
    pub fn translate_batch_online(
        texts: &[String],
        source_lang: &str,
        target_lang: &str,
    ) -> Result<Vec<String>, String> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let target = sanitize_lang_code(target_lang).unwrap_or("it").to_string();
        let src = sanitize_lang_code(source_lang)
            .unwrap_or("autodetect")
            .to_string();
        if src == target {
            return Ok(texts.to_vec());
        }
        // Pack multiple text nodes into one request separated by a unique sentinel
        let sep = "\n⟦IP⟧\n";
        let joined = texts.join(sep);
        let q_encoded: String = joined
            .bytes()
            .flat_map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    vec![b as char]
                }
                b' ' => vec!['+'],
                _ => format!("%{:02X}", b).chars().collect(),
            })
            .collect();
        let langpair = format!("{src}|{target}");
        let url = format!(
            "https://api.mymemory.translated.net/get?q={q_encoded}&langpair={langpair}&de=ilpanda@noreply.local"
        );
        let output = std::process::Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-time",
                "8",
                "-H",
                "User-Agent: IlPanda/1.1.4",
                &url,
            ])
            .output()
            .map_err(|e| format!("curl unavailable: {e}"))?;
        if !output.status.success() {
            return Err(format!("HTTP error: {:?}", output.status.code()));
        }
        let val: serde_json::Value =
            serde_json::from_slice(&output.stdout).map_err(|e| format!("invalid JSON: {e}"))?;
        let translated = val
            .get("responseData")
            .and_then(|d| d.get("translatedText"))
            .and_then(|t| t.as_str())
            .ok_or_else(|| "missing translatedText".to_string())?;
        let parts: Vec<String> = translated
            .split("⟦IP⟧")
            .map(|s| s.trim().to_string())
            .collect();
        if parts.len() != texts.len() {
            return Err("segment count mismatch".to_string());
        }
        Ok(parts)
    }

    /// Builds a self-contained, URL-preserving DOM TreeWalker translator script.
    /// Preserves layout & SPA listeners, translates text nodes + placeholder/title/aria-label,
    /// supports lossless `WeakMap` restore, debounced SPA `MutationObserver`, Liquid Glass status bar,
    /// and optional IPC full-page batch translation (`ilpandaTranslate`).
    pub fn generate_in_place_translator_js(&self, target_lang: &str, auto_detect: bool) -> String {
        self.generate_in_place_translator_js_with_mode(target_lang, auto_detect, false)
    }

    pub fn generate_in_place_translator_js_with_mode(
        &self,
        target_lang: &str,
        auto_detect: bool,
        allow_online_ipc: bool,
    ) -> String {
        let target_code = sanitize_lang_code(target_lang).unwrap_or("it").to_string();
        let packs_json = self.export_packs_json_for_target(&target_code);
        let auto_flag = if auto_detect { "true" } else { "false" };
        let ipc_flag = if allow_online_ipc { "true" } else { "false" };

        format!(
            r##"(function(){{
  var TARGET = "{target}";
  var AUTO = {auto_flag};
  var USE_IPC = {ipc_flag};
  var PACKS = {packs_json};
  var SKIP = {{SCRIPT:1,STYLE:1,CODE:1,PRE:1,TEXTAREA:1,INPUT:1,SELECT:1,OPTION:1,SVG:1,NOSCRIPT:1,MATH:1}};
  var STATE_KEY = "__ilpandaTxState";
  var st = (typeof globalThis === "object" ? globalThis : window)[STATE_KEY];
  if (!st) {{
    st = {{ orig: new WeakMap(), attrs: new WeakMap(), seen: new WeakSet(), pending: {{}}, seq: 0, active: false, mo: null }};
    try {{ Object.defineProperty(globalThis, STATE_KEY, {{ value: st, enumerable: false, configurable: true }}); }} catch (_) {{ window[STATE_KEY] = st; }}
  }}

  window.__ilpandaTxApply = function(reqId, translatedArr, ok) {{
    var entry = st.pending[reqId];
    if (!entry) return;
    delete st.pending[reqId];
    if (ok && Array.isArray(translatedArr) && translatedArr.length === entry.items.length) {{
      for (var i = 0; i < entry.items.length; i++) {{
        var it = entry.items[i];
        var next = translatedArr[i];
        if (!next || typeof next !== "string") continue;
        if (it.kind === "text") it.node.nodeValue = it.lead + next + it.trail;
        else if (it.kind === "attr") it.node.setAttribute(it.attr, next);
      }}
      st.doneCount = (st.doneCount || 0) + entry.items.length;
      updateBannerText("Tradotto (" + entry.src.toUpperCase() + " \u2192 " + TARGET.toUpperCase() + ", " + st.doneCount + " elementi)");
    }}
  }};

  function detectLang() {{
    if (AUTO) {{
      var htmlLang = ((document.documentElement && document.documentElement.lang) || "").toLowerCase().slice(0,2);
      if (htmlLang && /^(it|en|es|fr|de|ru|ja|hi|ar|zh|pt)$/.test(htmlLang)) return htmlLang;
    }}
    var rawTxt = ((document.body && document.body.innerText) || "").slice(0, 1600);
    if (/[\u3040-\u30ff]/.test(rawTxt)) return "ja";
    if (/[\u4e00-\u9fff]/.test(rawTxt)) return "zh";
    if (/[\u0400-\u04ff]/.test(rawTxt)) return "ru";
    if (/[\u0900-\u097f]/.test(rawTxt)) return "hi";
    if (/[\u0600-\u06ff]/.test(rawTxt)) return "ar";
    var txt = (" " + rawTxt.toLowerCase() + " ");
    var scores = {{
      en: [" the ", " and ", " with ", " that ", " from ", " this ", " for ", " are "],
      it: [" il ", " la ", " che ", " per ", " con ", " della ", " degli ", " sono "],
      es: [" el ", " los ", " las ", " para ", " una ", " del ", " que "],
      fr: [" le ", " les ", " des ", " pour ", " avec ", " dans ", " est "],
      de: [" der ", " die ", " das ", " und ", " mit ", " ist ", " den "],
      pt: [" os ", " das ", " para ", " com ", " uma ", " que ", " dos "]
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
    var b = document.getElementById("__ilpanda_translate_bar");
    if (b && b.parentNode) b.parentNode.removeChild(b);
  }}

  function updateBannerText(txt) {{
    var lbl = document.getElementById("__ilpanda_translate_lbl");
    if (lbl) lbl.textContent = txt;
  }}

  function restoreOriginal() {{
    if (st.mo) {{ st.mo.disconnect(); st.mo = null; }}
    if (document.body) {{
      var w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
      var n;
      while ((n = w.nextNode())) {{
        var orig = st.orig.get(n);
        if (orig !== undefined) n.nodeValue = orig;
      }}
      var attrEls = document.querySelectorAll("[placeholder],[title],[aria-label]");
      for (var i = 0; i < attrEls.length; i++) {{
        var el = attrEls[i];
        var saved = st.attrs.get(el);
        if (saved) {{
          Object.keys(saved).forEach(function(k) {{ el.setAttribute(k, saved[k]); }});
        }}
      }}
    }}
    st.seen = new WeakSet();
    st.pending = {{}};
    st.doneCount = 0;
    st.active = false;
    removeBanner();
  }}

  function showBanner(msg) {{
    removeBanner();
    var bar = document.createElement("div");
    bar.id = "__ilpanda_translate_bar";
    bar.className = "notranslate";
    bar.setAttribute("translate", "no");
    bar.style.cssText = "position:fixed;bottom:18px;right:18px;z-index:2147483647;display:flex;align-items:center;gap:10px;" +
      "background:rgba(18,20,30,0.82);backdrop-filter:blur(22px) saturate(170%);-webkit-backdrop-filter:blur(22px) saturate(170%);" +
      "color:#F3F5FC;border:1px solid rgba(255,255,255,0.18);border-radius:999px;padding:8px 14px;" +
      "box-shadow:0 12px 32px rgba(0,0,0,0.42);font:600 12px/1.3 system-ui,-apple-system,sans-serif;";
    var lbl = document.createElement("span");
    lbl.id = "__ilpanda_translate_lbl";
    lbl.textContent = msg;
    var btnOrig = document.createElement("button");
    btnOrig.textContent = "Originale";
    btnOrig.style.cssText = "background:rgba(123,140,255,0.22);color:#E5E9FF;border:1px solid rgba(123,140,255,0.45);border-radius:999px;padding:4px 11px;cursor:pointer;font-size:11px;font-weight:700;";
    btnOrig.onclick = restoreOriginal;
    var btnClose = document.createElement("button");
    btnClose.textContent = "\u00d7";
    btnClose.style.cssText = "background:transparent;color:#A5AEC4;border:none;cursor:pointer;font-size:16px;line-height:1;padding:0 4px;";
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
    showBanner("Pagina gi\u00e0 in " + TARGET.toUpperCase());
    return;
  }}

  var dict = PACKS[srcLang] || PACKS["en"] || {{}};
  var phrases = Object.keys(dict).sort(function(a,b) {{ return b.length - a.length; }});
  var compiled = phrases.map(function(p) {{
    var esc = p.replace(/[.*+?^${{}}()|[\]\\]/g, "\\$&");
    var isAscii = /^[\x00-\x7f]+$/.test(p);
    return {{
      re: new RegExp(isAscii ? ("\\b" + esc + "\\b") : esc, "gi"),
      rep: dict[p]
    }};
  }});

  function shouldSkipEl(p) {{
    if (!p || SKIP[p.tagName] || p.isContentEditable) return true;
    if (p.closest && p.closest("#__ilpanda_translate_bar,#__ilpanda_reader_host,#__ilpanda_drm_notice,.notranslate,[translate='no']")) return true;
    return false;
  }}

  function translatePass() {{
    if (!document.body) return;
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {{
      acceptNode: function(node) {{
        if (st.seen.has(node)) return NodeFilter.FILTER_REJECT;
        var p = node.parentElement;
        if (shouldSkipEl(p)) return NodeFilter.FILTER_REJECT;
        var v = node.nodeValue || "";
        if (!v.trim() || v.trim().length < 2) return NodeFilter.FILTER_REJECT;
        if (/^[\d\s.,:/+%$€£-]+$/.test(v.trim())) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }}
    }});

    var nodes = [], cur;
    while ((cur = walker.nextNode())) nodes.push(cur);

    var ipcQueue = [];
    for (var i = 0; i < nodes.length; i++) {{
      var n = nodes[i];
      st.seen.add(n);
      if (!st.orig.has(n)) st.orig.set(n, n.nodeValue);
      var orig = st.orig.get(n);
      // Instant local dictionary pass (works 100% offline too)
      if (compiled.length) {{
        var rep = translateSentence(orig, compiled);
        if (rep !== orig) {{
          n.nodeValue = rep;
          st.doneCount = (st.doneCount || 0) + 1;
        }}
      }}
      if (USE_IPC && window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaTranslate) {{
        var lead = (orig.match(/^\s*/) || [""])[0];
        var trail = (orig.match(/\s*$/) || [""])[0];
        var core = orig.trim();
        if (core.length >= 2 && core.length <= 420) {{
          ipcQueue.push({{ kind: "text", node: n, lead: lead, trail: trail, text: core }});
        }}
      }}
    }}

    var attrEls = document.querySelectorAll("input[placeholder],textarea[placeholder],[title],[aria-label]");
    for (var a = 0; a < attrEls.length; a++) {{
      var el = attrEls[a];
      if (shouldSkipEl(el) || st.attrs.has(el)) continue;
      var saved = {{}};
      ["placeholder", "title", "aria-label"].forEach(function(k) {{
        var val = el.getAttribute(k);
        if (!val || !val.trim()) return;
        saved[k] = val;
        if (compiled.length) {{
          var rep = translateSentence(val, compiled);
          if (rep !== val) {{ el.setAttribute(k, rep); st.doneCount = (st.doneCount || 0) + 1; }}
        }}
        if (USE_IPC && val.trim().length <= 180) {{
          ipcQueue.push({{ kind: "attr", node: el, attr: k, text: val.trim() }});
        }}
      }});
      if (Object.keys(saved).length) st.attrs.set(el, saved);
    }}

    if (USE_IPC && ipcQueue.length && window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.ilpandaTranslate) {{
      var chunk = [];
      var chunkLen = 0;
      var maxBatches = 10;
      var sent = 0;
      var flush = function() {{
        if (!chunk.length || sent >= maxBatches) return;
        sent++;
        var reqId = "tx-" + (++st.seq);
        st.pending[reqId] = {{ items: chunk, src: srcLang }};
        var texts = chunk.map(function(it) {{ return it.text; }});
        try {{
          window.webkit.messageHandlers.ilpandaTranslate.postMessage(JSON.stringify({{
            id: reqId,
            source: srcLang,
            target: TARGET,
            texts: texts
          }}));
        }} catch (_) {{}}
        chunk = [];
        chunkLen = 0;
      }};
      for (var q = 0; q < ipcQueue.length; q++) {{
        var item = ipcQueue[q];
        if (chunk.length >= 16 || chunkLen + item.text.length > 360) flush();
        chunk.push(item);
        chunkLen += item.text.length + 8;
      }}
      flush();
    }}
  }}

  st.doneCount = 0;
  st.active = true;
  showBanner((USE_IPC ? "Traduzione in corso (" : "Tradotto localmente (") + srcLang.toUpperCase() + " \u2192 " + TARGET.toUpperCase() + ")...");
  translatePass();
  updateBannerText("Tradotto (" + srcLang.toUpperCase() + " \u2192 " + TARGET.toUpperCase() + ", " + st.doneCount + " elementi)");

  var moTimer = null;
  st.mo = new MutationObserver(function() {{
    if (!st.active || moTimer) return;
    moTimer = setTimeout(function() {{ moTimer = null; translatePass(); }}, 600);
  }});
  if (document.body) st.mo.observe(document.body, {{ childList: true, subtree: true }});
}})();"##,
            target = target_code,
            auto_flag = auto_flag,
            ipc_flag = ipc_flag,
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
        // Verify all 10 requested languages exist and non-builtin packs install cleanly
        for code in ["it", "en", "es", "fr", "de", "ru", "ja", "hi", "ar", "zh"] {
            assert!(
                mgr.list_packs().iter().any(|p| p.code == code),
                "missing language pack {code}"
            );
            if code != "it" && code != "en" {
                mgr.install_pack(code).unwrap();
                mgr.uninstall_pack(code).unwrap();
            }
        }
        assert_eq!(
            LocalTranslatorManager::detect_language("Новости и технологии"),
            "ru"
        );
        assert_eq!(
            LocalTranslatorManager::detect_language("ニュースと設定"),
            "ja"
        );
        assert_eq!(
            LocalTranslatorManager::detect_language("समाचार और सुरक्षा"),
            "hi"
        );
        assert_eq!(
            LocalTranslatorManager::detect_language("الأخبار والإعدادات"),
            "ar"
        );
        assert_eq!(
            LocalTranslatorManager::detect_language("新闻与科技设置"),
            "zh"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
