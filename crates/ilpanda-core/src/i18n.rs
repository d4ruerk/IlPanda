// SPDX-License-Identifier: GPL-3.0-or-later
//! Lightweight zero-allocation localization engine for IlPanda across 11 languages.
//!
//! Supported language codes: `it`, `en`, `es`, `fr`, `de`, `ru`, `ja`, `hi`, `ar`, `zh`, `pt`.
//! Automatically detects the OS locale and falls back to English (`en`) when unsupported.

pub const SUPPORTED_UI_LANGUAGES: &[(&str, &str)] = &[
    ("it", "Italiano"),
    ("en", "English"),
    ("es", "Español"),
    ("fr", "Français"),
    ("de", "Deutsch"),
    ("ru", "Русский"),
    ("ja", "日本語"),
    ("hi", "हिन्दी (Hindi)"),
    ("ar", "العربية"),
    ("zh", "中文"),
    ("pt", "Português"),
];

/// Normalizes a locale or language tag (e.g. `it_IT.UTF-8`, `ja-JP`) into one of the
/// 11 supported ISO-639-1 codes, or `None` if unsupported.
pub fn normalize_supported_lang(raw: &str) -> Option<&'static str> {
    let cleaned = raw
        .trim()
        .split(['.', '@', ':'])
        .next()
        .unwrap_or("")
        .split(['_', '-'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match cleaned.as_str() {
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

/// Detects the operating system UI language from standard locale environment variables.
/// Falls back to `"en"` (English) when the locale is unset or unsupported.
pub fn detect_system_language() -> &'static str {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(val) = std::env::var(var) {
            for candidate in val.split(':') {
                if let Some(code) = normalize_supported_lang(candidate) {
                    return code;
                }
            }
        }
    }
    "en"
}

/// Returns the localized UI string for `key` in `lang` (falling back to English, then key).
pub fn t(lang: &str, key: &str) -> &'static str {
    let code = normalize_supported_lang(lang).unwrap_or("en");
    match (code, key) {
        // Onboarding
        ("it", "ob.title") => "Benvenuto in IlPanda",
        ("en", "ob.title") => "Welcome to IlPanda",
        ("es", "ob.title") => "Bienvenido a IlPanda",
        ("fr", "ob.title") => "Bienvenue sur IlPanda",
        ("de", "ob.title") => "Willkommen bei IlPanda",
        ("ru", "ob.title") => "Добро пожаловать в IlPanda",
        ("ja", "ob.title") => "IlPanda へようこそ",
        ("hi", "ob.title") => "IlPanda में आपका स्वागत है",
        ("ar", "ob.title") => "مرحباً بك في IlPanda",
        ("zh", "ob.title") => "欢迎使用 IlPanda",
        ("pt", "ob.title") => "Bem-vindo ao IlPanda",

        ("it", "ob.subtitle") => "Configura il tuo profilo, stile, barre e ricerca.",
        ("en", "ob.subtitle") => "Set up your profile, style, bars, and search engine.",
        ("es", "ob.subtitle") => "Configura tu perfil, estilo, barras y buscador.",
        ("fr", "ob.subtitle") => "Configurez votre profil, style, barres et recherche.",
        ("de", "ob.subtitle") => "Richte Profil, Stil, Leisten und Suchmaschine ein.",
        ("ru", "ob.subtitle") => "Настройте профиль, стиль, панели и поиск.",
        ("ja", "ob.subtitle") => "プロフィール、スタイル、バー、検索を設定します。",
        ("hi", "ob.subtitle") => "अपनी प्रोफ़ाइल, शैली, बार और खोज सेट करें।",
        ("ar", "ob.subtitle") => "أعدّ ملفك الشخصي والمظهر والأشرطة ومحرك البحث.",
        ("zh", "ob.subtitle") => "配置你的个人资料、外观、栏布局和搜索引擎。",
        ("pt", "ob.subtitle") => "Configure seu perfil, estilo, barras e pesquisa.",

        ("it", "ob.name") => "Il tuo nome",
        ("en", "ob.name") => "Your name",
        ("es", "ob.name") => "Tu nombre",
        ("fr", "ob.name") => "Votre nom",
        ("de", "ob.name") => "Dein Name",
        ("ru", "ob.name") => "Ваше имя",
        ("ja", "ob.name") => "あなたの名前",
        ("hi", "ob.name") => "आपका नाम",
        ("ar", "ob.name") => "اسمك",
        ("zh", "ob.name") => "你的名字",
        ("pt", "ob.name") => "Seu nome",

        ("it", "ob.theme") => "Colori e stile",
        ("en", "ob.theme") => "Colors & Style",
        ("es", "ob.theme") => "Colores y estilo",
        ("fr", "ob.theme") => "Couleurs et style",
        ("de", "ob.theme") => "Farben & Stil",
        ("ru", "ob.theme") => "Цвета и стиль",
        ("ja", "ob.theme") => "カラーとスタイル",
        ("hi", "ob.theme") => "रंग और शैली",
        ("ar", "ob.theme") => "الألوان والمظهر",
        ("zh", "ob.theme") => "配色与风格",
        ("pt", "ob.theme") => "Cores e estilo",

        ("it", "ob.layout") => "Disposizione barre e schede",
        ("en", "ob.layout") => "Bars & tabs layout",
        ("es", "ob.layout") => "Diseño de barras y pestañas",
        ("fr", "ob.layout") => "Disposition des barres et onglets",
        ("de", "ob.layout") => "Leisten- & Tab-Layout",
        ("ru", "ob.layout") => "Расположение панелей и вкладок",
        ("ja", "ob.layout") => "バーとタブの配置",
        ("hi", "ob.layout") => "बार और टैब लेआउट",
        ("ar", "ob.layout") => "تخطيط الأشرطة والتبويبات",
        ("zh", "ob.layout") => "栏与标签页布局",
        ("pt", "ob.layout") => "Layout de barras e abas",

        ("it", "ob.layout.side") => "Laterale",
        ("en", "ob.layout.side") => "Sidebar",
        ("es", "ob.layout.side") => "Lateral",
        ("fr", "ob.layout.side") => "Latérale",
        ("de", "ob.layout.side") => "Seitlich",
        ("ru", "ob.layout.side") => "Сбоку",
        ("ja", "ob.layout.side") => "サイドバー",
        ("hi", "ob.layout.side") => "साइडबार",
        ("ar", "ob.layout.side") => "جانبي",
        ("zh", "ob.layout.side") => "侧边栏",
        ("pt", "ob.layout.side") => "Lateral",

        ("it", "ob.layout.horiz") => "Orizzontale",
        ("en", "ob.layout.horiz") => "Horizontal",
        ("es", "ob.layout.horiz") => "Horizontal",
        ("fr", "ob.layout.horiz") => "Horizontale",
        ("de", "ob.layout.horiz") => "Horizontal",
        ("ru", "ob.layout.horiz") => "Горизонтально",
        ("ja", "ob.layout.horiz") => "上部タブ",
        ("hi", "ob.layout.horiz") => "क्षैतिज",
        ("ar", "ob.layout.horiz") => "أفقي",
        ("zh", "ob.layout.horiz") => "顶部横向",
        ("pt", "ob.layout.horiz") => "Horizontal",

        ("it", "ob.search") => "Motore di ricerca",
        ("en", "ob.search") => "Search engine",
        ("es", "ob.search") => "Buscador",
        ("fr", "ob.search") => "Moteur de recherche",
        ("de", "ob.search") => "Suchmaschine",
        ("ru", "ob.search") => "Поисковая система",
        ("ja", "ob.search") => "検索エンジン",
        ("hi", "ob.search") => "खोज इंजन",
        ("ar", "ob.search") => "محرك البحث",
        ("zh", "ob.search") => "搜索引擎",
        ("pt", "ob.search") => "Mecanismo de busca",

        ("it", "ob.import") => "Importa dati (facoltativo)",
        ("en", "ob.import") => "Import data (optional)",
        ("es", "ob.import") => "Importar datos (opcional)",
        ("fr", "ob.import") => "Importer des données (optionnel)",
        ("de", "ob.import") => "Daten importieren (optional)",
        ("ru", "ob.import") => "Импорт данных (необязательно)",
        ("ja", "ob.import") => "データインポート（任意）",
        ("hi", "ob.import") => "डेटा आयात (वैकल्पिक)",
        ("ar", "ob.import") => "استيراد البيانات (اختياري)",
        ("zh", "ob.import") => "导入数据（可选）",
        ("pt", "ob.import") => "Importar dados (opcional)",

        ("it", "ob.later") => "Più tardi",
        ("en", "ob.later") => "Later",
        ("es", "ob.later") => "Más tarde",
        ("fr", "ob.later") => "Plus tard",
        ("de", "ob.later") => "Später",
        ("ru", "ob.later") => "Позже",
        ("ja", "ob.later") => "あとで",
        ("hi", "ob.later") => "बाद में",
        ("ar", "ob.later") => "لاحقاً",
        ("zh", "ob.later") => "稍后",
        ("pt", "ob.later") => "Mais tarde",

        ("it", "ob.start") => "Inizia",
        ("en", "ob.start") => "Get started",
        ("es", "ob.start") => "Empezar",
        ("fr", "ob.start") => "Commencer",
        ("de", "ob.start") => "Starten",
        ("ru", "ob.start") => "Начать",
        ("ja", "ob.start") => "はじめる",
        ("hi", "ob.start") => "शुरू करें",
        ("ar", "ob.start") => "ابدأ",
        ("zh", "ob.start") => "开始使用",
        ("pt", "ob.start") => "Começar",

        // New Tab & Settings
        ("it", "nt.add") => "Aggiungi",
        ("en", "nt.add") => "Add",
        ("es", "nt.add") => "Añadir",
        ("fr", "nt.add") => "Ajouter",
        ("de", "nt.add") => "Hinzufügen",
        ("ru", "nt.add") => "Добавить",
        ("ja", "nt.add") => "追加",
        ("hi", "nt.add") => "जोड़ें",
        ("ar", "nt.add") => "إضافة",
        ("zh", "nt.add") => "添加",
        ("pt", "nt.add") => "Adicionar",

        ("it", "nt.news_btn") => "Notizie dal mondo",
        ("en", "nt.news_btn") => "World news",
        ("es", "nt.news_btn") => "Noticias del mundo",
        ("fr", "nt.news_btn") => "Actualités",
        ("de", "nt.news_btn") => "Nachrichten",
        ("ru", "nt.news_btn") => "Новости мира",
        ("ja", "nt.news_btn") => "ニュース",
        ("hi", "nt.news_btn") => "विश्व समाचार",
        ("ar", "nt.news_btn") => "أخبار العالم",
        ("zh", "nt.news_btn") => "世界新闻",
        ("pt", "nt.news_btn") => "Notícias",

        ("it", "settings.title") => "Impostazioni",
        ("en", "settings.title") => "Settings",
        ("es", "settings.title") => "Configuración",
        ("fr", "settings.title") => "Paramètres",
        ("de", "settings.title") => "Einstellungen",
        ("ru", "settings.title") => "Настройки",
        ("ja", "settings.title") => "設定",
        ("hi", "settings.title") => "सेटिंग्स",
        ("ar", "settings.title") => "الإعدادات",
        ("zh", "settings.title") => "设置",
        ("pt", "settings.title") => "Configurações",

        ("it", "settings.lang") => "Lingua del browser",
        ("en", "settings.lang") => "Browser language",
        ("es", "settings.lang") => "Idioma del navegador",
        ("fr", "settings.lang") => "Langue du navigateur",
        ("de", "settings.lang") => "Browsersprache",
        ("ru", "settings.lang") => "Язык браузера",
        ("ja", "settings.lang") => "ブラウザの言語",
        ("hi", "settings.lang") => "ब्राउज़र भाषा",
        ("ar", "settings.lang") => "لغة المتصفح",
        ("zh", "settings.lang") => "浏览器语言",
        ("pt", "settings.lang") => "Idioma do navegador",

        ("it", "dl.title") => "Download",
        ("en", "dl.title") => "Downloads",
        ("es", "dl.title") => "Descargas",
        ("fr", "dl.title") => "Téléchargements",
        ("de", "dl.title") => "Downloads",
        ("ru", "dl.title") => "Загрузки",
        ("ja", "dl.title") => "ダウンロード",
        ("hi", "dl.title") => "डाउनलोड",
        ("ar", "dl.title") => "التنزيلات",
        ("zh", "dl.title") => "下载",
        ("pt", "dl.title") => "Downloads",

        ("it", "dl.clear") => "Cancella tutto",
        ("en", "dl.clear") => "Clear all",
        ("es", "dl.clear") => "Borrar todo",
        ("fr", "dl.clear") => "Tout effacer",
        ("de", "dl.clear") => "Alle löschen",
        ("ru", "dl.clear") => "Очистить всё",
        ("ja", "dl.clear") => "すべて消去",
        ("hi", "dl.clear") => "सभी साफ़ करें",
        ("ar", "dl.clear") => "مسح الكل",
        ("zh", "dl.clear") => "全部清除",
        ("pt", "dl.clear") => "Limpar tudo",

        ("it", "dl.search") => "Cerca nella cronologia dei download",
        ("en", "dl.search") => "Search download history",
        ("es", "dl.search") => "Buscar en el historial de descargas",
        ("fr", "dl.search") => "Rechercher dans les téléchargements",
        ("de", "dl.search") => "Download-Verlauf durchsuchen",
        ("ru", "dl.search") => "Поиск в истории загрузок",
        ("ja", "dl.search") => "ダウンロード履歴を検索",
        ("hi", "dl.search") => "डाउनलोड इतिहास खोजें",
        ("ar", "dl.search") => "ابحث في سجل التنزيلات",
        ("zh", "dl.search") => "搜索下载历史",
        ("pt", "dl.search") => "Pesquisar nos downloads",

        // Fallback to English if a specific key isn't specialized
        _ if code != "en" => t("en", key),
        _ => "IlPanda",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_locales_and_falls_back_to_english() {
        assert_eq!(normalize_supported_lang("it_IT.UTF-8"), Some("it"));
        assert_eq!(normalize_supported_lang("ja-JP"), Some("ja"));
        assert_eq!(normalize_supported_lang("zh_CN.UTF-8"), Some("zh"));
        assert_eq!(normalize_supported_lang("pt_BR"), Some("pt"));
        assert_eq!(normalize_supported_lang("ar_EG"), Some("ar"));
        assert_eq!(normalize_supported_lang("hi_IN"), Some("hi"));
        assert_eq!(normalize_supported_lang("nl_NL"), None);
        assert_eq!(t("nl", "ob.later"), "Later");
        assert_eq!(t("it", "ob.later"), "Più tardi");
        assert_eq!(SUPPORTED_UI_LANGUAGES.len(), 11);
        for (code, _) in SUPPORTED_UI_LANGUAGES {
            assert!(!t(code, "ob.title").is_empty());
            assert!(!t(code, "ob.later").is_empty());
            assert!(!t(code, "settings.title").is_empty());
        }
    }
}
