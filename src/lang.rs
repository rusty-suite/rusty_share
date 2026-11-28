//! Textes de Rusty Share.
//!
//! Le chargement (packs intégrés, fichiers locaux, mise à jour depuis GitHub, repli sur
//! la version intégrée puis sur l'anglais) est fait par `rusty_core::lang` (charte Rusty
//! Suite, section 05). `Lang` est celui du kit : `lang.t(clé)` et `lang.tf(clé, variables)`.

pub use rusty_core::Lang;

/// Packs de langue intégrés au binaire.
pub const PACKS: rusty_core::lang::Packs = &[
    ("EN_en", include_str!("../lang/EN_en.default.toml")),
    ("FR_fr", include_str!("../lang/FR_fr.toml")),
    ("CH_fr", include_str!("../lang/CH_fr.toml")),
    ("DE_de", include_str!("../lang/DE_de.toml")),
    ("CH_de", include_str!("../lang/CH_de.toml")),
    ("IT_it", include_str!("../lang/IT_it.toml")),
    ("CH_it", include_str!("../lang/CH_it.toml")),
];

pub fn load(work_dir: &std::path::Path, chosen: &str) -> Lang {
    Lang::load(PACKS, work_dir, chosen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    /// Toutes les langues ont exactement les clés de l'anglais.
    #[test]
    fn all_languages_have_the_same_keys() {
        assert_eq!(rusty_core::lang::check_packs(PACKS), Vec::<String>::new());
    }

    /// CH_de s'écrit avec « ss » (pas de ß en Suisse).
    #[test]
    fn swiss_german_has_no_eszett() {
        let ch_de = PACKS.iter().find(|(s, _)| *s == "CH_de").unwrap().1;
        assert!(!ch_de.contains('ß'));
    }

    /// Chaque clé de traduction écrite dans le code existe en anglais.
    #[test]
    fn keys_used_in_code_exist() {
        let lang = load(&std::env::temp_dir().join("rusty_share_lang_test"), "EN_en");
        let reference: BTreeSet<&String> = lang.keys().collect();
        let sections: BTreeSet<&str> = reference.iter().filter_map(|k| k.split('.').next()).collect();
        let mut missing = Vec::new();
        let mut stack = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                for lit in text.split('"').skip(1).step_by(2) {
                    let is_key = lit.contains('.')
                        && lit.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
                        && sections.contains(lit.split('.').next().unwrap())
                        && !lit.ends_with('.')
                        && !matches!(lit.rsplit('.').next(), Some("json" | "toml" | "md" | "exe" | "log"));
                    if is_key && !lang.has(lit) {
                        missing.push(format!("{}: {lit}", path.display()));
                    }
                }
            }
        }
        assert!(missing.is_empty(), "clés absentes de l'anglais : {missing:#?}");
    }
}
