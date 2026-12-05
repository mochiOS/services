use std::fs::File;
use std::io::Read;

const MAX_SETTINGS_BYTES: u64 = 16 * 1024;

/// The presentation language comes from General settings. Account names and
/// identity, login policy and authentication inputs are independent of it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum LoginLanguage {
    English,
    #[default]
    Japanese,
}

impl LoginLanguage {
    pub(crate) fn current() -> Self {
        let mut contents = String::new();
        if let Ok(file) = File::open("/var/config/general/settings.conf")
            && file.take(MAX_SETTINGS_BYTES + 1).read_to_string(&mut contents).is_ok()
            && contents.len() as u64 <= MAX_SETTINGS_BYTES
        {
            return Self::from_settings(&contents);
        }
        Self::default()
    }

    fn from_settings(contents: &str) -> Self {
        let preference = contents.lines().rev().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "language" && !value.trim().is_empty()).then_some(value.trim())
        });
        let Some(preference) = preference else { return Self::default() };
        let tag = preference.split(['-', '_', '.', '@']).next().unwrap_or_default();
        if preference.eq_ignore_ascii_case("Japanese") || tag.eq_ignore_ascii_case("ja") {
            Self::Japanese
        } else {
            Self::English
        }
    }

    pub(crate) const fn text(self, english: &'static str, japanese: &'static str) -> &'static str {
        match self {
            Self::English => english,
            Self::Japanese => japanese,
        }
    }

    pub(crate) fn unavailable_session(self, account: &str) -> String {
        match self {
            Self::English => format!("Could not start the session for {account}."),
            Self::Japanese => format!("{account} のセッションを開始できませんでした。"),
        }
    }

    pub(crate) fn failed_auto_login(self, account: &str) -> String {
        match self {
            Self::English => format!("Automatic sign-in failed for {account}."),
            Self::Japanese => format!("{account} の自動サインインに失敗しました。"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LoginLanguage;

    #[test]
    fn general_settings_choose_the_sign_in_language() {
        assert_eq!(LoginLanguage::from_settings("language=English\n"), LoginLanguage::English);
        assert_eq!(LoginLanguage::from_settings("language=ja-JP\n"), LoginLanguage::Japanese);
        assert_eq!(LoginLanguage::from_settings("language=English\nlanguage=JA_jp.UTF-8\n"), LoginLanguage::Japanese);
        assert_eq!(LoginLanguage::from_settings("language=\nauto_login=true\n"), LoginLanguage::default());
    }
}
