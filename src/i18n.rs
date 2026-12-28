//! Persian (default, RTL) and English UI strings.

/// UI language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    /// Persian, right-to-left.
    Fa,
    /// English, left-to-right.
    En,
}

impl Language {
    /// Parses a stored language code.
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        if code == "en" { Self::En } else { Self::Fa }
    }

    /// Stored language code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Fa => "fa",
            Self::En => "en",
        }
    }

    /// Text direction for the root element.
    #[must_use]
    pub const fn dir(self) -> &'static str {
        match self {
            Self::Fa => "rtl",
            Self::En => "ltr",
        }
    }

    /// Picks a string.
    #[must_use]
    pub const fn pick(self, fa: &'static str, en: &'static str) -> &'static str {
        match self {
            Self::Fa => fa,
            Self::En => en,
        }
    }
}
