//! Bundled UI messages with Fluent plurals and explicit per-message direction.
use fluent_bundle::{FluentArgs, FluentResource, concurrent::FluentBundle};
use std::sync::OnceLock;
use unic_langid::LanguageIdentifier;

const EN: &str = include_str!("../locales/en.ftl");
const AR: &str = include_str!("../locales/ar.ftl");
const BN: &str = include_str!("../locales/bn.ftl");
const FR: &str = include_str!("../locales/fr.ftl");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Ltr,
    Rtl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiMessage {
    UploadTitle,
    ChooseFile,
    RetryUpload,
    DocumentCount(u32),
}

#[derive(Debug, PartialEq, Eq)]
pub struct LocalizedMessage {
    pub text: String,
    pub language: &'static str,
    pub direction: Direction,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CatalogError {
    InvalidBundledResource,
    MissingRequiredMessage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Locale {
    En,
    Ar,
    Bn,
    Fr,
}

impl Locale {
    fn resolve(requested: &str) -> Self {
        if requested.len() > 64 {
            return Self::En;
        }
        let Ok(id) = requested.parse::<LanguageIdentifier>() else {
            return Self::En;
        };
        // Accept region variants, but don't show text written in a different
        // script from one the caller explicitly requested.
        let script = id.script.as_ref().map(|script| script.as_str());
        match (id.language.as_str(), script) {
            ("ar", None | Some("Arab")) => Self::Ar,
            ("bn", None | Some("Beng")) => Self::Bn,
            ("fr", None | Some("Latn")) => Self::Fr,
            _ => Self::En,
        }
    }

    fn info(self) -> (&'static str, Direction, &'static str) {
        match self {
            Self::En => ("en", Direction::Ltr, EN),
            Self::Ar => ("ar", Direction::Rtl, AR),
            Self::Bn => ("bn", Direction::Ltr, BN),
            Self::Fr => ("fr", Direction::Ltr, FR),
        }
    }

    fn bundle(self) -> Result<&'static FluentBundle<FluentResource>, CatalogError> {
        type Cached = OnceLock<Result<FluentBundle<FluentResource>, ()>>;
        static EN_BUNDLE: Cached = OnceLock::new();
        static AR_BUNDLE: Cached = OnceLock::new();
        static BN_BUNDLE: Cached = OnceLock::new();
        static FR_BUNDLE: Cached = OnceLock::new();
        let cached = match self {
            Self::En => &EN_BUNDLE,
            Self::Ar => &AR_BUNDLE,
            Self::Bn => &BN_BUNDLE,
            Self::Fr => &FR_BUNDLE,
        };
        cached
            .get_or_init(|| {
                let (language, _, text) = self.info();
                let id = language.parse().map_err(|_| ())?;
                let resource = FluentResource::try_new(text.to_owned()).map_err(|_| ())?;
                let mut bundle = FluentBundle::new_concurrent(vec![id]);
                bundle.add_resource(resource).map_err(|_| ())?;
                Ok(bundle)
            })
            .as_ref()
            .map_err(|_| CatalogError::InvalidBundledResource)
    }
}

/// Format plain text, not HTML. Set the UI element's language and direction
/// from the returned message, since an individual string can fall back to English.
pub fn render(requested: &str, message: UiMessage) -> Result<LocalizedMessage, CatalogError> {
    let mut args = FluentArgs::new();
    let (key, args) = match message {
        UiMessage::UploadTitle => ("upload-title", None),
        UiMessage::ChooseFile => ("choose-file", None),
        UiMessage::RetryUpload => ("retry-upload", None),
        UiMessage::DocumentCount(count) => {
            args.set("count", count);
            ("document-count", Some(&args))
        }
    };
    let locale = Locale::resolve(requested);
    let mut failure = CatalogError::MissingRequiredMessage;
    for candidate in [Some(locale), (locale != Locale::En).then_some(Locale::En)]
        .into_iter()
        .flatten()
    {
        let bundle = match candidate.bundle() {
            Ok(bundle) => bundle,
            Err(error) => {
                failure = error;
                continue;
            }
        };
        let Some(pattern) = bundle.get_message(key).and_then(|message| message.value()) else {
            continue;
        };
        let mut errors = Vec::new();
        let text = bundle.format_pattern(pattern, args, &mut errors);
        if !errors.is_empty() {
            failure = CatalogError::InvalidBundledResource;
            continue;
        }
        let (language, direction, _) = candidate.info();
        return Ok(LocalizedMessage {
            text: text.into_owned(),
            language,
            direction,
        });
    }
    Err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn every_checked_in_resource_parses_and_meets_actual_gzip_budget() {
        for locale in [Locale::En, Locale::Ar, Locale::Bn, Locale::Fr] {
            locale.bundle().unwrap();
            let (_, _, source) = locale.info();
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(source.as_bytes()).unwrap();
            assert!(encoder.finish().unwrap().len() < 15_000);
        }
    }
}
