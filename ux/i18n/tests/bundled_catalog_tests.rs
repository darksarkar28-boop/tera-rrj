use tera_rrj_i18n::catalog::{Direction, UiMessage, render};

#[test]
fn actual_arabic_plurals_and_direction() {
    for (count, expected) in [(0, "لا مستندات"), (1, "مستند واحد"), (2, "مستندان")]
    {
        let message = render("ar-Arab-SA", UiMessage::DocumentCount(count)).unwrap();
        assert_eq!(
            (message.language, message.direction),
            ("ar", Direction::Rtl)
        );
        assert_eq!(message.text, expected);
    }
    let few = render("ar-SA", UiMessage::DocumentCount(3)).unwrap();
    assert!(few.text.contains("مستندات"));
    assert!(few.text.contains('\u{2068}') && few.text.contains('\u{2069}'));
}

#[test]
fn picks_bengali_and_french_resources_for_regional_variants() {
    let text = render("bn-BD", UiMessage::UploadTitle).unwrap();
    assert_eq!((text.language, text.direction), ("bn", Direction::Ltr));
    assert_eq!(text.text, "নথি আপলোড করুন");
    assert_eq!(
        render("fr-CA", UiMessage::ChooseFile).unwrap().text,
        "Choisir un fichier"
    );
}

#[test]
fn fallback_uses_english_language_and_ltr_even_inside_an_rtl_ui() {
    for locale in ["ar-SA", "ar-Latn-SA", "es-MX", "not a locale"] {
        let message = render(locale, UiMessage::RetryUpload).unwrap();
        assert_eq!(
            (message.language, message.direction),
            ("en", Direction::Ltr)
        );
        assert_eq!(message.text, "Try upload again");
    }
}
