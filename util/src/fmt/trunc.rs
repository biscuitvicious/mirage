use std::{borrow::Cow, ptr};

use super::unicode::{Glyph, Length};
use super::unicode::{Weight, rune_weights};

pub trait TruncationPolicy: Sized {
    fn enforce<'a>(self, subject: &'a str) -> Cow<'a, str>;

    /// Apply this policy to a `String` in-place.
    ///
    /// The default implementation delegates to [`enforce`](Self::enforce) and
    /// replaces the target when the result differs (detects borrowed subslices
    /// and foreign pointers, not just `Cow::Owned`). Implementors may override
    /// this for more efficient in-place mutation (e.g., `String::truncate`).
    fn enforce_mut(self, target: &mut String) {
        let result = self.enforce(target);
        if result.len() != target.len() || !ptr::eq(result.as_ref(), target.as_str()) {
            *target = result.into_owned();
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Truncate<G: Glyph> {
    /// No truncation. Pass-through; read full lines without any modification.
    #[default]
    Never,

    /// Truncate to the given budget, _less_ the provided overflow marker which
    /// is embedded at the cut point and also counts towards the limit.
    ///
    /// The resulting string will unconditionally be at most the budget size,
    /// _including_ any overflow marker / ellipsis.
    At(Length<G>, Overflow),
}

impl<G: Glyph> Truncate<G> {
    /// No truncation. Pass-through.
    pub const fn never() -> Self {
        Truncate::Never
    }

    /// Construct a truncation policy with the given truncation length and
    /// [`Overflow::Ellipsis`] (`…`) to mark the truncation point.
    ///
    /// When `G = Runes`, a bare `usize` works directly:
    /// ```ignore
    /// Truncate::at(256)
    /// ```
    /// For other glyph units, pass an explicit [`Length`]:
    /// ```ignore
    /// Truncate::at(64.bytes())
    /// Truncate::at(80.chars())
    /// ```
    /// Override the default ellipsis with [`.with()`](Self::overflow).
    pub fn at(len: impl Into<Length<G>>) -> Self {
        Truncate::At(len.into(), Overflow::Ellipsis)
    }

    /// Override the overflow marker on a truncation policy.
    ///
    /// On [`Truncate::Never`], returns `Never` unchanged (overflow is
    /// irrelevant).
    /// On [`Truncate::At`], replaces the marker.
    ///
    /// ```ignore
    /// Truncate::at(256)                        // Ellipsis (default)
    /// Truncate::at(256).with(Overflow::Cut)
    /// Truncate::at(256).with(Overflow::Mark("..."))
    /// ```
    pub fn with(self, overflow: Overflow) -> Self {
        match self {
            Truncate::Never => Truncate::Never,
            Truncate::At(len, _) => Truncate::At(len, overflow),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum Overflow {
    // Clean cut at the max length (at most), with no marks or ellipses.
    #[default]
    Cut,

    /// Use an ellipsis marker at truncation, embedding `'…'` (U+2026,
    /// HORIZONTAL ELLIPSIS).
    ///
    /// ```ignore
    /// Truncate::at(256).with(Overflow::Ellipsis)
    /// ```
    Ellipsis,

    /// Embed a custom marker at truncation site. Any string is a valid marker.
    ///
    /// ```ignore
    /// Truncate::at(256).with(Overflow::Mark("<<<"))
    /// ```
    Mark(&'static str),
}

impl Overflow {
    pub fn mark(self) -> &'static str {
        match self {
            Overflow::Cut => "",
            Overflow::Ellipsis => "…",
            Overflow::Mark(m) => m,
        }
    }
}

impl<G: Glyph> Truncate<G> {
    /// Compute what truncation action is needed for `subject`.
    ///
    /// Encapsulates the two-pass analysis:
    ///
    /// 1. **Pass 1** — Does the subject fit within the full budget? If so, no
    ///    truncation is needed (even if the marker would exceed the budget,
    ///    it's irrelevant since it's never emitted).
    ///
    /// 2. **Marker weight** — How many glyphs does the marker consume? If the
    ///    marker alone exceeds the available budget, the subject has no room —
    ///    return a trimmed suffix of the marker.
    ///
    /// 3. **Pass 2** — The marker fits. Reserve `marker_weight` glyphs from the
    ///    budget and find the cut point in the subject when trying to fit it
    ///    into the remaining space. Finally, append the marker, if any.
    fn plan(self, subject: &str) -> Plan {
        match self {
            Truncate::Never => Plan::Noop,
            Truncate::At(max_len, overflow) => {
                let mark = overflow.mark();

                // Pass 1: Does the subject fit within the full budget?
                if rune_weights(subject)
                    .try_fold(Weight::default(), |tot, each| {
                        Some(tot + each)
                            .filter(|probe| probe.glyphs <= max_len)
                            .ok_or(tot)
                    })
                    .is_ok()
                {
                    return Plan::Noop;
                }

                // Subject overflows — truncation is needed.
                // Compute how much of the marker fits within max_len.
                let marker_weight = match rune_weights(mark)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .try_rfold(Weight::default(), |tot, each| {
                        Some(tot + each)
                            .filter(|probe| probe.glyphs <= max_len)
                            .ok_or(tot)
                    }) {
                    Ok(weight) => weight,
                    Err(cut_pt) => {
                        return Plan::ReplaceWith(&mark[mark.len() - cut_pt.bytes.len()..]);
                    }
                };

                // Space reserved for content.
                let max_len_less_mark = max_len - marker_weight.glyphs;

                // Pass 2: Find cut point.
                let cut_at = rune_weights(subject)
                    .try_fold(Weight::default(), |tot, each| {
                        Some(tot + each)
                            .filter(|probe| probe.glyphs <= max_len_less_mark)
                            .ok_or(tot)
                    })
                    .unwrap_err();

                Plan::Cut {
                    at: cut_at.bytes.len(),
                    marker: mark,
                }
            }
        }
    }
}

/// What to do with the string — shared analysis for [`enforce`](MutationPolicy::enforce)
/// and [`enforce_mut`](MutationPolicy::enforce_mut).
enum Plan {
    /// Subject fits within the budget — no change needed.
    Noop,
    /// Marker exceeds budget — replace content with this trimmed marker suffix.
    ReplaceWith(&'static str),
    /// Truncate at this byte offset, optionally append this marker.
    Cut { at: usize, marker: &'static str },
}

impl<G: Glyph> TruncationPolicy for Truncate<G> {
    /// Apply a truncation policy to a string, returning a borrowed `Cow` when
    /// no truncation is needed — avoids unnecessary allocation when the string
    /// already fits.
    ///
    /// All modes split at rune boundaries. The [`Length`] parameter
    /// determines what is counted towards the budget (runes, bytes, or chars).
    ///
    /// Postcondition:
    /// - The returned string will have at most the budget specified by the policy's
    ///   [`Length`], measured in the corresponding unit.
    ///   For example, if the budget is `Length<Runes>(10)`, the result will have
    ///   at most 10 runes. (Which may be more bytes.) If the budget is
    ///   `Length<Bytes>(10)`, the result will unconditionally have at most 10
    ///   bytes, which may correspond directly to runes, but may also
    ///   result in much fewer runes in the case of multi-byte runes which
    ///   is not uncommon.
    fn enforce<'a>(self, subject: &'a str) -> Cow<'a, str> {
        match self.plan(subject) {
            Plan::Noop => Cow::Borrowed(subject),
            Plan::ReplaceWith(suffix) => Cow::Borrowed(suffix),
            Plan::Cut { at, marker } => {
                if marker.is_empty() {
                    Cow::Borrowed(&subject[..at])
                } else {
                    Cow::Borrowed(&subject[..at]) + marker
                }
            }
        }
    }

    /// In-place truncation. O(1) amortized — reuses the existing buffer.
    ///
    /// Uses `String::truncate` to shorten the string without allocation,
    /// then pushes the overflow marker into the existing capacity.
    fn enforce_mut(self, target: &mut String) {
        match self.plan(target) {
            Plan::Noop => {}
            Plan::ReplaceWith(suffix) => {
                target.clear();
                target.push_str(suffix);
            }
            Plan::Cut { at, marker } => {
                target.truncate(at);
                if !marker.is_empty() {
                    target.push_str(marker);
                }
            }
        }
    }
}

/// Join items with a delimiter, truncating the result if it exceeds a maximum
/// length (in runes).
///
/// Note: Runes are what we normally think of as distinct "letters" in text,
/// however it is _not_ the same thing as `String::chars()` even though under
/// many "common" circumstances it may align.
///
/// Postconditions:
/// - The returned string will have at most the budget specified by `policy`,
///   measured in the corresponding unit (runes by default).
pub fn truncating_join<G: Glyph, I>(items: I, delimiter: &str, policy: Truncate<G>) -> String
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut joined = String::new();
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            joined.push_str(delimiter);
        }
        joined.push_str(item.as_ref());
    }
    policy.enforce(&joined).into_owned()
}

#[cfg(test)]
mod tests {
    use super::super::unicode::Runes;
    use super::*;
    use std::borrow::Cow;
    use unicode_segmentation::UnicodeSegmentation;

    // --- Truncate::enforce ---

    #[test]
    fn test_truncation_none_returns_borrowed() {
        let policy = Truncate::<Runes>::Never;
        let result = policy.enforce("hello world");
        assert_eq!(result, "hello world");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_none_returns_borrowed_on_long_input() {
        let policy = Truncate::<Runes>::Never;
        let long = "x".repeat(10_000);
        let result = policy.enforce(&long);
        assert_eq!(result, long);
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_at_short_enough_returns_borrowed() {
        let policy = Truncate::At(10.into(), Overflow::Cut);
        let result = policy.enforce("hello");
        assert_eq!(result, "hello");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_at_exact_fit_returns_borrowed() {
        let policy = Truncate::At(5.into(), Overflow::Cut);
        let result = policy.enforce("hello");
        assert_eq!(result, "hello");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_at_too_long_truncates_silently() {
        let policy = Truncate::At(5.into(), Overflow::Cut);
        let result = policy.enforce("hello world");
        // Cut has empty marker, so truncated slice stays Borrowed.
        assert_eq!(result, Cow::Borrowed("hello"));
    }

    #[test]
    fn test_truncation_at_zero_produces_empty() {
        let policy = Truncate::At(0.into(), Overflow::Cut);
        let result = policy.enforce("hello");
        // Cut has empty marker, so truncated slice stays Borrowed.
        assert_eq!(result, Cow::Borrowed(""));
    }

    #[test]
    fn test_truncation_ellipsis_short_enough_returns_borrowed() {
        let policy = Truncate::At(10.into(), Overflow::Ellipsis);
        let result = policy.enforce("hello");
        assert_eq!(result, "hello");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_ellipsis_exact_fit_returns_borrowed() {
        let policy = Truncate::At(5.into(), Overflow::Ellipsis);
        let result = policy.enforce("hello");
        assert_eq!(result, "hello");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_ellipsis_too_long_appends_dots() {
        let policy = Truncate::At(8.into(), Overflow::Ellipsis);
        let result = policy.enforce("hello world");
        // 8 runes total: 7 content + "…" (1) = "hello w…"
        assert_eq!(result, "hello w…");
        assert_eq!(result.chars().count(), 8);
        assert_eq!(result, Cow::Owned::<str>("hello w…".to_string()));
    }

    #[test]
    fn test_truncation_ellipsis_result_never_exceeds_max() {
        for max_len in 0..10 {
            let policy = Truncate::At(max_len.into(), Overflow::Ellipsis);
            let result = policy.enforce("abcdefghijklmnopqrstuvwxyz");
            assert!(
                result.chars().count() <= max_len,
                "max_len={}, result='{}' (len={})",
                max_len,
                result,
                result.chars().count(),
            );
        }
    }

    #[test]
    fn test_truncation_ellipsis_custom_marker() {
        let policy = Truncate::At(7.into(), Overflow::Ellipsis);
        let result = policy.enforce("hello world");
        // 7 chars total: 6 content + "…" (1) = "hello …"
        assert_eq!(result, "hello …");
        assert_eq!(result.chars().count(), 7);
    }

    #[test]
    fn test_truncation_at_unicode_chars_not_bytes() {
        let policy = Truncate::At(3.into(), Overflow::Ellipsis);
        // "🦀🦀🦀🦀" = 4 runes, 16 bytes
        let result = policy.enforce("🦀🦀🦀🦀");
        // 3 runes: 2 crabs + "…"
        assert_eq!(result, "🦀🦀…");
        assert_eq!(result.chars().count(), 3);
        // 2 crabs (8 bytes) + "…" (3 bytes) = 11 bytes
        assert_eq!(result.len(), 11);
    }

    #[test]
    fn test_truncation_ellipsis_unicode_chars_not_bytes() {
        let policy = Truncate::At(3.into(), Overflow::Ellipsis);
        let result = policy.enforce("🦀🦀🦀🦀");
        // 3 chars total: 2 content + "…" (1) = "🦀🦀…"
        assert_eq!(result, "🦀🦀…");
        assert_eq!(result.chars().count(), 3);
    }

    #[test]
    fn test_truncation_at_empty_input() {
        let policy = Truncate::At(5.into(), Overflow::Ellipsis);
        let result = policy.enforce("");
        assert_eq!(result, "");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_ellipsis_empty_input() {
        let policy = Truncate::At(5.into(), Overflow::Ellipsis);
        let result = policy.enforce("");
        assert_eq!(result, "");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn test_truncation_none_empty_input() {
        let policy = Truncate::<Runes>::Never;
        let result = policy.enforce("");
        assert_eq!(result, "");
        assert!(matches!(result, std::borrow::Cow::Borrowed(_)));
    }

    // --- truncate ---

    #[test]
    fn test_truncate_short_enough_returns_unchanged() {
        assert_eq!(Truncate::at(10).enforce("hello").into_owned(), "hello");
    }

    #[test]
    fn test_truncate_exact_fit_returns_unchanged() {
        assert_eq!(Truncate::at(5).enforce("hello").into_owned(), "hello");
    }

    #[test]
    fn test_truncate_too_long_appends_ellipsis() {
        // 8 runes total: 7 content + "…" (1) = "hello w…"
        let result = Truncate::at(8).enforce("hello world").into_owned();
        assert_eq!(result, "hello w…");
        assert_eq!(result.graphemes(true).count(), 8);
    }

    #[test]
    fn test_truncate_max_length_zero() {
        let result = Truncate::at(0).enforce("hello").into_owned();
        assert_eq!(result, "");
    }

    #[test]
    fn test_truncate_max_length_less_than_ellipsis() {
        // marker is 3 runes, budget is 1 — can only fit 1 rune of marker
        let result = Truncate::at(1)
            .with(Overflow::Mark("..."))
            .enforce("hello world")
            .into_owned();
        assert_eq!(result, ".");
        assert_eq!(result.graphemes(true).count(), 1);

        // budget 2 — fits 2 runes of marker
        let result = Truncate::at(2)
            .with(Overflow::Mark("..."))
            .enforce("hello world")
            .into_owned();
        assert_eq!(result, "..");
        assert_eq!(result.graphemes(true).count(), 2);
    }

    #[test]
    fn test_truncate_ellipsis_longer_than_max_produces_suffix_of_ellipsis() {
        let result = Truncate::at(1)
            .with(Overflow::Mark("xyz"))
            .enforce("abc")
            .into_owned();
        // Marker "xyz" (3 runes) exceeds budget of 1 — trimmed from the end.
        assert_eq!(result, "z");
    }

    #[test]
    fn test_truncate_empty_input() {
        assert_eq!(Truncate::at(5).enforce("").into_owned(), "");
    }

    #[test]
    fn test_truncate_unicode_chars_not_bytes() {
        // "🦀🦀🦀🦀" = 4 runes, 16 bytes. Ellipsis "…" = 1 rune.
        let result = Truncate::at(3).enforce("🦀🦀🦀🦀").into_owned();
        assert_eq!(result, "🦀🦀…");
        assert_eq!(result.graphemes(true).count(), 3);
    }

    #[test]
    fn test_truncate_postcondition_never_exceeds_max() {
        for max_len in 0..15 {
            for ellipsis in &["...", "…", "::::", ""] {
                let result = Truncate::at(max_len)
                    .with(Overflow::Mark(ellipsis))
                    .enforce("abcdefghijklmnopqrstuvwxyz")
                    .into_owned();
                assert!(
                    result.graphemes(true).count() <= max_len,
                    "max_len={}, ellipsis='{}', result='{}' (runes={})",
                    max_len,
                    ellipsis,
                    result,
                    result.graphemes(true).count(),
                );
            }
        }
    }

    // --- Rune boundary tests ---
    //
    // These tests exercise the boundary between:
    //   - Unicode scalar values       (chars())          — what Rust std gives you
    //   - Extended grapheme clusters  (graphemes(true))  — what we call "runes"
    //
    // Runes are the "one rune = one perceived character" model.
    //
    // They handle combining marks, regional indicators (flags), ZWJ sequences,
    // and skin tone modifiers as single units.

    #[test]
    fn test_truncate_combining_mark_not_split() {
        // "e" + combining acute accent = 2 scalar values, 1 extended grapheme.
        let decomposed = "e\u{0301}"; // é (NFD)
        assert_eq!(decomposed.chars().count(), 2, "2 scalar values");
        assert_eq!(decomposed.graphemes(true).count(), 1, "1 extended grapheme");

        let result = Truncate::at(1).enforce(decomposed).into_owned();
        assert_eq!(
            result, "e\u{0301}",
            "combining mark must not be severed from base"
        );
    }

    #[test]
    fn test_truncate_precomposed_equals_decomposed() {
        // Precomposed é (U+00E9) = 1 scalar value.
        // Decomposed é (e + U+0301) = 2 scalar values.
        // Both are 1 extended grapheme — truncation must treat them identically.
        let precomposed = "\u{00E9}";
        let decomposed = "e\u{0301}";

        assert_eq!(precomposed.chars().count(), 1);
        assert_eq!(decomposed.chars().count(), 2);

        assert_eq!(
            Truncate::at(1).enforce(precomposed).into_owned(),
            precomposed
        );
        assert_eq!(Truncate::at(1).enforce(decomposed).into_owned(), decomposed);
        assert_eq!(
            Truncate::at(2).enforce(precomposed).into_owned(),
            precomposed
        );
        assert_eq!(Truncate::at(2).enforce(decomposed).into_owned(), decomposed);
    }

    #[test]
    fn test_truncate_multiple_combining_marks() {
        // "e" + combining acute + combining diaeresis = 3 scalar values, 1 extended grapheme.
        let triple = "e\u{0301}\u{0308}";
        assert_eq!(triple.chars().count(), 3, "3 scalar values");
        assert_eq!(triple.graphemes(true).count(), 1, "1 extended grapheme");

        let result = Truncate::at(1).enforce(triple).into_owned();
        assert_eq!(result, "e\u{0301}\u{0308}", "all combining marks preserved");
    }

    #[test]
    fn test_truncate_regional_indicator_flag_is_one_grapheme() {
        // 🇬🇧 = two regional indicator scalar values → 1 extended grapheme.
        let flag = "\u{1F1EC}\u{1F1E7}";
        assert_eq!(flag.chars().count(), 2, "2 scalar values");
        assert_eq!(flag.graphemes(true).count(), 1, "1 extended grapheme");

        let result = Truncate::at(1).enforce(flag).into_owned();
        assert_eq!(result, flag, "flag must not be split");
    }

    #[test]
    fn test_truncate_emoji_skin_tone_one_grapheme() {
        // 👍 + light skin tone modifier = 2 scalar values, 1 extended grapheme.
        let with_skin = "\u{1F44D}\u{1F3FB}";
        assert_eq!(with_skin.chars().count(), 2);
        assert_eq!(with_skin.graphemes(true).count(), 1);

        let result = Truncate::at(1).enforce(with_skin).into_owned();
        assert_eq!(
            result, with_skin,
            "skin tone modifier must not be split from base emoji"
        );
    }

    #[test]
    fn test_truncate_zwj_sequence_one_grapheme() {
        // 👨‍👩‍👧 = man + ZWJ + woman + ZWJ + girl = 5 scalar values, 1 extended grapheme.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        assert_eq!(family.chars().count(), 5);
        assert_eq!(family.graphemes(true).count(), 1);

        let result = Truncate::at(1).enforce(family).into_owned();
        assert_eq!(result, family, "ZWJ sequence must not be split");
    }

    #[test]
    fn test_truncation_apply_preserves_combining_marks() {
        // "éxyz" in decomposed form: 5 scalar values, 4 runes.
        let decomposed = "e\u{0301}xyz";
        let policy = Truncate::at(2);
        let result = policy.enforce(decomposed);
        // 2 runes: 1 for é + 1 for "…" (marker claims 1 rune from budget)
        assert_eq!(
            result, "e\u{0301}…",
            "base char + combining mark kept intact, then ellipsis"
        );
    }

    #[test]
    fn test_truncation_apply_preserves_flag() {
        // 🇬🇧ab = 4 scalar values, 3 runes.
        let flag_and_text = "\u{1F1EC}\u{1F1E7}ab";
        let policy = Truncate::at(2);
        let result = policy.enforce(flag_and_text);
        // 2 runes: 1 for flag + 1 for "…" (marker claims 1 rune from budget)
        assert_eq!(result, "\u{1F1EC}\u{1F1E7}…");
    }

    #[test]
    fn test_truncation_apply_ellipsis_with_combining_marks() {
        // 3 decomposed é's: each is 2 scalar values but 1 grapheme.
        let input = "e\u{0301}e\u{0301}e\u{0301}"; // ééé
        assert_eq!(input.chars().count(), 6);
        assert_eq!(input.graphemes(true).count(), 3);

        let policy = Truncate::at(2);
        let result = policy.enforce(input);
        // grapheme count 3 > 2, truncation kicks in.
        // take_chars = 2 - 3 = 0, content = "", remaining = 2, ".."
        assert_eq!(result.graphemes(true).count(), 2);
    }

    #[test]
    fn test_truncating_join_grapheme_aware() {
        // Each item is a combining-mark sequence: 1 grapheme, 2 scalar values each.
        let items = ["e\u{0301}", "a\u{0300}", "o\u{0302}"]; // é, à, ô
        let result = truncating_join(items, " ", Truncate::at(10));
        // "é à ô" = 5 graphemes, fits in 10.
        assert_eq!(result.graphemes(true).count(), 5);
        assert!(result.contains("e\u{0301}"), "é base+accent preserved");
        assert!(result.contains("a\u{0300}"), "à base+accent preserved");
        assert!(result.contains("o\u{0302}"), "ô base+accent preserved");
    }

    #[test]
    fn test_truncating_join_does_not_split_grapheme() {
        // Each item is a flag: 2 scalar values, 1 extended grapheme each.
        let flags = [
            "\u{1F1EC}\u{1F1E7}", // 🇬🇧
            "\u{1F1FA}\u{1F1F8}", // 🇺🇸
            "\u{1F1E9}\u{1F1EA}", // 🇩🇪
        ];
        let result = truncating_join(flags, " ", Truncate::at(5));
        assert!(result.graphemes(true).count() <= 5);
        // The result must not contain a lone regional indicator severed from its pair.
        if result.contains('\u{1F1EC}') {
            assert!(
                result.contains("\u{1F1EC}\u{1F1E7}"),
                "flag must not be split"
            );
        }
    }

    #[test]
    fn test_grapheme_postcondition_never_exceeds_max() {
        // Stress test: combining marks, ZWJ sequences, and plain text.
        let input = "e\u{0301}\u{1F468}\u{200D}\u{1F469}hello";
        // Extended graphemes: é, 👨‍👩, h, e, l, l, o = 7

        for max_len in 0..10 {
            for ellipsis in &["...", "…", "", "::::"] {
                let result = Truncate::at(max_len)
                    .with(Overflow::Mark(ellipsis))
                    .enforce(input)
                    .into_owned();
                assert!(
                    result.graphemes(true).count() <= max_len,
                    "max_len={}, ellipsis='{}', result='{}' (graphemes={})",
                    max_len,
                    ellipsis,
                    result,
                    result.graphemes(true).count(),
                );
            }
        }
    }

    // --- enforce_mut (in-place) ---

    #[test]
    fn test_enforce_mut_noop_when_fits() {
        let mut s = String::from("hello");
        let cap = s.capacity();
        Truncate::at(10).enforce_mut(&mut s);
        assert_eq!(s, "hello");
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_truncates_and_appends_marker() {
        let mut s = String::from("hello world");
        Truncate::at(8).enforce_mut(&mut s);
        assert_eq!(s, "hello w…");
        assert_eq!(s.graphemes(true).count(), 8);
    }

    #[test]
    fn test_enforce_mut_cut_no_marker() {
        let mut s = String::from("hello world");
        Truncate::at(5).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "hello");
        assert_eq!(s.graphemes(true).count(), 5);
    }

    #[test]
    fn test_enforce_mut_never_is_noop() {
        let mut s = String::from("hello world this is very long");
        let original = s.clone();
        Truncate::<Runes>::never().enforce_mut(&mut s);
        assert_eq!(s, original);
    }

    #[test]
    fn test_enforce_mut_marker_exceeds_budget() {
        let mut s = String::from("hello world");
        // Marker "xyz" is 3 runes, budget is 1 — only fits "z"
        Truncate::at(1)
            .with(Overflow::Mark("xyz"))
            .enforce_mut(&mut s);
        assert_eq!(s, "z");
        assert_eq!(s.graphemes(true).count(), 1);
    }

    #[test]
    fn test_enforce_mut_empty_string() {
        let mut s = String::new();
        Truncate::at(10).enforce_mut(&mut s);
        assert_eq!(s, "");
    }

    #[test]
    fn test_enforce_mut_zero_budget() {
        let mut s = String::from("hello");
        Truncate::at(0).enforce_mut(&mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn test_enforce_mut_preserves_capacity() {
        let mut s = String::from("hello world this is a long string");
        let cap = s.capacity();
        Truncate::at(10).enforce_mut(&mut s);
        assert_eq!(s, "hello wor…");
        assert_eq!(
            s.capacity(),
            cap,
            "capacity should be preserved after in-place truncation"
        );
    }

    #[test]
    fn test_enforce_mut_grapheme_boundary_combining_mark() {
        // é (decomposed) = e + U+0301 = 1 grapheme, 2 scalar values
        let mut s = String::from("e\u{0301}xyz");
        Truncate::at(2).enforce_mut(&mut s);
        // 2 runes: é (1) + … (1) = "é…"
        assert_eq!(s, "e\u{0301}…");
        assert_eq!(s.graphemes(true).count(), 2);
    }

    #[test]
    fn test_enforce_mut_grapheme_boundary_flag() {
        // 🇬🇧 = 2 scalar values, 1 grapheme
        let mut s = String::from("\u{1F1EC}\u{1F1E7}ab");
        Truncate::at(2).enforce_mut(&mut s);
        // 2 runes: 🇬🇧 (1) + … (1) = "🇬🇧…"
        assert_eq!(s, "\u{1F1EC}\u{1F1E7}…");
        assert_eq!(s.graphemes(true).count(), 2);
    }

    #[test]
    fn test_enforce_mut_exact_fit_is_noop() {
        let mut s = String::from("abc");
        let cap = s.capacity();
        Truncate::at(3).enforce_mut(&mut s);
        assert_eq!(s, "abc");
        assert_eq!(s.capacity(), cap);
    }

    // --- enforce_mut: behavioral parity ---

    #[test]
    fn test_enforce_mut_parity_with_enforce() {
        let inputs = [
            "hello",
            "hello world",
            "",
            "a",
            "🦀🦀🦀",
            "e\u{0301}xyz",
            "\u{00E9}xyz",
            "\u{1F1EC}\u{1F1E7}ab",
            "\u{1F44D}\u{1F3FB}",
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
            "abc\u{0301}\u{0308}def",
            "aaaaaaaaaa",
            "hello world foo bar baz qux",
        ];

        let policies: Vec<Truncate<Runes>> = (0..=20)
            .flat_map(|budget| {
                vec![
                    Truncate::at(budget),
                    Truncate::at(budget).with(Overflow::Cut),
                    Truncate::at(budget).with(Overflow::Mark("...")),
                    Truncate::at(budget).with(Overflow::Mark("::::")),
                ]
            })
            .collect();

        for input in &inputs {
            for &policy in &policies {
                let mut s = String::from(*input);
                policy.enforce_mut(&mut s);
                let expected = policy.enforce(input).into_owned();
                assert_eq!(
                    s,
                    expected,
                    "enforce_mut diverged from enforce: input='{}', policy={:?}",
                    input.escape_unicode(),
                    policy
                );
            }
        }
    }

    // --- enforce_mut: budget boundary sweeps ---

    #[test]
    fn test_enforce_mut_budget_sweep_ellipsis() {
        let input = "hello world";
        for budget in 0..=15 {
            let mut s = String::from(input);
            Truncate::at(budget).enforce_mut(&mut s);
            assert!(
                s.graphemes(true).count() <= budget,
                "budget={}, result='{}' (runes={})",
                budget,
                s,
                s.graphemes(true).count()
            );
        }
    }

    #[test]
    fn test_enforce_mut_budget_sweep_cut() {
        let input = "hello world";
        for budget in 0..=15 {
            let mut s = String::from(input);
            Truncate::at(budget).with(Overflow::Cut).enforce_mut(&mut s);
            assert!(
                s.graphemes(true).count() <= budget,
                "budget={}, result='{}' (runes={})",
                budget,
                s,
                s.graphemes(true).count()
            );
            assert!(
                !s.contains('…'),
                "Cut mode should never produce ellipsis: budget={}, result='{}'",
                budget,
                s
            );
        }
    }

    #[test]
    fn test_enforce_mut_budget_sweep_custom_marker() {
        let input = "hello world";
        for budget in 0..=15 {
            let mut s = String::from(input);
            Truncate::at(budget)
                .with(Overflow::Mark("..."))
                .enforce_mut(&mut s);
            assert!(
                s.graphemes(true).count() <= budget,
                "budget={}, result='{}' (runes={})",
                budget,
                s,
                s.graphemes(true).count()
            );
        }
    }

    #[test]
    fn test_enforce_mut_budget_sweep_multibyte() {
        let input = "🦀🦀🦀🦀🦀";
        for budget in 0..=7 {
            let mut s = String::from(input);
            Truncate::at(budget).enforce_mut(&mut s);
            assert!(
                s.graphemes(true).count() <= budget,
                "budget={}, result='{}' (runes={})",
                budget,
                s,
                s.graphemes(true).count()
            );
        }
    }

    // --- enforce_mut: custom markers ---

    #[test]
    fn test_enforce_mut_custom_marker_triple_dot() {
        let mut s = String::from("hello world");
        Truncate::at(8)
            .with(Overflow::Mark("..."))
            .enforce_mut(&mut s);
        assert_eq!(s, "hello...");
        assert_eq!(s.graphemes(true).count(), 8);
    }

    #[test]
    fn test_enforce_mut_custom_marker_empty_is_like_cut() {
        let mut s = String::from("hello world");
        Truncate::at(5).with(Overflow::Mark("")).enforce_mut(&mut s);
        assert_eq!(s, "hello");
        assert_eq!(s.graphemes(true).count(), 5);
    }

    #[test]
    fn test_enforce_mut_custom_marker_long() {
        let mut s = String::from("hello world");
        Truncate::at(10)
            .with(Overflow::Mark("::::"))
            .enforce_mut(&mut s);
        // 10 runes: 6 content + "::::" (4) = "hello ::::"
        assert_eq!(s, "hello ::::");
        assert_eq!(s.graphemes(true).count(), 10);
    }

    // --- enforce_mut: marker boundary cases ---

    #[test]
    fn test_enforce_mut_budget_equals_marker_length() {
        // Budget 1, marker "…" (1 rune) — no room for content
        let mut s = String::from("hello");
        Truncate::at(1).enforce_mut(&mut s);
        assert_eq!(s, "…");
    }

    #[test]
    fn test_enforce_mut_budget_less_than_marker_length() {
        // Budget 2, marker "..." (3 runes) — trimmed marker
        let mut s = String::from("hello");
        Truncate::at(2)
            .with(Overflow::Mark("..."))
            .enforce_mut(&mut s);
        assert_eq!(s, "..");
    }

    #[test]
    fn test_enforce_mut_budget_zero_with_ellipsis() {
        // Budget 0 — marker "…" (1 rune) exceeds budget, trimmed to empty
        let mut s = String::from("hello");
        Truncate::at(0).enforce_mut(&mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn test_enforce_mut_budget_zero_with_cut() {
        let mut s = String::from("hello");
        Truncate::at(0).with(Overflow::Cut).enforce_mut(&mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn test_enforce_mut_budget_one_with_triple_dot_marker() {
        // Budget 1, marker "..." (3 runes) — trimmed to "."
        let mut s = String::from("hello");
        Truncate::at(1)
            .with(Overflow::Mark("..."))
            .enforce_mut(&mut s);
        assert_eq!(s, ".");
    }

    // --- enforce_mut: capacity preservation ---

    #[test]
    fn test_enforce_mut_capacity_preserved_ellipsis() {
        let mut s = String::from("hello world foo bar baz");
        let cap = s.capacity();
        Truncate::at(5).enforce_mut(&mut s);
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_capacity_preserved_cut() {
        let mut s = String::from("hello world foo bar baz");
        let cap = s.capacity();
        Truncate::at(5).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_capacity_preserved_custom_marker() {
        let mut s = String::from("hello world foo bar baz");
        let cap = s.capacity();
        Truncate::at(8)
            .with(Overflow::Mark("..."))
            .enforce_mut(&mut s);
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_capacity_preserved_marker_too_big() {
        let mut s = String::from("hello world foo bar baz");
        let cap = s.capacity();
        Truncate::at(1)
            .with(Overflow::Mark("xyz"))
            .enforce_mut(&mut s);
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_capacity_preserved_noop() {
        let mut s = String::from("short");
        let cap = s.capacity();
        Truncate::at(100).enforce_mut(&mut s);
        assert_eq!(s, "short");
        assert_eq!(s.capacity(), cap);
    }

    // --- enforce_mut: grapheme boundary safety ---

    #[test]
    fn test_enforce_mut_combining_mark_not_split() {
        let mut s = String::from("e\u{0301}"); // é (decomposed)
        Truncate::at(1).enforce_mut(&mut s);
        assert_eq!(
            s, "e\u{0301}",
            "combining mark must not be severed from base"
        );
    }

    #[test]
    fn test_enforce_mut_multiple_combining_marks() {
        // Budget 1 + Ellipsis = 0 room for content, so use Cut to preserve the grapheme.
        let mut s = String::from("e\u{0301}\u{0308}xyz"); // e + acute + diaeresis
        Truncate::at(1).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "e\u{0301}\u{0308}", "all combining marks preserved");
    }

    #[test]
    fn test_enforce_mut_precomposed_equals_decomposed() {
        // Use strings long enough to actually trigger truncation.
        let precomposed = "\u{00E9}xyz"; // éxyz (NFC): 4 graphemes
        let decomposed = "e\u{0301}xyz"; // éxyz (NFD): 4 graphemes

        let mut s_pre = String::from(precomposed);
        let mut s_de = String::from(decomposed);

        // Budget 2: 1 content rune (é) + 1 marker rune (…)
        Truncate::at(2).enforce_mut(&mut s_pre);
        Truncate::at(2).enforce_mut(&mut s_de);

        // Both produce 2 graphemes: the é rune + ellipsis
        assert_eq!(s_pre.graphemes(true).count(), 2);
        assert_eq!(s_de.graphemes(true).count(), 2);
    }

    #[test]
    fn test_enforce_mut_flag_not_split() {
        let mut s = String::from("\u{1F1EC}\u{1F1E7}"); // 🇬🇧
        Truncate::at(1).enforce_mut(&mut s);
        assert_eq!(s, "\u{1F1EC}\u{1F1E7}", "flag must not be split");
    }

    #[test]
    fn test_enforce_mut_skin_tone_not_split() {
        let mut s = String::from("\u{1F44D}\u{1F3FB}"); // 👍🏻
        Truncate::at(1).enforce_mut(&mut s);
        assert_eq!(
            s, "\u{1F44D}\u{1F3FB}",
            "skin tone must not be split from base"
        );
    }

    #[test]
    fn test_enforce_mut_zwj_sequence_not_split() {
        let mut s = String::from("\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}"); // 👨‍👩‍👧
        Truncate::at(1).enforce_mut(&mut s);
        assert_eq!(
            s, "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
            "ZWJ sequence must not be split"
        );
    }

    #[test]
    fn test_enforce_mut_combining_mark_with_cut() {
        let mut s = String::from("e\u{0301}xyz");
        Truncate::at(1).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "e\u{0301}", "combining mark preserved even with Cut");
    }

    #[test]
    fn test_enforce_mut_flag_with_cut() {
        let mut s = String::from("\u{1F1EC}\u{1F1E7}ab");
        Truncate::at(1).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "\u{1F1EC}\u{1F1E7}", "flag preserved even with Cut");
    }

    // --- enforce_mut: multi-byte content ---

    #[test]
    fn test_enforce_mut_multibyte_crabs() {
        let mut s = String::from("🦀🦀🦀🦀");
        Truncate::at(3).enforce_mut(&mut s);
        assert_eq!(s, "🦀🦀…");
        assert_eq!(s.graphemes(true).count(), 3);
    }

    #[test]
    fn test_enforce_mut_mixed_ascii_and_multibyte() {
        let mut s = String::from("hello🦀world");
        Truncate::at(6).enforce_mut(&mut s);
        // Budget 6, marker 1 rune, content max 5: "hello" + "…" = "hello…"
        assert_eq!(s, "hello…");
        assert_eq!(s.graphemes(true).count(), 6);
    }

    #[test]
    fn test_enforce_mut_multibyte_cut_at_boundary() {
        let mut s = String::from("🦀🦀🦀");
        Truncate::at(2).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "🦀🦀");
        // Verify it's valid UTF-8
        assert!(s.is_char_boundary(s.len()));
    }

    // --- enforce_mut: repeated mutation ---

    #[test]
    fn test_enforce_mut_repeated_truncation_ellipsis() {
        let mut s = String::from("hello world foo bar baz");
        let cap = s.capacity();

        Truncate::at(15).enforce_mut(&mut s);
        assert_eq!(s.graphemes(true).count(), 15);
        assert_eq!(s.capacity(), cap);

        Truncate::at(8).enforce_mut(&mut s);
        assert_eq!(s.graphemes(true).count(), 8);
        assert_eq!(s.capacity(), cap);

        Truncate::at(3).enforce_mut(&mut s);
        assert_eq!(s.graphemes(true).count(), 3);
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_repeated_truncation_cut() {
        let mut s = String::from("hello world foo bar baz");
        let cap = s.capacity();

        Truncate::at(10).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "hello worl");
        assert_eq!(s.capacity(), cap);

        Truncate::at(5).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "hello");
        assert_eq!(s.capacity(), cap);

        Truncate::at(2).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s, "he");
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_repeated_mixed_modes() {
        let mut s = String::from("hello world foo bar baz");
        let cap = s.capacity();

        Truncate::at(12).enforce_mut(&mut s);
        assert_eq!(s.graphemes(true).count(), 12);

        Truncate::at(8).with(Overflow::Cut).enforce_mut(&mut s);
        assert_eq!(s.graphemes(true).count(), 8);
        assert!(!s.contains('…'));

        Truncate::at(4).enforce_mut(&mut s);
        assert_eq!(s.graphemes(true).count(), 4);
        assert!(s.ends_with('…'));

        assert_eq!(s.capacity(), cap);
    }

    // --- enforce_mut: exact fit edge cases ---

    #[test]
    fn test_enforce_mut_exact_fit_consumes_marker_space() {
        // Budget 10, marker "…" (1 rune), content "0123456789" (10 runes)
        // Content fits within budget by consuming the marker's reserved space
        let mut s = String::from("0123456789");
        let cap = s.capacity();
        Truncate::at(10).enforce_mut(&mut s);
        assert_eq!(s, "0123456789");
        assert_eq!(s.capacity(), cap);
    }

    #[test]
    fn test_enforce_mut_one_over_exact_fit_truncates() {
        // Budget 10, marker "…" (1 rune), content "0123456789A" (11 runes)
        // One over — must truncate to 9 content + marker
        let mut s = String::from("0123456789A");
        Truncate::at(10).enforce_mut(&mut s);
        assert_eq!(s, "012345678…");
        assert_eq!(s.graphemes(true).count(), 10);
    }

    #[test]
    fn test_enforce_mut_exact_fit_with_custom_marker() {
        // Budget 8, marker "..." (3 runes), content "abcde" (5 runes)
        // 5 + 3 = 8 — exact fit, no truncation
        let mut s = String::from("abcde");
        let cap = s.capacity();
        Truncate::at(8)
            .with(Overflow::Mark("..."))
            .enforce_mut(&mut s);
        assert_eq!(s, "abcde");
        assert_eq!(s.capacity(), cap);
    }

    // --- enforce_mut: default trait impl correctness ---
    //
    // Wraps a Truncate and delegates enforce() but does NOT override enforce_mut,
    // so the default trait implementation is exercised. This validates that the
    // ptr::eq + len check in the default impl correctly handles:
    //   - Cow::Owned (marker appended)
    //   - Cow::Borrowed subslice (Cut mode)
    //   - Cow::Borrowed foreign ptr (marker-too-big)
    //   - Cow::Borrowed full (no change)

    struct DefaultImplDelegate(Truncate<Runes>);

    impl TruncationPolicy for DefaultImplDelegate {
        fn enforce<'a>(self, subject: &'a str) -> Cow<'a, str> {
            self.0.enforce(subject)
        }
        // enforce_mut intentionally NOT overridden — uses default
    }

    #[test]
    fn test_default_enforce_mut_ellipsis_truncates() {
        let mut s = String::from("hello world");
        DefaultImplDelegate(Truncate::at(8)).enforce_mut(&mut s);
        assert_eq!(s, "hello w…");
    }

    #[test]
    fn test_default_enforce_mut_cut_truncates() {
        // Exercises the Cow::Borrowed subslice path in the default impl
        let mut s = String::from("hello world");
        DefaultImplDelegate(Truncate::at(5).with(Overflow::Cut)).enforce_mut(&mut s);
        assert_eq!(s, "hello");
    }

    #[test]
    fn test_default_enforce_mut_marker_too_big() {
        // Exercises the Cow::Borrowed foreign-pointer path in the default impl
        let mut s = String::from("hello");
        DefaultImplDelegate(Truncate::at(1).with(Overflow::Mark("xyz"))).enforce_mut(&mut s);
        assert_eq!(s, "z");
    }

    #[test]
    fn test_default_enforce_mut_noop_when_fits() {
        // Exercises the Cow::Borrowed full-string skip path in the default impl
        let mut s = String::from("hello");
        DefaultImplDelegate(Truncate::at(10)).enforce_mut(&mut s);
        assert_eq!(s, "hello");
    }

    #[test]
    fn test_default_enforce_mut_parity_with_truncate_override() {
        // Comprehensive parity: default impl must match Truncate's optimized impl
        let inputs = [
            "hello",
            "hello world",
            "",
            "🦀🦀🦀",
            "e\u{0301}xyz",
            "\u{1F1EC}\u{1F1E7}ab",
        ];

        let policies: Vec<Truncate<Runes>> = (0..=12)
            .flat_map(|budget| {
                vec![
                    Truncate::at(budget),
                    Truncate::at(budget).with(Overflow::Cut),
                    Truncate::at(budget).with(Overflow::Mark("...")),
                ]
            })
            .collect();

        for input in &inputs {
            for &policy in &policies {
                // Default impl path
                let mut s_default = String::from(*input);
                DefaultImplDelegate(policy).enforce_mut(&mut s_default);

                // Truncate's optimized override path
                let mut s_optimized = String::from(*input);
                policy.enforce_mut(&mut s_optimized);

                assert_eq!(
                    s_default,
                    s_optimized,
                    "default impl diverged from optimized: input='{}', policy={:?}",
                    input.escape_unicode(),
                    policy
                );
            }
        }
    }

    // --- truncating_join ---

    #[test]
    fn test_truncating_join_fits() {
        let result = truncating_join(["a", "b", "c"], ", ", Truncate::at(100));
        assert_eq!(result, "a, b, c");
    }

    #[test]
    fn test_truncating_join_truncates() {
        let result = truncating_join(["hello", "world", "foo"], ", ", Truncate::at(12));
        assert!(
            result.graphemes(true).count() <= 12,
            "Result '{}' exceeds budget",
            result
        );
        assert!(result.ends_with("…"));
    }

    #[test]
    fn test_truncating_join_empty_items() {
        let items: Vec<&str> = vec![];
        let result = truncating_join(items, ", ", Truncate::at(100));
        assert_eq!(result, "");
    }

    #[test]
    fn test_truncating_join_single_item_too_long() {
        let result = truncating_join(["superlongstring"], ", ", Truncate::at(5));
        assert!(
            result.graphemes(true).count() <= 5,
            "Result '{}' exceeds budget",
            result
        );
        assert!(result.ends_with("…") || result.graphemes(true).count() <= 5);
    }

    #[test]
    fn test_truncating_join_exact_fit() {
        let result = truncating_join(["abc"], ", ", Truncate::at(3));
        assert_eq!(result, "abc");
    }

    #[test]
    fn test_truncating_join_max_length_zero() {
        let result = truncating_join(["hello"], ", ", Truncate::at(0));
        assert!(result.is_empty(), "Result should be empty");
    }

    #[test]
    fn test_truncating_join_postcondition_never_exceeds_max() {
        // Stress test the postcondition with various inputs
        for max_len in 0..30 {
            let result = truncating_join(
                ["alpha", "bravo", "charlie", "delta", "echo"],
                ", ",
                Truncate::at(max_len),
            );
            assert!(
                result.graphemes(true).count() <= max_len,
                "max_len={}, result='{}' (runes={})",
                max_len,
                result,
                result.graphemes(true).count()
            );
        }
    }

    #[test]
    fn test_truncating_join_utf8_boundary_safety() {
        // "🦀" is 1 char, but 4 bytes.
        // This test ensures we truncate correctly based on character count.
        let result = truncating_join(["🦀🦀🦀"], ",", Truncate::at(2).with(Overflow::Mark(".")));
        // Budget 2 runes. Marker "." is 1 rune. Target content is 1 rune.
        // So "🦀" (1 rune) + "." (1 rune) -> "🦀."
        assert_eq!(result.graphemes(true).count(), 2);
        assert_eq!(result, "🦀.");
    }

    #[test]
    fn test_truncating_join_utf8_truncate_safety() {
        // Budget 4 runes, marker ".", delimiter ","
        // Items: ["🦀", "🦀", "🦀"]
        // Item 1: "🦀" (1 rune)
        // Delim: "," (1 rune)
        // Item 2: "🦀" (1 rune) -> Total 3 runes.
        // Delim: "," (1 rune) -> Total 4 runes.
        // Item 3: "🦀" (1 rune) -> Total 5 runes > 4 runes.
        // Target content: 4 - 1 = 3 runes.
        // Content should be "🦀,🦀" (3 runes)
        // Then add "." -> "🦀,🦀."
        let result = truncating_join(
            ["🦀", "🦀", "🦀"],
            ",",
            Truncate::at(4).with(Overflow::Mark(".")),
        );
        assert_eq!(result.graphemes(true).count(), 4);
        assert_eq!(result, "🦀,🦀.");
    }
}
