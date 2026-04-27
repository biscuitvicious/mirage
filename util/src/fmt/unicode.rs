use std::{
    fmt::{self, Debug, Display, Formatter},
    hash::Hash,
    iter::Sum,
    ops::{Add, AddAssign, Sub, SubAssign},
};

use unicode_segmentation::UnicodeSegmentation;

#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub enum GlyphTag {
    /// Count extended grapheme clusters, aka runes — what we normally think of
    /// as individual "letters" or "symbols" of our written alphabet.
    Runes,

    /// Count Unicode scalar values (`chars()`), splitting at extended grapheme
    /// rune boundaries.
    Chars,

    /// Count UTF-8 bytes, splitting at extended grapheme rune boundaries.
    Bytes,
}

impl Display for GlyphTag {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            GlyphTag::Runes => write!(f, "runes"),
            GlyphTag::Chars => write!(f, "chars"),
            GlyphTag::Bytes => write!(f, "bytes"),
        }
    }
}

pub trait Glyph:
    Sized + Copy + Clone + Debug + Default + Eq + PartialEq + Ord + PartialOrd + Hash
{
    fn tag() -> GlyphTag;

    fn of(len: usize) -> Length<Self> {
        Length {
            len,
            tag: Self::tag(),
            _primitive: Self::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Runes;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Chars;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Bytes;

impl Glyph for Runes {
    fn tag() -> GlyphTag {
        GlyphTag::Runes
    }
}

impl Glyph for Chars {
    fn tag() -> GlyphTag {
        GlyphTag::Chars
    }
}

impl Glyph for Bytes {
    fn tag() -> GlyphTag {
        GlyphTag::Bytes
    }
}

impl Display for Runes {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Self::tag())
    }
}

impl Display for Chars {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Self::tag())
    }
}

impl Display for Bytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Self::tag())
    }
}

/// Unicode length measurement: how we count "length" for a given unit.
///
/// Defaults to runes via [`From<usize>`].
/// Use the [`IntoLength`] extension methods on `usize` for explicit modes:
///
/// ```ignore
/// 10              // → Length<Runes>(10) (default)
/// 10.runes()      // → Length<Runes>(10)
/// 10.chars()      // → Length<Chars>(10)
/// 10.bytes()      // → Length<Bytes>(10)
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Length<G: Glyph> {
    pub len: usize,
    tag: GlyphTag,
    _primitive: G,
}

impl<G: Glyph> Length<G> {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<G: Glyph> Default for Length<G> {
    fn default() -> Self {
        Self {
            len: 0,
            tag: G::tag(),
            _primitive: G::default(),
        }
    }
}

impl<G: Glyph> Add for Length<G> {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self {
            len: self.len + rhs.len,
            tag: self.tag,
            _primitive: self._primitive,
        }
    }
}

impl<G: Glyph> AddAssign for Length<G> {
    fn add_assign(&mut self, rhs: Self) {
        self.len += rhs.len;
    }
}

impl<G: Glyph> Sub for Length<G> {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self {
            len: self.len - rhs.len,
            tag: self.tag,
            _primitive: self._primitive,
        }
    }
}

impl<G: Glyph> SubAssign for Length<G> {
    fn sub_assign(&mut self, rhs: Self) {
        self.len -= rhs.len;
    }
}

pub(crate) fn rune_weights<G: Glyph>(subject: &str) -> impl Iterator<Item = Weight<G>> {
    subject.graphemes(true).map(|grapheme| {
        let num_bytes = grapheme.len();

        let num_glyphs = match G::tag() {
            GlyphTag::Runes => 1,
            GlyphTag::Chars => grapheme.chars().count(),
            GlyphTag::Bytes => num_bytes,
        };

        Weight::of(G::of(num_glyphs), num_bytes.bytes())
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub(crate) struct Weight<G: Glyph> {
    pub(crate) glyphs: Length<G>,
    pub(crate) bytes: Length<Bytes>,
}

impl<G: Glyph> Weight<G> {
    fn of(glyphs: Length<G>, bytes: Length<Bytes>) -> Self {
        Weight { glyphs, bytes }
    }
}

impl<G: Glyph> Add for Weight<G> {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self {
            glyphs: self.glyphs + rhs.glyphs,
            bytes: self.bytes + rhs.bytes,
        }
    }
}

impl<G: Glyph> AddAssign for Weight<G> {
    fn add_assign(&mut self, rhs: Self) {
        self.glyphs += rhs.glyphs;
        self.bytes += rhs.bytes;
    }
}

impl<G: Glyph> Sub for Weight<G> {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self {
            glyphs: self.glyphs - rhs.glyphs,
            bytes: self.bytes - rhs.bytes,
        }
    }
}

impl<G: Glyph> SubAssign for Weight<G> {
    fn sub_assign(&mut self, rhs: Self) {
        self.glyphs -= rhs.glyphs;
        self.bytes -= rhs.bytes;
    }
}

impl<G: Glyph> Sum for Weight<G> {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Weight::default(), |acc, item| acc + item)
    }
}

impl From<usize> for Length<Runes> {
    fn from(len: usize) -> Self {
        Runes::of(len)
    }
}

/// Extension trait for constructing [`Length`] from `usize` literals.
///
/// ```ignore
/// use util::fmt::unicode::IntoLength;
/// let byte_budget = 64.bytes();     // Length<Bytes>(64)
/// let char_budget = 80.chars();     // Length<Chars>(80)
/// let default     = Length::from(40); // Length<Runes>(40) — or just pass 40
///                                   // directly
/// ```
pub trait IntoLength: Sized {
    /// Budget in UTF-8 bytes.
    fn bytes(self) -> Length<Bytes>;

    /// Budget in Unicode scalar values (`chars()`).
    fn chars(self) -> Length<Chars>;

    /// Budget in runes (extended grapheme clusters).
    fn runes(self) -> Length<Runes>;

    fn of<G: Glyph>(self) -> Length<G>;
}

impl IntoLength for usize {
    fn bytes(self) -> Length<Bytes> {
        Bytes::of(self)
    }

    fn chars(self) -> Length<Chars> {
        Chars::of(self)
    }

    fn runes(self) -> Length<Runes> {
        Runes::of(self)
    }

    fn of<G: Glyph>(self) -> Length<G> {
        G::of(self)
    }
}
