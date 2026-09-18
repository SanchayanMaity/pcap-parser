use std::borrow::Cow;
use std::convert::TryFrom;
use std::fmt;

use nom::combinator::{complete, map_parser};
use nom::multi::many0;
use nom::{bytes::streaming::take, error::ParseError};
use nom::{IResult, Parser as _};
use rusticata_macros::{align32, newtype_enum};

use crate::endianness::{PcapBE, PcapEndianness, PcapLE};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct OptionCode(pub u16);

newtype_enum! {
impl debug OptionCode {
    EndOfOpt = 0,
    Comment = 1,
    ShbHardware = 2,
    IfName = 2,
    IsbStartTime = 2,
    ShbOs = 3,
    IfDescription = 3,
    IsbEndTime = 3,
    ShbUserAppl = 4,
    IfIpv4Addr = 4,
    IsbIfRecv = 4,
    IsbIfDrop = 5,
    IfMacAddr = 6,
    IsbFilterAccept = 6,
    IfEuiAddr = 7,
    IsbOsDrop = 7,
    IfSpeed = 8,
    IsbUsrDeliv = 8,
    IfTsresol = 9,
    IfTzone = 10,
    IfFilter = 11,
    IfOs = 12,
    IfTsoffset = 14,
    IfTxSpeed = 16,
    IfRxSpeed = 17,
    Custom2988 = 2988,
    Custom2989 = 2989,
    Custom19372 = 19372,
    Custom19373 = 19373,
}
}

/// The error type which is returned when calling functions on [PcapNGOption]
#[derive(Debug, PartialEq)]
pub enum PcapNGOptionError {
    InvalidLength,
    Utf8Error,
}

impl fmt::Display for PcapNGOptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PcapNGOptionError::InvalidLength => write!(f, "Invalid length"),
            PcapNGOptionError::Utf8Error => write!(f, "Invalid UTF-8 string"),
        }
    }
}

impl std::error::Error for PcapNGOptionError {}

/// The byte order used to encode the integer values of a section
///
/// Integer fields of blocks and options are stored using the byte order of the section they
/// belong to. The byte order of a section is given by its Section Header Block, and the value
/// is available using [InterfaceDescriptionBlock::endian](super::InterfaceDescriptionBlock::endian)
/// or [InterfaceStatisticsBlock::endian](super::InterfaceStatisticsBlock::endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PcapNGEndianness {
    /// Little-endian
    LittleEndian,
    /// Big-endian
    BigEndian,
}

impl PcapNGEndianness {
    /// Return the byte order of a block, given its block type field and expected magic
    ///
    /// Parsers read the block type field as raw little-endian octets, so a block type equal to
    /// the byte-swapped magic means the block was read from a big-endian section. The returned
    /// value is only meaningful for blocks obtained from a parser function.
    #[inline]
    pub(crate) const fn from_block_type(block_type: u32, magic: u32) -> Self {
        if block_type == magic.swap_bytes() {
            PcapNGEndianness::BigEndian
        } else {
            PcapNGEndianness::LittleEndian
        }
    }

    #[inline]
    pub(crate) fn i32_from_bytes(self, b: [u8; 4]) -> i32 {
        match self {
            PcapNGEndianness::LittleEndian => i32::from_le_bytes(b),
            PcapNGEndianness::BigEndian => i32::from_be_bytes(b),
        }
    }

    #[inline]
    pub(crate) fn u32_from_bytes(self, b: [u8; 4]) -> u32 {
        match self {
            PcapNGEndianness::LittleEndian => u32::from_le_bytes(b),
            PcapNGEndianness::BigEndian => u32::from_be_bytes(b),
        }
    }

    #[inline]
    pub(crate) fn i64_from_bytes(self, b: [u8; 8]) -> i64 {
        match self {
            PcapNGEndianness::LittleEndian => i64::from_le_bytes(b),
            PcapNGEndianness::BigEndian => i64::from_be_bytes(b),
        }
    }

    #[inline]
    pub(crate) fn u64_from_bytes(self, b: [u8; 8]) -> u64 {
        match self {
            PcapNGEndianness::LittleEndian => u64::from_le_bytes(b),
            PcapNGEndianness::BigEndian => u64::from_be_bytes(b),
        }
    }
}

/// A PcapNG option
#[derive(Debug)]
pub struct PcapNGOption<'a> {
    /// The numeric code for the option
    ///
    /// Note that codes are relative to the block type, and same codes are used for different
    /// things (for ex 2 is `shb_hardware` if the block is a SHB, but 2 is `if_name` for an IDB)
    pub code: OptionCode,
    /// The declared length for the option
    ///
    /// Note that `value.len()` can be greater than `len`, because data is padded to a 32-bit boundary
    pub len: u16,
    /// The raw value (including padding) of the option
    ///
    /// See [PcapNGOption::as_bytes] to get the value truncated to `len`.
    pub value: Cow<'a, [u8]>,
}

impl PcapNGOption<'_> {
    /// Return a reference to the option value, as raw bytes (not related to the `len` field)
    #[inline]
    pub fn value(&self) -> &[u8] {
        self.value.as_ref()
    }

    /// Return a reference to the option value, using the `len` field to limit it, or None if length is invalid
    pub fn as_bytes(&self) -> Result<&[u8], PcapNGOptionError> {
        let len = usize::from(self.len);
        if len <= self.value.len() {
            Ok(&self.value[..len])
        } else {
            Err(PcapNGOptionError::InvalidLength)
        }
    }

    /// Return the option value interpreted as string
    ///
    /// Returns an error if the length of the option is invalid, or if the value is not valid UTF-8.
    pub fn as_str(&self) -> Result<&str, PcapNGOptionError> {
        self.as_bytes()
            .and_then(|b| std::str::from_utf8(b).or(Err(PcapNGOptionError::Utf8Error)))
    }

    /// Return the option value interpreted as u8, or an error
    ///
    /// Option data length and declared length must be exactly 1 byte
    pub fn as_u8(&self) -> Result<u8, PcapNGOptionError> {
        match self.value().first() {
            Some(&b) if self.len == 1 => Ok(b),
            _ => Err(PcapNGOptionError::InvalidLength),
        }
    }

    /// Return the option value, as an array of `N` bytes, or an error
    ///
    /// Option data length and declared length must be exactly `N` bytes
    fn as_array<const N: usize>(&self) -> Result<[u8; N], PcapNGOptionError> {
        if usize::from(self.len) != N {
            return Err(PcapNGOptionError::InvalidLength);
        }
        <[u8; N]>::try_from(self.value()).or(Err(PcapNGOptionError::InvalidLength))
    }

    /// Return the option value interpreted as i32, using the given byte order, or an error
    ///
    /// Option data length and declared length must be exactly 4 bytes
    pub fn as_i32(&self, endian: PcapNGEndianness) -> Result<i32, PcapNGOptionError> {
        self.as_array::<4>().map(|b| endian.i32_from_bytes(b))
    }

    /// Return the option value interpreted as i32 (little-endian), or an error
    ///
    /// Option data length and declared length must be exactly 4 bytes
    #[inline]
    pub fn as_i32_le(&self) -> Result<i32, PcapNGOptionError> {
        self.as_i32(PcapNGEndianness::LittleEndian)
    }

    /// Return the option value interpreted as u32, using the given byte order, or an error
    ///
    /// Option data length and declared length must be exactly 4 bytes
    pub fn as_u32(&self, endian: PcapNGEndianness) -> Result<u32, PcapNGOptionError> {
        self.as_array::<4>().map(|b| endian.u32_from_bytes(b))
    }

    /// Return the option value interpreted as u32 (little-endian), or an error
    ///
    /// Option data length and declared length must be exactly 4 bytes
    #[inline]
    pub fn as_u32_le(&self) -> Result<u32, PcapNGOptionError> {
        self.as_u32(PcapNGEndianness::LittleEndian)
    }

    /// Return the option value interpreted as i64, using the given byte order, or an error
    ///
    /// Option data length and declared length must be exactly 8 bytes
    pub fn as_i64(&self, endian: PcapNGEndianness) -> Result<i64, PcapNGOptionError> {
        self.as_array::<8>().map(|b| endian.i64_from_bytes(b))
    }

    /// Return the option value interpreted as i64 (little-endian), or an error
    ///
    /// Option data length and declared length must be exactly 8 bytes
    #[inline]
    pub fn as_i64_le(&self) -> Result<i64, PcapNGOptionError> {
        self.as_i64(PcapNGEndianness::LittleEndian)
    }

    /// Return the option value interpreted as u64, using the given byte order, or an error
    ///
    /// Option data length and declared length must be exactly 8 bytes
    pub fn as_u64(&self, endian: PcapNGEndianness) -> Result<u64, PcapNGOptionError> {
        self.as_array::<8>().map(|b| endian.u64_from_bytes(b))
    }

    /// Return the option value interpreted as u64 (little-endian), or an error
    ///
    /// Option data length and declared length must be exactly 8 bytes
    #[inline]
    pub fn as_u64_le(&self) -> Result<u64, PcapNGOptionError> {
        self.as_u64(PcapNGEndianness::LittleEndian)
    }

    /// Return the option value interpreted as a timestamp (two 32-bit values),
    /// using the given byte order, or an error
    ///
    /// Option data length and declared length must be exactly 8 bytes
    pub fn as_ts(&self, endian: PcapNGEndianness) -> Result<(u32, u32), PcapNGOptionError> {
        let b = self.as_array::<8>()?;
        let ts_high = endian.u32_from_bytes([b[0], b[1], b[2], b[3]]);
        let ts_low = endian.u32_from_bytes([b[4], b[5], b[6], b[7]]);
        Ok((ts_high, ts_low))
    }
}

/// Parse a pcap-ng Option (little-endian)
#[inline]
pub fn parse_option_le<'i, E: ParseError<&'i [u8]>>(
    i: &'i [u8],
) -> IResult<&'i [u8], PcapNGOption<'i>, E> {
    parse_option::<PcapLE, E>(i)
}

/// Parse a pcap-ng Option (big-endian)
#[inline]
pub fn parse_option_be<'i, E: ParseError<&'i [u8]>>(
    i: &'i [u8],
) -> IResult<&'i [u8], PcapNGOption<'i>, E> {
    parse_option::<PcapBE, E>(i)
}

pub(crate) fn parse_option<'i, En: PcapEndianness, E: ParseError<&'i [u8]>>(
    i: &'i [u8],
) -> IResult<&'i [u8], PcapNGOption<'i>, E> {
    let (i, code) = En::parse_u16(i)?;
    let (i, len) = En::parse_u16(i)?;
    let (i, value) = take(align32!(len as u32))(i)?;
    let option = PcapNGOption {
        code: OptionCode(code),
        len,
        value: Cow::Borrowed(value),
    };
    Ok((i, option))
}

pub(crate) fn opt_parse_options<'i, En: PcapEndianness, E: ParseError<&'i [u8]>>(
    i: &'i [u8],
    len: usize,
    opt_offset: usize,
) -> IResult<&'i [u8], Vec<PcapNGOption<'i>>, E> {
    if len > opt_offset {
        map_parser(
            take(len - opt_offset),
            many0(complete(parse_option::<En, E>)),
        )
        .parse(i)
    } else {
        Ok((i, Vec::new()))
    }
}

#[inline]
pub(crate) fn options_find_map<'a, F, O>(
    options: &'a [PcapNGOption],
    code: OptionCode,
    f: F,
) -> Option<Result<O, PcapNGOptionError>>
where
    F: Fn(&'a PcapNGOption) -> Result<O, PcapNGOptionError>,
{
    options
        .iter()
        .find_map(|opt| if opt.code == code { Some(f(opt)) } else { None })
}

pub(crate) fn options_get_as_bytes<'a>(
    options: &'a [PcapNGOption],
    code: OptionCode,
) -> Option<Result<&'a [u8], PcapNGOptionError>> {
    options_find_map(options, code, |opt| opt.as_bytes())
}

pub(crate) fn options_get_as_str<'a>(
    options: &'a [PcapNGOption],
    code: OptionCode,
) -> Option<Result<&'a str, PcapNGOptionError>> {
    options_find_map(options, code, |opt| opt.as_str())
}

pub(crate) fn options_get_as_u8(
    options: &[PcapNGOption],
    code: OptionCode,
) -> Option<Result<u8, PcapNGOptionError>> {
    options_find_map(options, code, |opt| opt.as_u8())
}

pub(crate) fn options_get_as_i64(
    options: &[PcapNGOption],
    code: OptionCode,
    endian: PcapNGEndianness,
) -> Option<Result<i64, PcapNGOptionError>> {
    options_find_map(options, code, |opt| opt.as_i64(endian))
}

pub(crate) fn options_get_as_u64(
    options: &[PcapNGOption],
    code: OptionCode,
    endian: PcapNGEndianness,
) -> Option<Result<u64, PcapNGOptionError>> {
    options_find_map(options, code, |opt| opt.as_u64(endian))
}

pub(crate) fn options_get_as_ts(
    options: &[PcapNGOption],
    code: OptionCode,
    endian: PcapNGEndianness,
) -> Option<Result<(u32, u32), PcapNGOptionError>> {
    options_find_map(options, code, |opt| opt.as_ts(endian))
}
