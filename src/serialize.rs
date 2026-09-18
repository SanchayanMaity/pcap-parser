use crate::pcap::*;
use crate::pcapng::*;
use cookie_factory::bytes::{le_i32, le_i64, le_u16, le_u32};
use cookie_factory::combinator::slice;
use cookie_factory::multi::many_ref;
use cookie_factory::sequence::tuple;
use cookie_factory::{gen, GenError, SerializeFn};
use rusticata_macros::align32;
use std::borrow::Cow;
use std::io::Write;

/// Common trait for all serialization functions
pub trait ToVec {
    /// Serialize to bytes representation (little-endian).
    /// Check values and fix all fields before serializing.
    fn to_vec(&mut self) -> Result<Vec<u8>, GenError> {
        self.fix();
        self.to_vec_raw()
    }

    /// Check and correct all fields: use magic, fix lengths fields and other values if possible.
    ///
    /// This also converts the integer option values of a block read from a big-endian section.
    fn fix(&mut self) {}

    /// Serialize to bytes representation (little-endian). Do not check values
    ///
    /// Blocks read from a big-endian section must be converted with [ToVec::fix] first.
    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError>;
}

impl ToVec for PcapHeader {
    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(24);

        gen(
            tuple((
                le_u32(self.magic_number),
                le_u16(self.version_major),
                le_u16(self.version_minor),
                le_i32(self.thiszone),
                le_u32(self.sigfigs),
                le_u32(self.snaplen),
                le_u32(self.network.0 as u32),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for LegacyPcapBlock<'_> {
    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(self.data.len() + 16);

        gen(
            tuple((
                le_u32(self.ts_sec),
                le_u32(self.ts_usec),
                le_u32(self.caplen),
                le_u32(self.origlen),
                slice(self.data),
            )),
            &mut v,
        )
        // pcap records have no alignment constraints
        .map(|res| res.0.to_vec())
    }
}

fn padding_for<'a, W: Write + 'a>(unaligned_length: u32) -> impl SerializeFn<W> + 'a {
    let length = align32!(unaligned_length) - unaligned_length;
    slice(if length > 0 {
        &[0, 0, 0, 0][..length as usize]
    } else {
        b""
    })
}

impl ToVec for PcapNGOption<'_> {
    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::new();
        gen(pcapngoption_le(self), &mut v).map(|res| res.0.to_vec())
    }
}

fn pcapngoption_le<'a, 'b: 'a, W: Write + 'a>(i: &'b PcapNGOption) -> impl SerializeFn<W> + 'a {
    tuple((
        le_u16(i.code.0),
        le_u16(i.len),
        slice(&i.value),
        padding_for(i.value.len() as u32),
    ))
}

fn options_length(options: &[PcapNGOption]) -> usize {
    options.iter().map(|o| align32!(4 + o.value.len())).sum()
}

fn fix_options(options: &mut Vec<PcapNGOption>) {
    options.retain(|e| e.code != OptionCode::EndOfOpt);
    if options.is_empty() {
        // No EndOfOpt is required if there are no options.
    } else {
        options.push(PcapNGOption {
            code: OptionCode::EndOfOpt,
            len: 0,
            value: Cow::Borrowed(&[]),
        })
    }
}

impl ToVec for SectionHeaderBlock<'_> {
    /// Check and correct all fields: use magic, version and fix lengths fields
    fn fix(&mut self) {
        self.block_type = SHB_MAGIC;
        // XXX bom as BE could be valid
        self.bom = BOM_MAGIC;
        self.major_version = 1;
        self.minor_version = 0;
        fix_options(&mut self.options);
        // fix length
        let length = (28 + options_length(&self.options)) as u32;
        self.block_len1 = length;
        self.block_len2 = length;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u32(self.bom),
                le_u16(self.major_version),
                le_u16(self.minor_version),
                le_i64(self.section_len),
                many_ref(&self.options, pcapngoption_le),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

// Enhanced Packet Block option codes (draft-ietf-opsawg-pcapng, section 4.6)
const EPB_FLAGS: OptionCode = OptionCode(2);
const EPB_DROPCOUNT: OptionCode = OptionCode(4);
const EPB_PACKETID: OptionCode = OptionCode(5);
const EPB_QUEUE: OptionCode = OptionCode(6);
const EPB_PROCESSID_THREADID: OptionCode = OptionCode(8);

/// Integer options of a block type, with the size of the byte-swapped unit
///
/// A timestamp option is made of two 32-bit words, so its unit size is 4.
type IntegerOptions = &'static [(OptionCode, usize)];

/// Integer options of the Interface Description Block
///
/// `if_tsoffset` is not listed: it is rewritten from the decoded field by `fix`.
const IDB_INTEGER_OPTIONS: IntegerOptions = &[
    (OptionCode::IfTzone, 4),
    (OptionCode::IfSpeed, 8),
    (OptionCode::IfTxSpeed, 8),
    (OptionCode::IfRxSpeed, 8),
];

/// Integer options of the Interface Statistic Block
const ISB_INTEGER_OPTIONS: IntegerOptions = &[
    (OptionCode::IsbStartTime, 4),
    (OptionCode::IsbEndTime, 4),
    (OptionCode::IsbIfRecv, 8),
    (OptionCode::IsbIfDrop, 8),
    (OptionCode::IsbFilterAccept, 8),
    (OptionCode::IsbOsDrop, 8),
    (OptionCode::IsbUsrDeliv, 8),
];

/// Integer options of the Enhanced Packet Block
const EPB_INTEGER_OPTIONS: IntegerOptions = &[
    (EPB_FLAGS, 4),
    (EPB_DROPCOUNT, 8),
    (EPB_PACKETID, 8),
    (EPB_QUEUE, 4),
    (EPB_PROCESSID_THREADID, 8),
];

/// Re-encode the integer options of a block read from a big-endian section
///
/// The serializer always writes little-endian blocks, while option values are copied as raw
/// bytes. The options listed in `int_options` are byte-swapped, including values with a
/// non-standard declared length. All other options (strings and opaque byte sequences, for ex.
/// `if_MACaddr`) are left unchanged.
fn reencode_options(
    options: &mut [PcapNGOption],
    int_options: IntegerOptions,
    endian: PcapNGEndianness,
) {
    if endian == PcapNGEndianness::LittleEndian {
        return;
    }
    for opt in options.iter_mut() {
        let unit_size = match int_options.iter().find(|(code, _)| *code == opt.code) {
            Some((_, unit_size)) => *unit_size,
            None => continue,
        };
        let mut value = match opt.as_bytes() {
            Ok(value) => value.to_vec(),
            Err(_) => continue,
        };
        // A value shorter than the spec-defined unit is invalid, but still has to be
        // byte-swapped so it does not stay in the source byte order.
        let unit_size = unit_size.min(value.len());
        if unit_size == 0 {
            continue;
        }
        for unit in value.chunks_exact_mut(unit_size) {
            unit.reverse();
        }
        opt.value = Cow::Owned(value);
    }
}

impl ToVec for InterfaceDescriptionBlock<'_> {
    /// Check and correct all fields: use magic, set time resolution and fix lengths fields
    fn fix(&mut self) {
        // the byte order must be read before the block type is overwritten
        let endian = self.endian();
        self.block_type = IDB_MAGIC;
        self.reserved = 0;
        reencode_options(&mut self.options, IDB_INTEGER_OPTIONS, endian);
        // check time resolutopn
        if !self.options.iter().any(|o| o.code == OptionCode::IfTsresol) {
            let tsresol_bytes = vec![self.if_tsresol, 0, 0, 0];
            self.options.push(PcapNGOption {
                code: OptionCode::IfTsresol,
                len: 1,
                value: Cow::Owned(tsresol_bytes),
            });
        }
        // A block read from a big-endian section has raw option bytes in that byte order:
        // rewrite them from the decoded field. For little-endian blocks, keep the option
        // as-is so direct edits to `options` are not discarded.
        let tsoffset_bytes = self.if_tsoffset.to_le_bytes();
        match self
            .options
            .iter_mut()
            .find(|o| o.code == OptionCode::IfTsoffset)
        {
            Some(opt) if endian == PcapNGEndianness::BigEndian => {
                opt.len = 8;
                opt.value = Cow::Owned(tsoffset_bytes.to_vec());
            }
            Some(_) => (),
            None => {
                self.options.push(PcapNGOption {
                    code: OptionCode::IfTsoffset,
                    len: 8,
                    value: Cow::Owned(tsoffset_bytes.to_vec()),
                });
            }
        }
        fix_options(&mut self.options);
        // fix length
        let length = (20 + options_length(&self.options)) as u32;
        self.block_len1 = length;
        self.block_len2 = length;
    }

    /// Serialize to bytes representation. Do not check values
    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u16(self.linktype.0 as u16),
                le_u16(self.reserved),
                le_u32(self.snaplen),
                many_ref(&self.options, pcapngoption_le),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for EnhancedPacketBlock<'_> {
    /// Check and correct all fields: use magic, version and fix lengths fields
    fn fix(&mut self) {
        // the byte order must be read before the block type is overwritten
        let endian = PcapNGEndianness::from_block_type(self.block_type, EPB_MAGIC);
        self.block_type = EPB_MAGIC;
        reencode_options(&mut self.options, EPB_INTEGER_OPTIONS, endian);
        fix_options(&mut self.options);
        // fix length
        let length = (32 + self.data.len() + options_length(&self.options)) as u32;
        self.block_len1 = align32!(length);
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u32(self.if_id),
                le_u32(self.ts_high),
                le_u32(self.ts_low),
                le_u32(self.caplen),
                le_u32(self.origlen),
                slice(self.data),
                padding_for(self.data.len() as u32),
                many_ref(&self.options, pcapngoption_le),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for SimplePacketBlock<'_> {
    fn fix(&mut self) {
        self.block_type = SPB_MAGIC;
        // fix length
        self.block_len1 = (16 + align32!(self.data.len())) as u32;
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u32(self.origlen),
                slice(self.data),
                padding_for(self.data.len() as u32),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

fn namerecord_le<'a, 'b: 'a, W: Write + 'a>(i: &'b NameRecord) -> impl SerializeFn<W> + 'a {
    tuple((
        le_u16(i.record_type.0),
        le_u16(i.record_value.len() as u16),
        slice(i.record_value),
    ))
}

fn namerecords_length(nr: &[NameRecord]) -> usize {
    nr.iter().map(|n| align32!(2 + n.record_value.len())).sum()
}

impl ToVec for NameResolutionBlock<'_> {
    fn fix(&mut self) {
        self.block_type = NRB_MAGIC;
        fix_options(&mut self.options);
        // fix length
        let length = (12 + namerecords_length(&self.nr) + options_length(&self.options)) as u32;
        self.block_len1 = align32!(length);
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                many_ref(&self.nr, namerecord_le),
                many_ref(&self.options, pcapngoption_le),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for InterfaceStatisticsBlock<'_> {
    fn fix(&mut self) {
        // the endianness must be read before the block type is overwritten
        let endian = self.endian();
        self.block_type = ISB_MAGIC;
        reencode_options(&mut self.options, ISB_INTEGER_OPTIONS, endian);
        fix_options(&mut self.options);
        // fix length
        self.block_len1 = (24 + align32!(options_length(&self.options))) as u32;
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u32(self.if_id),
                le_u32(self.ts_high),
                le_u32(self.ts_low),
                many_ref(&self.options, pcapngoption_le),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for SystemdJournalExportBlock<'_> {
    fn fix(&mut self) {
        if self.block_type != SJE_MAGIC {
            self.block_type = SJE_MAGIC;
        }
        // fix length
        self.block_len1 = (12 + align32!(self.data.len())) as u32;
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                slice(self.data),
                padding_for(self.data.len() as u32),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for DecryptionSecretsBlock<'_> {
    fn fix(&mut self) {
        if self.block_type != DSB_MAGIC {
            self.block_type = DSB_MAGIC;
        }
        fix_options(&mut self.options);
        // fix length
        self.block_len1 =
            (20 + align32!(options_length(&self.options)) + align32!(self.data.len())) as u32;
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u32(self.secrets_type.0),
                le_u32(self.secrets_len),
                slice(self.data),
                padding_for(self.data.len() as u32),
                many_ref(&self.options, pcapngoption_le),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for ProcessInformationBlock<'_> {
    /// Check and correct all fields: use magic, version and fix lengths fields
    fn fix(&mut self) {
        self.block_type = PIB_MAGIC;
        fix_options(&mut self.options);
        // fix length
        let length = (16 + options_length(&self.options)) as u32;
        self.block_len1 = align32!(length);
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u32(self.process_id),
                many_ref(&self.options, pcapngoption_le),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for CustomBlock<'_> {
    fn fix(&mut self) {
        // the block type is stored as raw octets, so a block read from a big-endian section
        // has the byte-swapped magic. Keep the copy/do-not-copy property of the block.
        self.block_type = if self.do_not_copy() {
            DCB_MAGIC
        } else {
            CB_MAGIC
        };
        // fix length
        self.block_len1 = (16 + align32!(self.data.len())) as u32;
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::with_capacity(64);
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                le_u32(self.pen),
                slice(self.data),
                padding_for(self.data.len() as u32),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for UnknownBlock<'_> {
    fn fix(&mut self) {
        // do not touch type, it is unknown
        // fix length
        self.block_len1 = (12 + align32!(self.data.len())) as u32;
        self.block_len2 = self.block_len1;
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        let mut v = Vec::new();
        gen(
            tuple((
                le_u32(self.block_type),
                le_u32(self.block_len1),
                slice(self.data),
                padding_for(self.data.len() as u32),
                le_u32(self.block_len2),
            )),
            &mut v,
        )
        .map(|res| res.0.to_vec())
    }
}

impl ToVec for Block<'_> {
    fn fix(&mut self) {
        match self {
            Block::SectionHeader(b) => b.fix(),
            Block::InterfaceDescription(b) => b.fix(),
            Block::EnhancedPacket(b) => b.fix(),
            Block::SimplePacket(b) => b.fix(),
            Block::NameResolution(b) => b.fix(),
            Block::InterfaceStatistics(b) => b.fix(),
            Block::SystemdJournalExport(b) => b.fix(),
            Block::DecryptionSecrets(b) => b.fix(),
            Block::ProcessInformation(b) => b.fix(),
            Block::Custom(b) => b.fix(),
            Block::Unknown(b) => b.fix(),
        }
    }

    fn to_vec_raw(&self) -> Result<Vec<u8>, GenError> {
        match self {
            Block::SectionHeader(b) => b.to_vec_raw(),
            Block::InterfaceDescription(b) => b.to_vec_raw(),
            Block::EnhancedPacket(b) => b.to_vec_raw(),
            Block::SimplePacket(b) => b.to_vec_raw(),
            Block::NameResolution(b) => b.to_vec_raw(),
            Block::InterfaceStatistics(b) => b.to_vec_raw(),
            Block::SystemdJournalExport(b) => b.to_vec_raw(),
            Block::DecryptionSecrets(b) => b.to_vec_raw(),
            Block::ProcessInformation(b) => b.to_vec_raw(),
            Block::Custom(b) => b.to_vec_raw(),
            Block::Unknown(b) => b.to_vec_raw(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use hex_literal::hex;

    use crate::pcap::tests::PCAP_HDR;
    use crate::pcap::{parse_pcap_frame, parse_pcap_header};
    use crate::pcapng::*;
    use crate::serialize::ToVec;
    use crate::traits::tests::{
        FRAME_PCAP, FRAME_PCAPNG_DSB, FRAME_PCAPNG_EPB, FRAME_PCAPNG_EPB_WITH_OPTIONS,
        FRAME_PCAPNG_SHB,
    };
    use crate::Linktype;

    #[test]
    fn test_serialize_pcap_header() {
        let (rem, hdr) = parse_pcap_header(PCAP_HDR).expect("header parsing failed");
        assert!(rem.is_empty());
        assert_eq!(hdr.magic_number, 0xa1b2_c3d4);
        assert_eq!(hdr.version_major, 2);
        assert_eq!(hdr.version_minor, 4);
        assert_eq!(hdr.snaplen, 262_144);
        let v = hdr.to_vec_raw().expect("serialize");
        assert_eq!(v.len(), PCAP_HDR.len());
        assert_eq!(v, PCAP_HDR);
    }
    #[test]
    fn test_serialize_pcap_frame() {
        let (rem, pkt) = parse_pcap_frame(FRAME_PCAP).expect("packet parsing failed");
        assert!(rem.is_empty());
        assert_eq!(pkt.origlen, 74);
        assert_eq!(pkt.ts_usec, 562_913);
        assert_eq!(pkt.ts_sec, 1_515_933_236);
        let v = pkt.to_vec_raw().expect("serialize");
        println!("self.data.len: {}", pkt.data.len());
        assert_eq!(v.len(), FRAME_PCAP.len());
        assert_eq!(v, FRAME_PCAP);
    }

    fn frame_should_not_be_fixed(frame: &[u8]) {
        let (rem, mut pkt) = parse_block_le(frame).expect("packet parsing failed");
        assert!(rem.is_empty());
        assert_eq!(pkt.to_vec().unwrap(), frame);
    }

    #[test]
    fn test_dsb_not_fixed() {
        frame_should_not_be_fixed(FRAME_PCAPNG_DSB);
    }
    #[test]
    fn test_epb_not_fixed() {
        frame_should_not_be_fixed(FRAME_PCAPNG_EPB);
    }
    #[test]
    fn test_epb_with_options_not_fixed() {
        frame_should_not_be_fixed(FRAME_PCAPNG_EPB_WITH_OPTIONS);
    }
    #[test]
    fn test_shb_not_fixed() {
        frame_should_not_be_fixed(FRAME_PCAPNG_SHB);
    }

    #[test]
    fn test_serialize_shb() {
        let shb = SectionHeaderBlock {
            block_type: SHB_MAGIC,
            block_len1: 28,
            bom: BOM_MAGIC,
            major_version: 1,
            minor_version: 0,
            section_len: -1,
            options: Vec::new(),
            block_len2: 28,
        };
        let v = shb.to_vec_raw().expect("serialize");
        // println!("shb.to_vec_raw: {:?}", v);
        let res = parse_sectionheaderblock_le(&v);
        assert!(res.is_ok());
    }
    #[test]
    fn test_serialize_shb_fix() {
        let mut shb = SectionHeaderBlock {
            block_type: 0,
            block_len1: 0,
            bom: 0,
            major_version: 0,
            minor_version: 0,
            section_len: -1,
            options: vec![
                // Unaligned option length
                PcapNGOption {
                    code: OptionCode::ShbUserAppl,
                    len: 5,
                    value: Cow::Borrowed(b"meows"),
                },
                // Missing endofopt
            ],
            block_len2: 0,
        };

        let v = shb.to_vec().expect("serialize");
        // println!("shb.to_vec_raw: {:?}", v);
        let res = parse_sectionheaderblock_le(&v);
        // println!("res: {:?}", res);
        res.unwrap();
    }
    #[test]
    fn test_serialize_shb_options() {
        let shb = SectionHeaderBlock {
            block_type: SHB_MAGIC,
            block_len1: 28 + 8,
            bom: BOM_MAGIC,
            major_version: 1,
            minor_version: 0,
            section_len: -1,
            options: vec![PcapNGOption {
                code: OptionCode(0),
                len: 3,
                value: Cow::Borrowed(&[0, 0, 0, 0]),
            }],
            block_len2: 28 + 8,
        };
        let v = shb.to_vec_raw().expect("serialize");
        // println!("shb.to_vec_raw: {:?}", v);
        let res = parse_sectionheaderblock_le(&v);
        // println!("res: {:?}", res);
        assert!(res.is_ok());
    }
    #[test]
    fn test_serialize_idb() {
        let mut idb = InterfaceDescriptionBlock {
            block_type: IDB_MAGIC,
            block_len1: 20,
            linktype: Linktype::RAW,
            reserved: 0,
            snaplen: 65535,
            options: vec![],
            block_len2: 20,
            if_tsresol: 6,
            if_tsoffset: 0,
        };
        let v = idb.to_vec().expect("serialize");
        // println!("idb.to_vec: {:?}", v);
        let res = parse_interfacedescriptionblock_le(&v);
        assert!(res.is_ok());
    }

    // Regression test: a big-endian IDB must be re-serialized as a valid
    // little-endian block, i.e. the if_tsoffset option value must be re-encoded
    #[test]
    fn test_serialize_idb_be_tsoffset() {
        // big-endian IDB with if_tsresol=6 and if_tsoffset=1
        const IDB_BE: &[u8] = &hex!(
            "
00 00 00 01 00 00 00 2c 00 01 00 00 00 00 00 00
00 09 00 01 06 00 00 00 00 0e 00 08 00 00 00 00
00 00 00 01 00 00 00 00 00 00 00 2c
"
        );
        let (rem, mut idb) = parse_interfacedescriptionblock_be(IDB_BE).expect("parse be");
        assert!(rem.is_empty());
        assert_eq!(idb.if_tsoffset, 1);

        let v = idb.to_vec().expect("serialize");
        let (rem, idb_le) = parse_interfacedescriptionblock_le(&v).expect("parse le");
        assert!(rem.is_empty());
        assert_eq!(idb_le.if_tsoffset, 1);
        assert_eq!(idb_le.if_tsoffset(), Some(Ok(1)));
    }

    #[test]
    fn test_serialize_idb_le_keeps_tsoffset_option() {
        // little-endian IDB with if_tsresol=6 and if_tsoffset=1
        const IDB_LE: &[u8] = &hex!(
            "
01 00 00 00 2c 00 00 00 01 00 00 00 00 00 00 00
09 00 01 00 06 00 00 00 0e 00 08 00 01 00 00 00
00 00 00 00 00 00 00 00 2c 00 00 00
"
        );
        let (rem, mut idb) = parse_interfacedescriptionblock_le(IDB_LE).expect("parse le");
        assert!(rem.is_empty());
        assert_eq!(idb.if_tsoffset, 1);
        // edit the option directly, leaving the decoded field unchanged
        let opt = idb
            .options
            .iter_mut()
            .find(|o| o.code == OptionCode::IfTsoffset)
            .expect("if_tsoffset option");
        opt.value = Cow::Owned(42_i64.to_le_bytes().to_vec());

        let v = idb.to_vec().expect("serialize");
        let (rem, serialized) = parse_interfacedescriptionblock_le(&v).expect("parse le");
        assert!(rem.is_empty());
        assert_eq!(serialized.if_tsoffset(), Some(Ok(42)));
    }

    fn be_option(code: OptionCode, value: Vec<u8>) -> PcapNGOption<'static> {
        PcapNGOption {
            code,
            len: value.len() as u16,
            value: Cow::Owned(value),
        }
    }

    fn be_idb(options: Vec<PcapNGOption<'static>>) -> InterfaceDescriptionBlock<'static> {
        InterfaceDescriptionBlock {
            block_type: IDB_MAGIC.swap_bytes(),
            block_len1: 0,
            linktype: Linktype(1),
            reserved: 0,
            snaplen: 0,
            options,
            block_len2: 0,
            if_tsresol: 6,
            if_tsoffset: 0,
        }
    }

    #[test]
    fn test_serialize_idb_be_integer_options() {
        let mut idb = be_idb(vec![
            be_option(OptionCode::IfSpeed, 1_000_000_000_u64.to_be_bytes().to_vec()),
            be_option(OptionCode::IfTxSpeed, 2_000_000_000_u64.to_be_bytes().to_vec()),
            be_option(OptionCode::IfRxSpeed, 3_000_000_000_u64.to_be_bytes().to_vec()),
            be_option(OptionCode::IfTzone, (-7200_i32).to_be_bytes().to_vec()),
        ]);

        let first = idb.to_vec().expect("serialize");
        // converting the block type to little-endian must not change the result
        assert_eq!(first, idb.to_vec().expect("serialize again"));

        let (rem, le) = parse_interfacedescriptionblock_le(&first).expect("parse le");
        assert!(rem.is_empty());
        assert_eq!(le.if_speed(), Some(Ok(1_000_000_000)));
        let tzone = le
            .options
            .iter()
            .find(|o| o.code == OptionCode::IfTzone)
            .expect("if_tzone option");
        assert_eq!(tzone.as_i32(PcapNGEndianness::LittleEndian), Ok(-7200));
        for (code, expected) in [
            (OptionCode::IfTxSpeed, 2_000_000_000_u64),
            (OptionCode::IfRxSpeed, 3_000_000_000_u64),
        ] {
            let opt = le.options.iter().find(|o| o.code == code).expect("option");
            assert_eq!(opt.as_u64(PcapNGEndianness::LittleEndian), Ok(expected));
        }
    }

    #[test]
    fn test_serialize_idb_be_invalid_length_integer_option() {
        // if_speed declared with 4 bytes instead of 8: the declared value is still swapped
        let mut idb = be_idb(vec![be_option(
            OptionCode::IfSpeed,
            1_u32.to_be_bytes().to_vec(),
        )]);

        let v = idb.to_vec().expect("serialize");
        let (rem, le) = parse_interfacedescriptionblock_le(&v).expect("parse le");
        assert!(rem.is_empty());
        let opt = le
            .options
            .iter()
            .find(|o| o.code == OptionCode::IfSpeed)
            .expect("if_speed option");
        assert_eq!(opt.len, 4);
        assert_eq!(opt.value(), 1_u32.to_le_bytes());
    }

    #[test]
    fn test_serialize_isb_be_integer_options() {
        let mut isb = InterfaceStatisticsBlock {
            block_type: ISB_MAGIC.swap_bytes(),
            block_len1: 0,
            if_id: 0,
            ts_high: 0x0004_C397,
            ts_low: 0x64CA_47AA,
            options: vec![
                be_option(
                    OptionCode::IsbStartTime,
                    [0x00, 0x04, 0xC3, 0x97, 0x64, 0xCA, 0x47, 0xAA].to_vec(),
                ),
                be_option(
                    OptionCode::IsbEndTime,
                    [0x00, 0x04, 0xC3, 0x97, 0x64, 0xCA, 0x4B, 0x92].to_vec(),
                ),
                be_option(OptionCode::IsbIfRecv, 11_u64.to_be_bytes().to_vec()),
                be_option(OptionCode::IsbIfDrop, 12_u64.to_be_bytes().to_vec()),
                be_option(OptionCode::IsbFilterAccept, 13_u64.to_be_bytes().to_vec()),
                be_option(OptionCode::IsbOsDrop, 14_u64.to_be_bytes().to_vec()),
                be_option(OptionCode::IsbUsrDeliv, 15_u64.to_be_bytes().to_vec()),
            ],
            block_len2: 0,
        };

        let v = isb.to_vec().expect("serialize");
        let (rem, le) = parse_interfacestatisticsblock_le(&v).expect("parse le");
        assert!(rem.is_empty());
        assert_eq!(le.isb_starttime(), Some(Ok((0x0004_C397, 0x64CA_47AA))));
        assert_eq!(le.isb_endtime(), Some(Ok((0x0004_C397, 0x64CA_4B92))));
        assert_eq!(le.isb_ifrecv(), Some(Ok(11)));
        assert_eq!(le.isb_ifdrop(), Some(Ok(12)));
        assert_eq!(le.isb_filteraccept(), Some(Ok(13)));
        assert_eq!(le.isb_osdrop(), Some(Ok(14)));
        assert_eq!(le.isb_usrdeliv(), Some(Ok(15)));
    }

    #[test]
    fn test_serialize_epb_be_integer_options() {
        let data = [0xde, 0xad, 0xbe, 0xef];
        let mut epb = EnhancedPacketBlock {
            block_type: EPB_MAGIC.swap_bytes(),
            block_len1: 0,
            if_id: 0,
            ts_high: 0,
            ts_low: 0,
            caplen: data.len() as u32,
            origlen: data.len() as u32,
            data: &data,
            options: vec![
                be_option(super::EPB_FLAGS, 256_u32.to_be_bytes().to_vec()),
                be_option(super::EPB_DROPCOUNT, 258_u64.to_be_bytes().to_vec()),
                be_option(super::EPB_PACKETID, 259_u64.to_be_bytes().to_vec()),
                be_option(super::EPB_QUEUE, 260_u32.to_be_bytes().to_vec()),
                be_option(
                    super::EPB_PROCESSID_THREADID,
                    261_u64.to_be_bytes().to_vec(),
                ),
            ],
            block_len2: 0,
        };

        let v = epb.to_vec().expect("serialize");
        let (rem, le) = parse_enhancedpacketblock_le(&v).expect("parse le");
        assert!(rem.is_empty());
        for (code, expected) in [
            (super::EPB_FLAGS, 256_u32.to_le_bytes().to_vec()),
            (super::EPB_DROPCOUNT, 258_u64.to_le_bytes().to_vec()),
            (super::EPB_PACKETID, 259_u64.to_le_bytes().to_vec()),
            (super::EPB_QUEUE, 260_u32.to_le_bytes().to_vec()),
            (
                super::EPB_PROCESSID_THREADID,
                261_u64.to_le_bytes().to_vec(),
            ),
        ] {
            let opt = le.options.iter().find(|o| o.code == code).expect("option");
            assert_eq!(opt.value(), expected.as_slice());
        }
    }

    #[test]
    fn test_serialize_epb() {
        let (rem, pkt) = parse_block_le(FRAME_PCAPNG_EPB).expect("packet creation failed");
        assert!(rem.is_empty());
        if let Block::EnhancedPacket(mut epb) = pkt {
            let v = epb.to_vec().expect("serialize");
            // NOTE: v and FRAME_PCAPNG_EPB are different (interface id changes)
            // println!("epb.to_vec: {:?}", v);
            let res = parse_enhancedpacketblock_le(&v);
            assert!(res.is_ok());
        }
    }
    #[test]
    fn test_serialize_epb_with_options() {
        let (rem, pkt) =
            parse_block_le(FRAME_PCAPNG_EPB_WITH_OPTIONS).expect("packet creation failed");
        assert!(rem.is_empty());
        if let Block::EnhancedPacket(mut epb) = pkt {
            let v = epb.to_vec().expect("serialize");
            // println!("epb.to_vec: {:?}", v);
            let res = parse_enhancedpacketblock_le(&v);
            assert!(res.is_ok());
        }
    }
    #[test]
    fn test_serialize_dsb() {
        let (rem, pkt) = parse_block_le(FRAME_PCAPNG_DSB).expect("packet creation failed");
        assert!(rem.is_empty());
        assert!(pkt.magic() == DSB_MAGIC);
        if let Block::DecryptionSecrets(mut dsb) = pkt {
            let v = dsb.to_vec().expect("serialize");
            let res = parse_decryptionsecretsblock_le(&v);
            assert!(res.is_ok());
        }
    }
}
