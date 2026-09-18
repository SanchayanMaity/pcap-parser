use hex_literal::hex;
use pcap_parser::pcapng::*;
use pcap_parser::traits::*;
use pcap_parser::*;
use std::fs::File;
use std::io::BufReader;
use std::io::Read;

static TEST001_BE: &[u8] = include_bytes!("../assets/test001-be.pcapng");
static TEST001_LE: &[u8] = include_bytes!("../assets/test001-le.pcapng");
static TEST010_LE: &[u8] = include_bytes!("../assets/test010-le.pcapng");
static TEST016_BE: &[u8] = include_bytes!("../assets/test016-be.pcapng");
static TEST016_LE: &[u8] = include_bytes!("../assets/test016-le.pcapng");
static TEST017_BE: &[u8] = include_bytes!("../assets/test017-be.pcapng");
static TEST017_LE: &[u8] = include_bytes!("../assets/test017-le.pcapng");

const NG_BLOCK_ISB_BE: &[u8] = &hex!(
    "
00 00 00 05 00 00 00 40 00 00 00 01 00 04 C3 97
64 CA 47 AA 00 02 00 08 00 04 C3 97 64 CA 47 AA
00 03 00 08 00 04 C3 97 64 CA 4B 92 00 05 00 08
00 00 00 00 00 00 00 0A 00 00 00 00 00 00 00 40
"
);
const NG_BLOCK_ISB_LE: &[u8] = &hex!(
    "
05 00 00 00 40 00 00 00 01 00 00 00 97 C3 04 00
AA 47 CA 64 02 00 08 00 97 C3 04 00 AA 47 CA 64
03 00 08 00 97 C3 04 00 92 4B CA 64 05 00 08 00
0A 00 00 00 00 00 00 00 00 00 00 00 40 00 00 00
"
);
// block 3 from file dtls12-aes128ccm8-dsb.pcapng (wireshark repo)
pub const NG_BLOCK_DSB_LE: &[u8] = &hex!(
    "
0a 00 00 00 c4 00 00 00 4b 53 4c 54 b0 00 00 00
43 4c 49 45 4e 54 5f 52 41 4e 44 4f 4d 20 35 38
38 65 35 66 39 64 63 37 37 38 63 65 66 32 32 34
30 35 66 34 32 66 39 62 65 61 32 35 39 32 38 62
64 30 33 31 32 63 65 31 34 64 36 34 32 64 30 33
34 64 32 34 66 34 66 61 62 36 37 32 66 63 20 37
30 35 37 66 33 64 37 30 36 63 66 30 36 38 30 61
34 30 65 34 66 32 65 30 37 34 37 63 65 37 38 63
65 39 38 64 61 32 36 32 32 65 62 39 61 39 35 34
33 66 37 66 31 35 34 36 33 37 34 34 31 35 37 32
35 36 61 37 39 36 64 62 35 30 62 62 65 36 35 63
64 62 64 63 32 39 32 61 30 39 33 33 35 62 34 0a
c4 00 00 00"
);
const NG_BLOCK_UNK_BE: &[u8] = &hex!("12 34 56 78 00 00 00 10 12 34 56 78 00 00 00 10");
const NG_BLOCK_UNK_LE: &[u8] = &hex!("12 34 56 78 10 00 00 00 12 34 56 78 10 00 00 00");

// IDB with if_tsresol=6 and if_tsoffset=1, encoded as big-endian
const NG_BLOCK_IDB_TSOFFSET1_BE: &[u8] = &hex!(
    "
00 00 00 01 00 00 00 2c 00 01 00 00 00 00 00 00
00 09 00 01 06 00 00 00 00 0e 00 08 00 00 00 00
00 00 00 01 00 00 00 00 00 00 00 2c
"
);

// IDB with if_tsresol=6 and if_tsoffset=-2, encoded as big-endian
const NG_BLOCK_IDB_TSOFFSET_NEG_BE: &[u8] = &hex!(
    "
00 00 00 01 00 00 00 2c 00 01 00 00 00 00 00 00
00 09 00 01 06 00 00 00 00 0e 00 08 ff ff ff ff
ff ff ff fe 00 00 00 00 00 00 00 2c
"
);

// Same IDBs encoded as little-endian
const NG_BLOCK_IDB_TSOFFSET1_LE: &[u8] = &hex!(
    "
01 00 00 00 2c 00 00 00 01 00 00 00 00 00 00 00
09 00 01 00 06 00 00 00 0e 00 08 00 01 00 00 00
00 00 00 00 00 00 00 00 2c 00 00 00
"
);

// IDB with a string option and integer options, and the same block as big-endian
// if_name="eth0", if_speed=1000000000, if_tzone=-7200, if_tsresol=6, if_tsoffset=-2
const NG_BLOCK_IDB_OPTS_LE: &[u8] = &hex!(
    "
01 00 00 00 48 00 00 00 01 00 00 00 00 00 00 00
02 00 04 00 65 74 68 30 08 00 08 00 00 ca 9a 3b
00 00 00 00 0a 00 04 00 e0 e3 ff ff 09 00 01 00
06 00 00 00 0e 00 08 00 fe ff ff ff ff ff ff ff
00 00 00 00 48 00 00 00
"
);
const NG_BLOCK_IDB_OPTS_BE: &[u8] = &hex!(
    "
00 00 00 01 00 00 00 48 00 01 00 00 00 00 00 00
00 02 00 04 65 74 68 30 00 08 00 08 00 00 00 00
3b 9a ca 00 00 0a 00 04 ff ff e3 e0 00 09 00 01
06 00 00 00 00 0e 00 08 ff ff ff ff ff ff ff fe
00 00 00 00 00 00 00 48
"
);

// IDB with an if_tsoffset option of invalid length (declared length is 5 bytes)
const NG_BLOCK_IDB_TSOFFSET_BADLEN_LE: &[u8] = &hex!(
    "
01 00 00 00 24 00 00 00 01 00 00 00 00 00 00 00
0e 00 05 00 01 02 03 04 05 ff ee dd 00 00 00 00
24 00 00 00
"
);

// IDBs with non-standard option lengths: if_tsresol declared as 4 bytes and
// if_tsoffset declared as 16 bytes, both encoding if_tsresol=9 and if_tsoffset=1
const NG_BLOCK_IDB_NONSTANDARD_LEN_BE: &[u8] = &hex!(
    "
00 00 00 01 00 00 00 34 00 01 00 00 00 00 00 00
00 09 00 04 00 00 00 09 00 0e 00 10 00 00 00 00
00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 34
"
);
const NG_BLOCK_IDB_NONSTANDARD_LEN_LE: &[u8] = &hex!(
    "
01 00 00 00 34 00 00 00 01 00 00 00 00 00 00 00
09 00 04 00 09 00 00 00 0e 00 10 00 01 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
34 00 00 00
"
);

#[test]
fn ng_block_shb_be() {
    let input = &TEST016_BE[0..=95];
    let (i, block) = parse_sectionheaderblock_be(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, SHB_MAGIC.swap_bytes());
    assert!(block.big_endian());
    assert_eq!(block.major_version, 1);
    assert_eq!(block.minor_version, 0);
    assert_eq!(block.section_len, -1);
    assert_eq!(block.options.len(), 5);
}

#[test]
fn ng_block_shb_le() {
    let input = &TEST016_LE[0..=95];
    let (i, block) = parse_sectionheaderblock_le(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, SHB_MAGIC);
    assert!(!block.big_endian());
    assert_eq!(block.major_version, 1);
    assert_eq!(block.minor_version, 0);
    assert_eq!(block.section_len, -1);
    assert_eq!(block.options.len(), 5);
}

#[test]
fn ng_block_idb_be() {
    let input = &TEST016_BE[96..=127];
    let (i, block) = parse_interfacedescriptionblock_be(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, IDB_MAGIC.swap_bytes());
    assert_eq!(block.options.len(), 2);
    assert_eq!(block.linktype, Linktype(1));
    assert_eq!(block.snaplen, 0);
    assert_eq!(block.if_tsresol, 6);
    assert_eq!(block.if_tsoffset, 0);
}

#[test]
fn ng_block_idb_le() {
    let input = &TEST016_LE[96..=127];
    let (i, block) = parse_interfacedescriptionblock_le(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, IDB_MAGIC);
    assert_eq!(block.options.len(), 2);
    assert_eq!(block.linktype, Linktype(1));
    assert_eq!(block.snaplen, 0);
    assert_eq!(block.if_tsresol, 6);
    assert_eq!(block.if_tsoffset, 0);
}

#[test]
fn ng_block_idb_be_tsoffset() {
    let (i, block) = parse_interfacedescriptionblock_be(NG_BLOCK_IDB_TSOFFSET1_BE).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, IDB_MAGIC.swap_bytes());
    assert_eq!(block.if_tsresol, 6);
    assert_eq!(block.if_tsoffset, 1);
    assert_eq!(block.if_tsoffset(), Some(Ok(1)));
}

#[test]
fn ng_block_idb_be_tsoffset_negative() {
    let (i, block) = parse_interfacedescriptionblock_be(NG_BLOCK_IDB_TSOFFSET_NEG_BE).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, IDB_MAGIC.swap_bytes());
    assert_eq!(block.if_tsoffset, -2);
    assert_eq!(block.if_tsoffset(), Some(Ok(-2)));
}

#[test]
fn ng_block_idb_le_tsoffset() {
    let (i, block) = parse_interfacedescriptionblock_le(NG_BLOCK_IDB_TSOFFSET1_LE).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, IDB_MAGIC);
    assert_eq!(block.if_tsresol, 6);
    assert_eq!(block.if_tsoffset, 1);
    assert_eq!(block.if_tsoffset(), Some(Ok(1)));
}

/// Check the values of the options of `NG_BLOCK_IDB_OPTS_LE`/`NG_BLOCK_IDB_OPTS_BE`
fn check_idb_options(block: &InterfaceDescriptionBlock) {
    assert_eq!(block.if_name(), Some(Ok("eth0")));
    assert_eq!(block.if_speed(), Some(Ok(1_000_000_000)));
    assert_eq!(block.if_tsresol(), Some(Ok(6)));
    assert_eq!(block.if_tsoffset(), Some(Ok(-2)));
    assert_eq!(block.if_tsresol, 6);
    assert_eq!(block.if_tsoffset, -2);
    // there is no helper for if_tzone, decode the option value
    let tzone = block
        .options
        .iter()
        .find(|o| o.code == OptionCode::IfTzone)
        .expect("if_tzone option");
    assert_eq!(tzone.as_i32(block.endian()), Ok(-7200));
}

#[test]
fn ng_block_idb_options_be() {
    let (i, block) = parse_interfacedescriptionblock_be(NG_BLOCK_IDB_OPTS_BE).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.endian(), PcapNGEndianness::BigEndian);
    check_idb_options(&block);
}

#[test]
fn ng_block_idb_options_le() {
    let (i, block) = parse_interfacedescriptionblock_le(NG_BLOCK_IDB_OPTS_LE).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.endian(), PcapNGEndianness::LittleEndian);
    check_idb_options(&block);
}

#[test]
fn ng_block_idb_tsoffset_invalid_length() {
    let (i, block) = parse_interfacedescriptionblock_le(NG_BLOCK_IDB_TSOFFSET_BADLEN_LE).unwrap();
    assert!(i.is_empty());
    // the parser decodes the first 8 octets of a non-standard length value,
    // while the accessor still reports the declared length as invalid
    assert_eq!(
        block.if_tsoffset,
        i64::from_le_bytes([1, 2, 3, 4, 5, 0xff, 0xee, 0xdd])
    );
    assert_eq!(
        block.if_tsoffset(),
        Some(Err(PcapNGOptionError::InvalidLength))
    );
}

#[test]
fn ng_block_idb_nonstandard_option_lengths() {
    let (i, be) = parse_interfacedescriptionblock_be(NG_BLOCK_IDB_NONSTANDARD_LEN_BE).unwrap();
    assert!(i.is_empty());
    assert_eq!(be.if_tsresol, 9);
    assert_eq!(be.if_tsoffset, 1);
    assert_eq!(be.if_tsresol(), Some(Err(PcapNGOptionError::InvalidLength)));
    assert_eq!(be.if_tsoffset(), Some(Err(PcapNGOptionError::InvalidLength)));

    let (i, le) = parse_interfacedescriptionblock_le(NG_BLOCK_IDB_NONSTANDARD_LEN_LE).unwrap();
    assert!(i.is_empty());
    assert_eq!(le.if_tsresol, 9);
    assert_eq!(le.if_tsoffset, 1);
    assert_eq!(le.if_tsresol(), Some(Err(PcapNGOptionError::InvalidLength)));
    assert_eq!(le.if_tsoffset(), Some(Err(PcapNGOptionError::InvalidLength)));
}

#[test]
fn ng_block_isb_options_be() {
    let (i, be) = parse_interfacestatisticsblock_be(NG_BLOCK_ISB_BE).unwrap();
    assert!(i.is_empty());
    let (i, le) = parse_interfacestatisticsblock_le(NG_BLOCK_ISB_LE).unwrap();
    assert!(i.is_empty());
    assert_eq!(be.endian(), PcapNGEndianness::BigEndian);
    assert_eq!(le.endian(), PcapNGEndianness::LittleEndian);
    // both blocks store the same values
    assert_eq!(be.isb_starttime(), le.isb_starttime());
    assert_eq!(be.isb_endtime(), le.isb_endtime());
    assert_eq!(be.isb_ifdrop(), le.isb_ifdrop());
    assert_eq!(be.isb_starttime(), Some(Ok((0x0004_C397, 0x64CA_47AA))));
    assert_eq!(be.isb_ifdrop(), Some(Ok(10)));
}

#[test]
fn ng_idb_negative_tsoffset_applied_to_timestamp() {
    let (_, block) = parse_interfacedescriptionblock_be(NG_BLOCK_IDB_TSOFFSET_NEG_BE).unwrap();
    let resolution = block.ts_resolution().expect("ts resolution");
    // timestamp of the ISB test vectors: 2012-06-29 07:28:25.298858 UTC
    let (sec, frac) = build_ts(0x0004_C397, 0x64CA_47AA, block.ts_offset(), resolution);
    assert_eq!((sec, frac), (1340954905 - 2, 298858));
}

#[test]
fn ng_block_spb_be() {
    let input = &TEST016_BE[1020..=1351];
    let (i, block) = parse_simplepacketblock_be(input).unwrap();
    assert!(i.is_empty());
    assert!(block.big_endian());
    assert_eq!(block.block_type, SPB_MAGIC.swap_bytes());
    assert_eq!(block.block_len1, 332);
    assert_eq!(block.data.len(), 316); // with padding
    let packet_data = block.packet_data();
    assert_eq!(packet_data.len(), 314); // without padding
}

#[test]
fn ng_block_spb_le() {
    let input = &TEST016_LE[1020..=1351];
    let (i, block) = parse_simplepacketblock_le(input).unwrap();
    assert!(i.is_empty());
    assert!(!block.big_endian());
    assert_eq!(block.block_type, SPB_MAGIC);
    assert_eq!(block.block_len1, 332);
    assert_eq!(block.data.len(), 316); // with padding
    let packet_data = block.packet_data();
    assert_eq!(packet_data.len(), 314); // without padding
}

#[test]
fn ng_block_epb_be() {
    let input = &TEST001_BE[148..=495];
    let (i, block) = parse_enhancedpacketblock_be(input).unwrap();
    assert!(i.is_empty());
    assert!(block.big_endian());
    assert_eq!(block.block_type, EPB_MAGIC.swap_bytes());
    assert_eq!(block.block_len1, 348);
    assert_eq!(block.data.len(), 316); // with padding
    let packet_data = block.packet_data();
    assert_eq!(packet_data.len(), 314); // without padding
}

#[test]
fn ng_block_epb_le() {
    let input = &TEST001_LE[148..=495];
    let (i, block) = parse_enhancedpacketblock_le(input).unwrap();
    assert!(i.is_empty());
    assert!(!block.big_endian());
    assert_eq!(block.block_type, EPB_MAGIC);
    assert_eq!(block.block_len1, 348);
    assert_eq!(block.data.len(), 316); // with padding
    let packet_data = block.packet_data();
    assert_eq!(packet_data.len(), 314); // without padding
}

#[test]
fn ng_block_nrb_be() {
    let input = &TEST016_BE[128..=223];
    let (i, block) = parse_nameresolutionblock_be(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, NRB_MAGIC.swap_bytes());
    assert_eq!(block.nr.len(), 4);
    assert_eq!(block.options.len(), 2);
    assert_eq!(block.block_len1, 96);
}

#[test]
fn ng_block_nrb_le() {
    let input = &TEST016_LE[128..=223];
    let (i, block) = parse_nameresolutionblock_le(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, NRB_MAGIC);
    assert_eq!(block.nr.len(), 4);
    assert_eq!(block.options.len(), 2);
    assert_eq!(block.block_len1, 96);
}

#[test]
fn ng_block_isb_be() {
    let input = NG_BLOCK_ISB_BE;
    let (i, block) = parse_interfacestatisticsblock_be(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, ISB_MAGIC.swap_bytes());
    assert_eq!(block.if_id, 1);
    assert_eq!(block.options.len(), 4);
    assert_eq!(block.block_len1, 64);
}

#[test]
fn ng_block_isb_le() {
    let input = NG_BLOCK_ISB_LE;
    let (i, block) = parse_interfacestatisticsblock_le(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, ISB_MAGIC);
    assert_eq!(block.if_id, 1);
    assert_eq!(block.options.len(), 4);
    assert_eq!(block.block_len1, 64);
}

#[test]
fn ng_block_dsb_le() {
    let input = NG_BLOCK_DSB_LE;
    let (i, block) = parse_decryptionsecretsblock_le(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, DSB_MAGIC);
    assert_eq!(block.secrets_type, SecretsType::TlsKeyLog);
    assert_eq!(block.secrets_len, 176);
    assert_eq!(block.data.len(), 176);
    assert_eq!(block.options.len(), 0);
    assert_eq!(block.block_len1, 196);
}

#[test]
fn ng_block_cb_be() {
    let input = &TEST017_BE[96..=135];
    let (i, block) = parse_customblock_be(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, CB_MAGIC.swap_bytes());
    assert_eq!(block.pen, 0x7ed9);
    assert_eq!(block.data.len(), 24);
    let s = std::str::from_utf8(block.data).unwrap();
    assert_eq!(s, "an example Custom Block\x00");
    assert_eq!(block.block_len1, 40);
}

#[test]
fn ng_block_cb_le() {
    let input = &TEST017_LE[96..=135];
    let (i, block) = parse_customblock_le(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, CB_MAGIC);
    assert_eq!(block.pen, 0x7ed9);
    assert_eq!(block.data.len(), 24);
    let s = std::str::from_utf8(block.data).unwrap();
    assert_eq!(s, "an example Custom Block\x00");
    assert_eq!(block.block_len1, 40);
}

#[test]
fn ng_block_dcb_be() {
    let input = &TEST017_BE[136..=211];
    let (i, block) = parse_dcb_be(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, DCB_MAGIC.swap_bytes());
    assert_eq!(block.pen, 0x7ed9);
    assert_eq!(block.data.len(), 60);
    let s = std::str::from_utf8(block.data).unwrap();
    assert_eq!(s, "an example Custom Block not to be copied\u{0}\u{1}\u{0}\u{b}test017 DCB\u{0}\u{0}\u{0}\u{0}\u{0}");
    assert_eq!(block.block_len1, 76);
}

#[test]
fn ng_block_dcb_le() {
    let input = &TEST017_LE[136..=211];
    let (i, block) = parse_dcb_le(input).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, DCB_MAGIC);
    assert_eq!(block.pen, 0x7ed9);
    assert_eq!(block.data.len(), 60);
    let s = std::str::from_utf8(block.data).unwrap();
    assert_eq!(s, "an example Custom Block not to be copied\u{1}\u{0}\u{b}\u{0}test017 DCB\u{0}\u{0}\u{0}\u{0}\u{0}");
    assert_eq!(block.block_len1, 76);
}

#[test]
fn ng_block_unknown_be() {
    let (i, block) = parse_unknownblock_be(NG_BLOCK_UNK_BE).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, 0x78563412);
    assert_eq!(block.block_len1, 16);
}

#[test]
fn ng_block_unknown_le() {
    let (i, block) = parse_unknownblock_le(NG_BLOCK_UNK_LE).unwrap();
    assert!(i.is_empty());
    assert_eq!(block.block_type, 0x78563412);
    assert_eq!(block.block_len1, 16);
}

#[test]
fn test_pcapng_capture_from_file_and_iter_le() {
    let cap =
        PcapNGCapture::from_file(TEST001_LE).expect("could not parse file into PcapNGCapture");
    let expected_origlen = &[0, 0, 314, 342, 314, 342];
    for (block, expected_len) in cap.iter().zip(expected_origlen.iter()) {
        if let PcapBlock::NG(Block::EnhancedPacket(epb)) = block {
            assert_eq!(epb.caplen, *expected_len);
        }
    }
    assert_eq!(cap.iter().count(), 6);
}

#[test]
fn test_pcapng_capture_from_file_and_iter_be() {
    let cap =
        PcapNGCapture::from_file(TEST001_BE).expect("could not parse file into PcapNGCapture");
    let expected_origlen = &[0, 0, 314, 342, 314, 342];
    for (block, expected_len) in cap.iter().zip(expected_origlen.iter()) {
        if let PcapBlock::NG(Block::EnhancedPacket(epb)) = block {
            assert_eq!(epb.caplen, *expected_len);
        }
    }
    assert_eq!(cap.iter().count(), 6);
}

#[test]
fn test_pcapng_iter_section_interfaces() {
    let (_, section) = parse_section(TEST001_LE).expect("could not parse section");
    assert_eq!(section.iter_interfaces().count(), 1);
    let interfaces: Vec<_> = section.iter_interfaces().collect();
    assert_eq!(interfaces.len(), 1);
    let if0 = &interfaces[0];
    assert_eq!(if0.linktype, Linktype(1));
    assert_eq!(if0.snaplen, 0);
}

#[test]
fn test_pcapng_iter_section_interfaces_be() {
    let (_, section) = parse_section(TEST001_BE).expect("could not parse section");
    assert_eq!(section.iter_interfaces().count(), 1);
    let interfaces: Vec<_> = section.iter_interfaces().collect();
    assert_eq!(interfaces.len(), 1);
    let if0 = &interfaces[0];
    assert_eq!(if0.linktype, Linktype(1));
    assert_eq!(if0.snaplen, 0);
}

#[test]
fn test_pcapng_simple_packets() {
    let (rem, section) = parse_section(TEST010_LE).expect("could not parse section");
    assert!(rem.is_empty());
    assert_eq!(section.iter_interfaces().count(), 1);
    let expected_origlen = &[0, 0, 314, 342, 314, 342];
    for (block, expected_len) in section.iter().zip(expected_origlen.iter()) {
        if let PcapBlock::NG(Block::SimplePacket(spb)) = block {
            assert_eq!(spb.origlen, *expected_len);
        }
    }
}

#[test]
fn test_pcapng_reader() {
    let path = "assets/test001-le.pcapng";
    let file = File::open(path).unwrap();
    let buffered = BufReader::new(file);
    let mut num_blocks = 0;
    let mut reader = PcapNGReader::new(65536, buffered).expect("PcapNGReader");
    let expected_origlen = &[0, 0, 314, 342, 314, 342];
    while let Ok((offset, block)) = reader.next() {
        match block {
            PcapBlockOwned::NG(Block::EnhancedPacket(epb)) => {
                assert_eq!(expected_origlen[num_blocks], epb.origlen);
            }
            PcapBlockOwned::NG(_) => (),
            PcapBlockOwned::LegacyHeader(_) | PcapBlockOwned::Legacy(_) => {
                panic!("unexpected Legacy data")
            }
        }
        num_blocks += 1;
        reader.consume(offset);
    }
    assert_eq!(num_blocks, 6);
}

#[test]
fn test_pcapng_reader_be() {
    let path = "assets/test001-be.pcapng";
    let file = File::open(path).unwrap();
    let buffered = BufReader::new(file);
    let mut num_blocks = 0;
    let mut reader = PcapNGReader::new(65536, buffered).expect("PcapNGReader");
    let expected_origlen = &[0, 0, 314, 342, 314, 342];
    loop {
        match reader.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::NG(Block::EnhancedPacket(epb)) => {
                        assert_eq!(expected_origlen[num_blocks], epb.origlen);
                    }
                    PcapBlockOwned::NG(_) => (),
                    PcapBlockOwned::LegacyHeader(_) | PcapBlockOwned::Legacy(_) => {
                        panic!("unexpected Legacy data")
                    }
                }
                num_blocks += 1;
                reader.consume(offset);
            }
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => {
                reader.refill().unwrap();
            }
            Err(e) => panic!("error while reading: {:?}", e),
        }
    }
    assert_eq!(num_blocks, 6);
}

// related issue: https://github.com/rusticata/pcap-parser/issues/13
#[test]
fn err_eof() {
    let data = include_bytes!("../assets/err-eof.bin");
    let res = parse_block_le(data).expect_err("expected incomplete");
    assert!(res.is_incomplete());
}

// related issue: https://github.com/rusticata/pcap-parser/issues/29
#[test]
fn test_reader_buffer_too_small() {
    let file = File::open("assets/err-buffertoosmall.pcapng").unwrap();
    let mut reader = create_reader(1024, file).expect("PcapNGReader");
    let mut num_blocks = 0;
    let mut num_refills = 0;
    const MAX_REFILLS: usize = 20;
    // the only expected way to exit this loop is to encounter BufferTooSmall
    // check number of refills to detect infinite loops
    loop {
        match reader.next() {
            Ok((offset, _block)) => {
                num_blocks += 1;
                reader.consume(offset)
            }
            Err(PcapError::Incomplete(_)) => {
                num_refills += 1;
                assert!(num_refills < MAX_REFILLS);
                reader.refill().unwrap();
            }
            Err(PcapError::BufferTooSmall) => break,
            Err(e) => panic!("Unexpected error {:?}", e),
        }
    }
    assert_eq!(num_blocks, 9);
}

// related issue: https://github.com/rusticata/pcap-parser/issues/30
#[test]
fn test_pcapng_earlyeofandnotexhausted() {
    let path = "assets/test001-le.pcapng";
    let file = File::open(path).unwrap();
    let buffered = BufReader::new(file);

    // 96 is exactly the size of the first SHB, so the first consume will empty the buffer
    let mut reader = PcapNGReader::new(96, buffered).expect("PcapNGReader");
    let (offset, _block) = reader.next().expect("could not read first block");
    reader.consume(offset);
    // the second read happens in the following situation: buf.available_data == 0 AND buf.position == 0
    assert_eq!(reader.position(), 0);
    assert!(reader.data().is_empty());
    let res = reader.next();
    // res should not be Eof
    assert!(!matches!(res, Err(PcapError::Eof)));
    // res should be Incomplete(4) (attempt to read magic)
    assert!(matches!(res, Err(PcapError::Incomplete(4))));
}

#[test]
fn test_pcapng_reader_eof() {
    let path = "assets/test001-le.pcapng";
    let mut file = File::open(path).unwrap();
    let mut buf = vec![0; 96];
    file.read_exact(&mut buf).unwrap();

    // 96 is exactly the size of the first SHB, so the first consume will empty the buffer
    let mut reader = PcapNGReader::new(250, buf.as_slice()).expect("PcapNGReader");
    let (offset, _block) = reader.next().expect("could not read first block");
    reader.consume(offset);

    // first read should return Incomplete, buf does not know if underlying reader has reached Eof
    let res = reader.next();
    assert!(matches!(res, Err(PcapError::Incomplete(_))));

    reader.refill().unwrap();

    match reader.next() {
        Err(PcapError::Eof) => (),
        Err(e) => panic!("unexpected error {:?}", e),
        Ok(_) => unreachable!(),
    }
}

/// Read a capture file to memory
#[cfg(feature = "serialize")]
fn read_capture(path: &str) -> Vec<u8> {
    let mut file = File::open(path).unwrap();
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer).unwrap();
    buffer
}

#[cfg(feature = "serialize")]
#[test]
fn ng_block_idb_be_serialize() {
    let (_, mut block) = parse_interfacedescriptionblock_be(NG_BLOCK_IDB_OPTS_BE).unwrap();
    check_idb_options(&block);

    let v = block.to_vec().expect("could not serialize big-endian IDB");
    let (rem, serialized) =
        parse_interfacedescriptionblock_le(&v).expect("could not parse serialized IDB");
    assert!(rem.is_empty());
    // the serialized block is little-endian and holds the same values
    assert_eq!(serialized.endian(), PcapNGEndianness::LittleEndian);
    check_idb_options(&serialized);

    // and it is identical to the serialization of the little-endian version of the block
    let (_, mut block_le) = parse_interfacedescriptionblock_le(NG_BLOCK_IDB_OPTS_LE).unwrap();
    assert_eq!(
        v,
        block_le
            .to_vec()
            .expect("could not serialize little-endian IDB")
    );
}

#[cfg(feature = "serialize")]
#[test]
fn ng_block_isb_be_serialize() {
    let (_, mut block) = parse_interfacestatisticsblock_be(NG_BLOCK_ISB_BE).unwrap();
    let v = block.to_vec().expect("could not serialize big-endian ISB");
    let (rem, serialized) =
        parse_interfacestatisticsblock_le(&v).expect("could not parse serialized ISB");
    assert!(rem.is_empty());
    assert_eq!(serialized.endian(), PcapNGEndianness::LittleEndian);
    assert_eq!(
        serialized.isb_starttime(),
        Some(Ok((0x0004_C397, 0x64CA_47AA)))
    );
    assert_eq!(serialized.isb_ifdrop(), Some(Ok(10)));

    let (_, mut block_le) = parse_interfacestatisticsblock_le(NG_BLOCK_ISB_LE).unwrap();
    assert_eq!(
        v,
        block_le
            .to_vec()
            .expect("could not serialize little-endian ISB")
    );
}

/// Blocks read from a big-endian section must re-serialize to the same bytes as the
/// same blocks, read from the little-endian version of the same capture
#[cfg(feature = "serialize")]
#[test]
fn test_pcapng_be_blocks_serialize_like_le() {
    // test017 is not tested here: its custom blocks contain options in the section byte
    // order, and custom data is copied as opaque data (the split between data and options
    // is not available)
    let files = [
        ("assets/test001-be.pcapng", "assets/test001-le.pcapng", 6),
        ("assets/test016-be.pcapng", "assets/test016-le.pcapng", 9),
    ];
    for (be_path, le_path, expected_blocks) in files {
        let be = read_capture(be_path);
        let le = read_capture(le_path);
        let (mut rem_be, mut rem_le) = (be.as_slice(), le.as_slice());
        let mut num_blocks = 0;
        while !rem_be.is_empty() {
            let (r_be, mut block_be) =
                parse_block_be(rem_be).expect("could not parse big-endian block");
            let (r_le, mut block_le) =
                parse_block_le(rem_le).expect("could not parse little-endian block");
            let v_be = block_be.to_vec().expect("could not serialize block");
            let v_le = block_le.to_vec().expect("could not serialize block");
            assert_eq!(
                v_be, v_le,
                "block {} of {} differs from the serialization of {}",
                num_blocks, be_path, le_path
            );
            rem_be = r_be;
            rem_le = r_le;
            num_blocks += 1;
        }
        assert!(rem_le.is_empty(), "{} has unparsed data left", le_path);
        assert_eq!(num_blocks, expected_blocks);
    }
}

#[cfg(feature = "serialize")]
#[test]
fn ng_block_custom_be_serialize_keeps_copy_flag() {
    // a custom block, read from a big-endian section, must keep its block type
    let (i, mut block) = parse_dcb_be(&TEST017_BE[136..=211]).unwrap();
    assert!(i.is_empty());
    let v = block.to_vec().expect("could not serialize big-endian DCB");
    let (rem, serialized) = parse_block_le(&v).expect("could not parse serialized block");
    assert!(rem.is_empty());
    match serialized {
        Block::Custom(cb) => {
            assert_eq!(cb.block_type, DCB_MAGIC);
            assert!(cb.do_not_copy());
        }
        _ => panic!("serialized block is not a custom block"),
    }

    // the same must hold for a block that may be copied
    let (i, mut block) = parse_customblock_be(&TEST017_BE[96..=135]).unwrap();
    assert!(i.is_empty());
    let v = block.to_vec().expect("could not serialize big-endian CB");
    let (_, serialized) = parse_block_le(&v).expect("could not parse serialized block");
    match serialized {
        Block::Custom(cb) => {
            assert_eq!(cb.block_type, CB_MAGIC);
            assert!(!cb.do_not_copy());
        }
        _ => panic!("serialized block is not a custom block"),
    }
}
