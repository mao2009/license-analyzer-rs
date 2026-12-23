// Port of the CRC-16/CCITT routine. Original C by Example Authors (MIT).
// Translated to Rust; the table and algorithm originate from original.c.
const CRC_TABLE: [u16; 8] = [
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
];

pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for byte in data {
        let mut index = ((crc >> 12) ^ ((*byte as u16) >> 4)) as usize;
        crc = (crc << 4) ^ CRC_TABLE[index & 0x07];
        index = ((crc >> 12) ^ ((*byte as u16) & 0x0F)) as usize;
        crc = (crc << 4) ^ CRC_TABLE[index & 0x07];
    }
    crc
}
