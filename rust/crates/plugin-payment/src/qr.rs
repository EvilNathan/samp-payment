//! QR module matrix encoder for payment payloads (QRIS `qr_string` and
//! friends), ported from the behaviour of samp-qris `src/qr_matrix.cpp` so
//! Pawn scripts rendering the code as textdraws see the identical symbol.
//!
//! Encoding is pinned to match the old plugin exactly:
//! - error-correction level L, no ECC boosting;
//! - smallest version (1..=40) that fits;
//! - one segment, mode chosen from the whole text like the old encoder:
//!   numeric if all digits, alphanumeric if every char is in the QR
//!   alphanumeric charset (the usual EMV QRIS payload), byte mode
//!   (UTF-8 bytes) otherwise;
//! - mask chosen by lowest ISO penalty score, ties to the lowest mask.
//!
//! The matrix has NO quiet zone; renderers add their own light margin.
//!
//! Written from the QR standard algorithm (ISO/IEC 18004): segment bit
//! packing, Reed-Solomon over GF(2^8/0x11D), block interleaving, function
//! patterns, format/version BCH bits and mask penalty evaluation. The
//! reference implementation this behaviour was checked against is
//! Project Nayuki's QR Code generator (MIT License,
//! https://www.nayuki.io/page/qr-code-generator-library), vendored in
//! samp-qris as `src/qrcodegen.cpp`; the segment-mode selection and the
//! penalty scoring follow the same rules so matrices match bit for bit.

/// A QR symbol: `size` modules per side, `modules` row-major
/// (`modules[row * size + col]`), `true` = dark, no quiet zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrMatrix {
    pub size: usize,
    pub modules: Vec<bool>,
}

// ECC level L tables, indexed by version (index 0 unused): error
// correction codewords per block, and number of blocks.
const ECC_PER_BLOCK_L: [usize; 41] = [
    0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28,
    30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
];
const NUM_BLOCKS_L: [usize; 41] = [
    0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13,
    14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
];

const ALPHANUMERIC: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Numeric,
    Alphanumeric,
    Byte,
}

impl Mode {
    fn indicator(self) -> u32 {
        match self {
            Mode::Numeric => 0x1,
            Mode::Alphanumeric => 0x2,
            Mode::Byte => 0x4,
        }
    }

    /// Character-count field width for the version group.
    fn count_bits(self, version: usize) -> usize {
        let group = if version <= 9 {
            0
        } else if version <= 26 {
            1
        } else {
            2
        };
        match self {
            Mode::Numeric => [10, 12, 14][group],
            Mode::Alphanumeric => [9, 11, 13][group],
            Mode::Byte => [8, 16, 16][group],
        }
    }
}

/// Encode `text` into a QR matrix at ECC level L, smallest fitting
/// version. Returns `None` for empty text, text containing a NUL byte
/// (the old plugin rejected it too), or text too long for version 40.
pub fn encode(text: &str) -> Option<QrMatrix> {
    if text.is_empty() || text.as_bytes().contains(&0) {
        return None;
    }
    let mode = if text.bytes().all(|b| b.is_ascii_digit()) {
        Mode::Numeric
    } else if text.bytes().all(|b| ALPHANUMERIC.contains(&b)) {
        Mode::Alphanumeric
    } else {
        Mode::Byte
    };
    let payload = segment_bits(text, mode);
    let count = match mode {
        Mode::Byte => text.len(),
        _ => text.chars().count(),
    };

    for version in 1..=40usize {
        let count_bits = mode.count_bits(version);
        if count >= (1usize << count_bits) {
            continue;
        }
        let capacity_bits = data_codewords(version) * 8;
        let used = 4 + count_bits + payload.len();
        if used > capacity_bits {
            continue;
        }
        let mut bits = Vec::with_capacity(capacity_bits);
        push_bits(&mut bits, mode.indicator(), 4);
        push_bits(&mut bits, count as u32, count_bits);
        bits.extend_from_slice(&payload);
        // Terminator, byte alignment, then alternating pad bytes.
        let terminator = (capacity_bits - bits.len()).min(4);
        bits.resize(bits.len() + terminator, false);
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut pad = 0xECu32;
        while bits.len() < capacity_bits {
            push_bits(&mut bits, pad, 8);
            pad ^= 0xEC ^ 0x11;
        }
        let data: Vec<u8> = bits
            .chunks_exact(8)
            .map(|chunk| chunk.iter().fold(0u8, |acc, &b| (acc << 1) | b as u8))
            .collect();
        return Some(draw(version, &interleave_with_ecc(version, &data)));
    }
    None
}

/// One row of the matrix as text: `size` chars, `'I'` dark, `' '` light,
/// no quiet zone — exactly the old `QRIS_GetQRRow` format. Empty string
/// when `row` is out of range.
pub fn row_string(m: &QrMatrix, row: usize) -> String {
    if row >= m.size {
        return String::new();
    }
    m.modules[row * m.size..(row + 1) * m.size]
        .iter()
        .map(|&dark| if dark { 'I' } else { ' ' })
        .collect()
}

fn push_bits(bits: &mut Vec<bool>, value: u32, len: usize) {
    for i in (0..len).rev() {
        bits.push((value >> i) & 1 != 0);
    }
}

/// The segment's data bits (without mode indicator / count field).
fn segment_bits(text: &str, mode: Mode) -> Vec<bool> {
    let mut bits = Vec::new();
    match mode {
        Mode::Numeric => {
            for group in text.as_bytes().chunks(3) {
                let value: u32 = group.iter().fold(0, |acc, &b| acc * 10 + (b - b'0') as u32);
                let len = [0, 4, 7, 10][group.len()];
                push_bits(&mut bits, value, len);
            }
        }
        Mode::Alphanumeric => {
            let values: Vec<u32> = text
                .bytes()
                .map(|b| ALPHANUMERIC.iter().position(|&c| c == b).unwrap() as u32)
                .collect();
            for pair in values.chunks(2) {
                if pair.len() == 2 {
                    push_bits(&mut bits, pair[0] * 45 + pair[1], 11);
                } else {
                    push_bits(&mut bits, pair[0], 6);
                }
            }
        }
        Mode::Byte => {
            for &b in text.as_bytes() {
                push_bits(&mut bits, b as u32, 8);
            }
        }
    }
    bits
}

/// Total data modules (data + ECC) in a symbol of this version.
fn raw_data_modules(version: usize) -> usize {
    let mut result = (16 * version + 128) * version + 64;
    if version >= 2 {
        let num_align = version / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if version >= 7 {
            result -= 36;
        }
    }
    result
}

fn data_codewords(version: usize) -> usize {
    raw_data_modules(version) / 8 - ECC_PER_BLOCK_L[version] * NUM_BLOCKS_L[version]
}

// ---- Reed-Solomon over GF(2^8) with primitive polynomial 0x11D ----

fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z = 0u16;
    for i in (0..8).rev() {
        z = (z << 1) ^ if z >> 7 & 1 != 0 { 0x11D } else { 0 };
        if (y >> i) & 1 != 0 {
            z ^= x as u16;
        }
    }
    z as u8
}

/// Generator polynomial coefficients (highest degree first, leading 1
/// dropped) for `degree` ECC codewords: product of (x - 2^i), i < degree.
fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; divisor.len()];
    for &b in data {
        let factor = b ^ rem.remove(0);
        rem.push(0);
        for (r, &d) in rem.iter_mut().zip(divisor) {
            *r ^= gf_mul(d, factor);
        }
    }
    rem
}

/// Split data codewords into blocks (short blocks first), append each
/// block's ECC, and interleave data then ECC codewords column-wise.
fn interleave_with_ecc(version: usize, data: &[u8]) -> Vec<u8> {
    let num_blocks = NUM_BLOCKS_L[version];
    let ecc_len = ECC_PER_BLOCK_L[version];
    let raw_codewords = raw_data_modules(version) / 8;
    let num_short = num_blocks - raw_codewords % num_blocks;
    let short_len = raw_codewords / num_blocks;

    let divisor = rs_divisor(ecc_len);
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(num_blocks);
    let mut offset = 0;
    for i in 0..num_blocks {
        let dat_len = short_len - ecc_len + usize::from(i >= num_short);
        let dat = &data[offset..offset + dat_len];
        offset += dat_len;
        let mut block = dat.to_vec();
        if i < num_short {
            block.push(0); // placeholder so columns line up; skipped below
        }
        block.extend(rs_remainder(dat, &divisor));
        blocks.push(block);
    }

    let mut out = Vec::with_capacity(raw_codewords);
    for i in 0..blocks[0].len() {
        for (j, block) in blocks.iter().enumerate() {
            // Skip the placeholder byte in short blocks.
            if i != short_len - ecc_len || j >= num_short {
                out.push(block[i]);
            }
        }
    }
    out
}

// ---- Symbol drawing ----

struct Canvas {
    size: usize,
    modules: Vec<bool>,
    is_function: Vec<bool>,
}

impl Canvas {
    fn set_function(&mut self, x: usize, y: usize, dark: bool) {
        self.modules[y * self.size + x] = dark;
        self.is_function[y * self.size + x] = true;
    }

    fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }
}

fn draw(version: usize, codewords: &[u8]) -> QrMatrix {
    let size = version * 4 + 17;
    let mut canvas = Canvas {
        size,
        modules: vec![false; size * size],
        is_function: vec![false; size * size],
    };
    draw_function_patterns(&mut canvas, version);
    place_data(&mut canvas, codewords);

    // Try every mask (with its format bits drawn) and keep the lowest
    // penalty; strict `<` keeps the lowest mask on ties.
    let mut best_mask = 0;
    let mut best_penalty = i64::MAX;
    for mask in 0..8 {
        apply_mask(&mut canvas, mask);
        draw_format_bits(&mut canvas, mask);
        let penalty = penalty_score(&canvas);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = mask;
        }
        apply_mask(&mut canvas, mask); // XOR again to undo
    }
    apply_mask(&mut canvas, best_mask);
    draw_format_bits(&mut canvas, best_mask);

    QrMatrix {
        size,
        modules: canvas.modules,
    }
}

fn draw_function_patterns(canvas: &mut Canvas, version: usize) {
    let size = canvas.size;
    // Timing patterns.
    for i in 0..size {
        canvas.set_function(6, i, i % 2 == 0);
        canvas.set_function(i, 6, i % 2 == 0);
    }
    // Finder patterns with separators (centres inset 3 from each corner
    // except bottom-right).
    for &(cx, cy) in &[(3isize, 3isize), (size as isize - 4, 3), (3, size as isize - 4)] {
        for dy in -4isize..=4 {
            for dx in -4isize..=4 {
                let (x, y) = (cx + dx, cy + dy);
                if x >= 0 && y >= 0 && (x as usize) < size && (y as usize) < size {
                    let dist = dx.abs().max(dy.abs());
                    canvas.set_function(x as usize, y as usize, dist != 2 && dist != 4);
                }
            }
        }
    }
    // Alignment patterns, skipping the three finder corners.
    let positions = alignment_positions(version, size);
    let last = positions.len().saturating_sub(1);
    for (i, &cy) in positions.iter().enumerate() {
        for (j, &cx) in positions.iter().enumerate() {
            if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
                continue;
            }
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let dark = dx.abs().max(dy.abs()) != 1;
                    canvas.set_function(
                        (cx as isize + dx) as usize,
                        (cy as isize + dy) as usize,
                        dark,
                    );
                }
            }
        }
    }
    // Reserve format bits (dummy mask, overwritten after mask choice)
    // and draw version information for version >= 7.
    draw_format_bits(canvas, 0);
    if version >= 7 {
        let mut rem = version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ if rem >> 11 & 1 != 0 { 0x1F25 } else { 0 };
        }
        let bits = (version as u32) << 12 | rem;
        for i in 0..18 {
            let dark = (bits >> i) & 1 != 0;
            let a = size - 11 + i % 3;
            let b = i / 3;
            canvas.set_function(a, b, dark);
            canvas.set_function(b, a, dark);
        }
    }
}

fn alignment_positions(version: usize, size: usize) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let num = version / 7 + 2;
    let step = (version * 8 + num * 3 + 5) / (num * 4 - 4) * 2;
    let mut positions = vec![6];
    let mut pos = size - 7 - step * (num - 2);
    for _ in 1..num {
        positions.push(pos);
        pos += step;
    }
    positions
}

fn draw_format_bits(canvas: &mut Canvas, mask: usize) {
    // ECC level L format indicator is 0b01.
    let data = (0b01usize << 3) | mask;
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ if rem >> 9 & 1 != 0 { 0x537 } else { 0 };
    }
    let bits = ((data << 10) | rem) ^ 0x5412;
    let bit = |i: usize| (bits >> i) & 1 != 0;
    let size = canvas.size;

    for i in 0..=5 {
        canvas.set_function(8, i, bit(i));
    }
    canvas.set_function(8, 7, bit(6));
    canvas.set_function(8, 8, bit(7));
    canvas.set_function(7, 8, bit(8));
    for i in 9..15 {
        canvas.set_function(14 - i, 8, bit(i));
    }
    for i in 0..8 {
        canvas.set_function(size - 1 - i, 8, bit(i));
    }
    for i in 8..15 {
        canvas.set_function(8, size - 15 + i, bit(i));
    }
    canvas.set_function(8, size - 8, true); // always-dark module
}

/// Place codeword bits in the two-column zigzag starting bottom-right,
/// skipping column 6 and all function modules. Leftover modules
/// (remainder bits) stay light before masking.
fn place_data(canvas: &mut Canvas, codewords: &[u8]) {
    let size = canvas.size;
    let total_bits = codewords.len() * 8;
    let mut i = 0usize;
    let mut right = size - 1;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        let upward = (right + 1) & 2 == 0;
        for vert in 0..size {
            for j in 0..2 {
                let x = right - j;
                let y = if upward { size - 1 - vert } else { vert };
                if !canvas.is_function[y * size + x] && i < total_bits {
                    canvas.modules[y * size + x] =
                        (codewords[i / 8] >> (7 - i % 8)) & 1 != 0;
                    i += 1;
                }
            }
        }
        if right < 2 {
            break;
        }
        right -= 2;
    }
}

fn apply_mask(canvas: &mut Canvas, mask: usize) {
    let size = canvas.size;
    for y in 0..size {
        for x in 0..size {
            let invert = match mask {
                0 => (x + y) % 2 == 0,
                1 => y % 2 == 0,
                2 => x % 3 == 0,
                3 => (x + y) % 3 == 0,
                4 => (x / 3 + y / 2) % 2 == 0,
                5 => x * y % 2 + x * y % 3 == 0,
                6 => (x * y % 2 + x * y % 3) % 2 == 0,
                _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
            };
            let idx = y * size + x;
            if invert && !canvas.is_function[idx] {
                canvas.modules[idx] = !canvas.modules[idx];
            }
        }
    }
}

// ---- Mask penalty evaluation (ISO rules, weights 3/3/40/10) ----

fn penalty_score(canvas: &Canvas) -> i64 {
    let size = canvas.size;
    let mut score: i64 = 0;

    // Rule 1 (runs of >= 5 same-colour modules) and rule 3 (finder-like
    // 1:1:3:1:1 patterns with a 4-module light run on either side),
    // evaluated per row and per column.
    for line in 0..size {
        score += line_penalty(canvas, |i| canvas.get(i, line));
        score += line_penalty(canvas, |i| canvas.get(line, i));
    }

    // Rule 2: 2x2 blocks of one colour.
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let color = canvas.get(x, y);
            if color == canvas.get(x + 1, y)
                && color == canvas.get(x, y + 1)
                && color == canvas.get(x + 1, y + 1)
            {
                score += 3;
            }
        }
    }

    // Rule 4: deviation of the dark-module ratio from 50%, in 5% steps.
    let dark = canvas.modules.iter().filter(|&&m| m).count() as i64;
    let total = (size * size) as i64;
    let k = ((dark * 20 - total * 10).abs() + total - 1) / total - 1;
    score + k * 10
}

/// Penalty contribution of one row/column: same-colour runs plus
/// finder-like patterns. `history` holds the last 7 run lengths, most
/// recent first; a virtual light border of `size` modules is added at
/// both ends so patterns touching the edge still count their quiet run.
fn line_penalty(canvas: &Canvas, module: impl Fn(usize) -> bool) -> i64 {
    let size = canvas.size;
    let mut score: i64 = 0;
    let mut run_color = false;
    let mut run_len = 0usize;
    let mut history = [0usize; 7];

    for i in 0..size {
        if module(i) == run_color {
            run_len += 1;
            if run_len == 5 {
                score += 3;
            } else if run_len > 5 {
                score += 1;
            }
        } else {
            push_history(&mut history, run_len, size);
            if !run_color {
                score += finder_patterns(&history) * 40;
            }
            run_color = module(i);
            run_len = 1;
        }
    }
    // Terminate the final run, with the virtual light border appended.
    if run_color {
        push_history(&mut history, run_len, size);
        run_len = 0;
    }
    push_history(&mut history, run_len + size, size);
    score + finder_patterns(&history) * 40
}

fn push_history(history: &mut [usize; 7], mut run_len: usize, size: usize) {
    if history[0] == 0 {
        run_len += size; // virtual light border before the first run
    }
    history.copy_within(0..6, 1);
    history[0] = run_len;
}

/// Count finder-like patterns in the run history: runs of
/// n, n, 3n, n, n (dark-light-dark-light-dark in some phase) with a
/// light run of >= 4n on one side and >= n on the other.
fn finder_patterns(history: &[usize; 7]) -> i64 {
    let n = history[1];
    let core = n > 0
        && history[2] == n
        && history[3] == n * 3
        && history[4] == n
        && history[5] == n;
    i64::from(core && history[0] >= n * 4 && history[6] >= n)
        + i64::from(core && history[6] >= n * 4 && history[0] >= n)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Example EMV QRIS payload from samp-qris tests/test_main.cpp:
    // 217 chars, alphanumeric charset, version 7 / 45 modules at ECC L.
    const EMV_PAYLOAD: &str = concat!(
        "00020101021226670016COM.GO-JEK.WWW01189360091432012345670210",
        "G1234567890303UME51440014ID.CO.QRIS.WWW0215ID20200123456780303",
        "UME5204541453033605405100005802ID5914TOKO%20CONTOH%20ABC6007",
        "JAKARTA61051011062070703A016304ABCD"
    );

    fn fnv1a(m: &QrMatrix) -> u64 {
        // FNV-1a 64-bit over the matrix row-major, 1 = dark, 0 = light,
        // exactly as the samp-qris reference test computes it.
        let mut hash = 14695981039346656037u64;
        for &dark in &m.modules {
            hash ^= u64::from(dark);
            hash = hash.wrapping_mul(1099511628211);
        }
        hash
    }

    #[test]
    fn emv_payload_matches_reference_matrix() {
        assert_eq!(EMV_PAYLOAD.len(), 217);
        let m = encode(EMV_PAYLOAD).expect("EMV payload encodes");
        assert_eq!(m.size, 45, "v7 at ECC L");
        assert_eq!(m.modules.len(), 45 * 45);
        // Reference hash from samp-qris tests (segno 1.6.6, error='l',
        // boost_error=False, mask 4, alphanumeric mode).
        assert_eq!(fnv1a(&m), 0xb07c_ff1d_dc42_4a8d);
        assert_eq!(m.modules.iter().filter(|&&d| d).count(), 1016);
    }

    #[test]
    fn finder_patterns() {
        let m = encode(EMV_PAYLOAD).unwrap();
        assert_eq!(&row_string(&m, 0)[..8], "IIIIIII ");
        assert_eq!(&row_string(&m, 1)[..8], "I     I ");
        assert_eq!(&row_string(&m, 2)[..8], "I III I ");
        assert_eq!(&row_string(&m, 6)[..8], "IIIIIII ");
        assert_eq!(&row_string(&m, 7)[..8], "        ");
        assert_eq!(&row_string(&m, 0)[m.size - 7..], "IIIIIII");
        assert_eq!(&row_string(&m, m.size - 1)[..7], "IIIIIII");
    }

    #[test]
    fn hello_world_is_version_1() {
        let m = encode("HELLO WORLD").unwrap();
        assert_eq!(m.size, 21);
    }

    #[test]
    fn padded_245_char_payload_is_version_8() {
        let payload = format!("{EMV_PAYLOAD}{}", "X".repeat(245 - EMV_PAYLOAD.len()));
        assert_eq!(payload.len(), 245);
        let m = encode(&payload).unwrap();
        assert_eq!(m.size, 49, "v8 at ECC L");
        assert_eq!(row_string(&m, 0).len(), 49);
        assert_eq!(row_string(&m, 48).len(), 49);
    }

    #[test]
    fn empty_and_overlong_are_none() {
        assert!(encode("").is_none());
        assert!(encode(&"a".repeat(5000)).is_none());
        assert!(encode("abc\0def").is_none());
    }

    #[test]
    fn row_format() {
        let m = encode(EMV_PAYLOAD).unwrap();
        for row in 0..m.size {
            let line = row_string(&m, row);
            assert_eq!(line.len(), m.size);
            assert!(line.chars().all(|c| c == 'I' || c == ' '));
            for (col, c) in line.chars().enumerate() {
                assert_eq!(c == 'I', m.modules[row * m.size + col]);
            }
        }
        assert_eq!(row_string(&m, m.size), "");
        assert_eq!(row_string(&m, m.size + 100), "");
    }

    #[test]
    fn numeric_and_byte_modes_encode() {
        // All-digit payload takes the numeric segment, lowercase takes
        // byte mode; both fit version 1 at ECC L.
        assert_eq!(encode("1234567890").unwrap().size, 21);
        assert_eq!(encode("hello").unwrap().size, 21);
        // Deterministic: same input, same matrix.
        assert_eq!(encode("hello"), encode("hello"));
    }
}
