//! Tsubasa packet erasure repair. The field arithmetic is provided by
//! reed-solomon-erasure; the two coefficient formats are specified by v2.
use reed_solomon_erasure::galois_8 as gf;

#[derive(Clone, Copy)]
pub(crate) enum Format {
    Handshake,
    Stream,
}

fn coefficients(seed: u32, count: usize, format: Format) -> Vec<u8> {
    let mut out = Vec::with_capacity(count);
    match format {
        Format::Handshake => {
            let mut x = u64::from(seed) * 2 + 1;
            for _ in 0..count {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                out.push((x as u8).max(1));
            }
        }
        Format::Stream => {
            // Stream stripes use SplitMix64, eight little-endian coefficients per draw.
            const STEP: u64 = 0x9e37_79b9_7f4a_7c15;
            let mut x = u64::from(seed).wrapping_mul(STEP);
            while out.len() < count {
                x = x.wrapping_add(STEP);
                let mut v = x;
                v = (v ^ (v >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                v = (v ^ (v >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                v ^= v >> 31;
                out.extend(
                    v.to_le_bytes()
                        .into_iter()
                        .take(count - out.len())
                        .map(|b| b.max(1)),
                );
            }
        }
    }
    out
}

fn mix(dst: &mut [u8], data: &[u8], weight: u8) {
    let len = (data.len() as u16).to_be_bytes();
    dst[0] ^= gf::mul(weight, len[0]);
    dst[1] ^= gf::mul(weight, len[1]);
    gf::mul_slice_xor(weight, data, &mut dst[2..2 + data.len()]);
}

pub(crate) fn repair(data: &[&[u8]], seed: u32, format: Format) -> Vec<u8> {
    let len = data.iter().map(|d| d.len()).max().unwrap_or(0);
    let mut repair = vec![0; len + 2];
    for (piece, w) in data.iter().zip(coefficients(seed, data.len(), format)) {
        mix(&mut repair, piece, w);
    }
    repair
}

/// Reconstruct only absent symbols. Bound the matrix even if an authenticated
/// peer advertises a large, mostly missing stripe.
pub(crate) fn recover(
    src: &[Option<&[u8]>],
    repairs: &[(u32, Vec<u8>)],
    format: Format,
) -> Option<Vec<(usize, Vec<u8>)>> {
    let missing: Vec<_> = src
        .iter()
        .enumerate()
        .filter_map(|(i, p)| p.is_none().then_some(i))
        .collect();
    let n = missing.len();
    if n == 0 {
        return Some(vec![]);
    }
    // STREAM stripes can have 256 two-symbol members. A 32-row limit
    // strands a full stripe at just 17 lost packets. Keep the original
    // smaller bound for the handshake and bound STREAM by its wire limit.
    let max_missing = match format {
        Format::Stream => 2 * crate::packet::MAX_K,
        Format::Handshake => 32,
    };
    if n > max_missing || repairs.len() < n || src.len() > 512 {
        return None;
    }
    let size = repairs.first()?.1.len();
    if !(2..=1500).contains(&size) || src.iter().flatten().any(|s| s.len() + 2 > size) {
        return None;
    }
    let mut basis: Vec<Option<Vec<u8>>> = vec![None; n];
    let mut rank = 0;
    for (seed, coded) in repairs.iter().take(n + 8) {
        if coded.len() != size {
            return None;
        }
        let weights = coefficients(*seed, src.len(), format);
        let mut row = Vec::with_capacity(n + size);
        row.extend(missing.iter().map(|&i| weights[i]));
        row.extend_from_slice(coded);
        for (s, w) in src.iter().zip(weights) {
            if let Some(d) = s {
                mix(&mut row[n..], d, w);
            }
        }
        for (i, known) in basis.iter().enumerate() {
            if let Some(k) = known
                && row[i] != 0
            {
                gf::mul_slice_xor(row[i], k, &mut row);
            }
        }
        let Some(pivot) = row[..n].iter().position(|&v| v != 0) else {
            continue;
        };
        let scale = gf::div(1, row[pivot]);
        for x in &mut row {
            *x = gf::mul(scale, *x);
        }
        for r in basis.iter_mut().flatten() {
            if r[pivot] != 0 {
                gf::mul_slice_xor(r[pivot], &row, r);
            }
        }
        basis[pivot] = Some(row);
        rank += 1;
        if rank == n {
            break;
        }
    }
    if rank != n {
        return None;
    }
    missing
        .into_iter()
        .zip(basis)
        .map(|(slot, row)| {
            let row = row?;
            let len = usize::from(u16::from_be_bytes([row[n], row[n + 1]]));
            Some((slot, row.get(n + 2..n + 2 + len)?.to_vec()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_headers_and_payloads() {
        let originals: [&[u8]; 4] = [b"alpha", b"hello, world!", b"xyz", b"777"];
        for format in [Format::Handshake, Format::Stream] {
            let mut received = originals.map(Some);
            received[0] = None;
            received[3] = None;
            let repairs: Vec<_> = [987, 4711, 61003, 9]
                .into_iter()
                .map(|s| (s, repair(&originals, s, format)))
                .collect();
            assert!(recover(&received, &repairs[..1], format).is_none());
            assert_eq!(
                recover(&received, &repairs, format).unwrap(),
                vec![(0, b"alpha".to_vec()), (3, b"777".to_vec())]
            );
        }
    }
}
