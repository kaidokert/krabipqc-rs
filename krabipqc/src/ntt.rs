//! ML-DSA Number Theoretic Transform (FIPS 204 Alg 41 & 42).
//!
//! Butterflies dispatch through [`FieldExt<P>`] so a single body
//! serves both personalities (`Nct` / `Ct`).

use const_num_traits::Personality;

use crate::field_ext::FieldExt;
#[cfg(test)]
use crate::params::ZETA;
use crate::params::{N, Q, Q_N_PRIME, Q_R2_MOD_Q};
use crate::poly::Poly;
#[cfg(test)]
use modmath::basic;

/// One NTT layer: splits `coeffs` into blocks of `2 * len` and applies
/// `butterfly(zeta, a, b)` to each pair `(j, j + len)` of a block, with the
/// next zeta per block. Shared by the ML-DSA and ML-KEM transforms, which
/// pass `len` = a power of two up to 128 and one zeta per block.
///
/// Blocks are cut with `split_at_mut_checked` rather than indexed, so no
/// bounds-check panic is reachable. A `len` outside that range would stop
/// at the first block that does not fit; the unit tests pin that every
/// layer the transforms run covers all 256 coefficients.
#[inline(always)]
pub(crate) fn butterfly_layer(
    coeffs: &mut [u32; 256],
    len: usize,
    zetas: impl Iterator<Item = u32>,
    mut butterfly: impl FnMut(u32, &mut u32, &mut u32),
) {
    let mut rest: &mut [u32] = coeffs;
    for zeta in zetas {
        let Some((block, tail)) = core::mem::take(&mut rest).split_at_mut_checked(2 * len) else {
            return;
        };
        let Some((lo, hi)) = block.split_at_mut_checked(len) else {
            return;
        };
        for (a, b) in lo.iter_mut().zip(hi) {
            butterfly(zeta, a, b);
        }
        rest = tail;
    }
}

/// The zetas of the layer with `blocks` blocks: `zetas[blocks..2·blocks]`.
/// Empty when that range is not inside `zetas`.
#[inline(always)]
pub(crate) fn layer_zetas(zetas: &[u32], blocks: usize) -> &[u32] {
    let Some(end) = blocks.checked_mul(2) else {
        return &[];
    };
    zetas.get(blocks..end).unwrap_or(&[])
}

#[inline]
fn reduce<P: FieldExt<P> + Personality>(x: u32) -> u32 {
    <P as FieldExt<P>>::reduce(x, Q, Q_N_PRIME, Q_R2_MOD_Q)
}
#[inline]
fn mul_mont<P: FieldExt<P> + Personality>(a: u32, b: u32) -> u32 {
    <P as FieldExt<P>>::mul_mont(a, b, Q, Q_N_PRIME)
}
#[inline]
fn add_mont<P: FieldExt<P> + Personality>(a: u32, b: u32) -> u32 {
    <P as FieldExt<P>>::add_mont(a, b, Q)
}
#[inline]
fn sub_mont<P: FieldExt<P> + Personality>(a: u32, b: u32) -> u32 {
    <P as FieldExt<P>>::sub_mont(a, b, Q)
}

/// Bit-reverse the low 8 bits of `i`. Used by the [`ZETAS_MONT`]
/// cross-check; the NTT bodies read the precomputed table.
#[cfg(test)]
#[inline]
const fn bitrev8(mut i: u32) -> u32 {
    i = ((i & 0xF0) >> 4) | ((i & 0x0F) << 4);
    i = ((i & 0xCC) >> 2) | ((i & 0x33) << 2);
    i = ((i & 0xAA) >> 1) | ((i & 0x55) << 1);
    i
}

/// Canonical `ZETAS[i] = ZETA^bitrev8(i) mod Q`; the Mont-form
/// [`ZETAS_MONT`] is what the transforms read, one checked slice per
/// layer via [`layer_zetas`].
#[cfg(test)]
#[rustfmt::skip]
const ZETAS: [u32; 256] = [
          1, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
    7778734, 3542485, 2682288, 2129892, 3764867, 7375178,  557458, 7159240,
    5010068, 4317364, 2663378, 6705802, 4855975, 7946292,  676590, 7044481,
    5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
    3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
     394148,  928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
    3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
    5483103, 3192354,  556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
    2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
    1528066,  482649, 1148858, 5418153, 7814814,  169688, 2462444, 5046034,
    4213992, 4892034, 1987814, 5183169, 1736313,  235407, 5130263, 3258457,
    5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
    7062739, 2461387, 3035980,  621164, 3901472, 7153756, 2925816, 3374250,
    1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
     348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
       1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
    1182243,   87208,  636927, 4415111, 4423672, 6084020, 5095502, 4663471,
    8352605,  822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
    6695264, 4969849, 2678278, 4611469, 4829411,  635956, 8129971, 5925040,
    4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
    3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
    2998219,  141835, 8291116, 2513018, 7025525,  613238, 7070156, 6161950,
    7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
    6757063, 2105286, 6006015, 6346610,  586241, 7200804,  527981, 5637006,
    6903432, 1994046, 2491325, 6987258,  507927, 7192532, 7655613, 6545891,
    5346675, 8041997, 2647994, 3009748, 5767564, 4148469,  749577, 4357667,
    3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
    3994671, 8368538, 7009900, 3020393, 3363542,  214880,  545376, 7609976,
    3105558, 7277073,  508145, 7826699,  860144, 3430436,  140244, 6866265,
    6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
    8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983,
];

/// Recompute ZETAS from `ZETA` via modular exponentiation; used by the
/// hardcoded-table consistency test.
#[cfg(test)]
fn compute_zetas() -> [u32; 256] {
    let mut z = [0u32; 256];
    for i in 0..256u32 {
        z[i as usize] = basic::exp(ZETA, bitrev8(i), Q);
    }
    z
}

/// `256^-1 mod Q` — the post-NTT scaling factor.
const N_INV: u32 = 8347681;

/// `ZETAS_MONT[i] = ZETAS[i] * R mod Q`.
#[rustfmt::skip]
const ZETAS_MONT: [u32; 256] = [
    4193792,   25847, 5771523, 7861508,  237124, 7602457, 7504169,  466468,
    1826347, 2353451, 8021166, 6288512, 3119733, 5495562, 3111497, 2680103,
    2725464, 1024112, 7300517, 3585928, 7830929, 7260833, 2619752, 6271868,
    6262231, 4520680, 6980856, 5102745, 1757237, 8360995, 4010497,  280005,
    2706023,   95776, 3077325, 3530437, 6718724, 4788269, 5842901, 3915439,
    4519302, 5336701, 3574422, 5512770, 3539968, 8079950, 2348700, 7841118,
    6681150, 6736599, 3505694, 4558682, 3507263, 6239768, 6779997, 3699596,
     811944,  531354,  954230, 3881043, 3900724, 5823537, 2071892, 5582638,
    4450022, 6851714, 4702672, 5339162, 6927966, 3475950, 2176455, 6795196,
    7122806, 1939314, 4296819, 7380215, 5190273, 5223087, 4747489,  126922,
    3412210, 7396998, 2147896, 2715295, 5412772, 4686924, 7969390, 5903370,
    7709315, 7151892, 8357436, 7072248, 7998430, 1349076, 1852771, 6949987,
    5037034,  264944,  508951, 3097992,   44288, 7280319,  904516, 3958618,
    4656075, 8371839, 1653064, 5130689, 2389356, 8169440,  759969, 7063561,
     189548, 4827145, 3159746, 6529015, 5971092, 8202977, 1315589, 1341330,
    1285669, 6795489, 7567685, 6940675, 5361315, 4499357, 4751448, 3839961,
    2091667, 3407706, 2316500, 3817976, 5037939, 2244091, 5933984, 4817955,
     266997, 2434439, 7144689, 3513181, 4860065, 4621053, 7183191, 5187039,
     900702, 1859098,  909542,  819034,  495491, 6767243, 8337157, 7857917,
    7725090, 5257975, 2031748, 3207046, 4823422, 7855319, 7611795, 4784579,
     342297,  286988, 5942594, 4108315, 3437287, 5038140, 1735879,  203044,
    2842341, 2691481, 5790267, 1265009, 4055324, 1247620, 2486353, 1595974,
    4613401, 1250494, 2635921, 4832145, 5386378, 1869119, 1903435, 7329447,
    7047359, 1237275, 5062207, 6950192, 7929317, 1312455, 3306115, 6417775,
    7100756, 1917081, 5834105, 7005614, 1500165,  777191, 2235880, 3406031,
    7838005, 5548557, 6709241, 6533464, 5796124, 4656147,  594136, 4603424,
    6366809, 2432395, 2454455, 8215696, 1957272, 3369112,  185531, 7173032,
    5196991,  162844, 1616392, 3014001,  810149, 1652634, 4686184, 6581310,
    5341501, 3523897, 3866901,  269760, 2213111, 7404533, 1717735,  472078,
    7953734, 1723600, 6577327, 1910376, 6712985, 7276084, 8119771, 4546524,
    5441381, 6144432, 7959518, 6094090,  183443, 7403526, 1612842, 4834730,
    7826001, 3919660, 8332111, 7018208, 3937738, 1400424, 7534263, 1976782,
];

/// Forward NTT. Input canonical, output Mont-form.
pub fn ntt<P: Personality + FieldExt<P>>(p: &mut Poly<u32>) {
    for c in p.coeffs.iter_mut() {
        *c = reduce::<P>(*c);
    }
    // Layer `layer` has 2^layer blocks of 2·len coefficients and uses
    // zetas[blocks..2·blocks] in order. Deriving both from one counter lets
    // the compiler see the slice is in range and len is nonzero.
    for layer in 0..8 {
        let len: usize = 128 >> layer;
        let blocks: usize = 1 << layer;
        let zetas = layer_zetas(&ZETAS_MONT, blocks).iter().copied();
        butterfly_layer(&mut p.coeffs, len, zetas, |zeta, a, b| {
            let t = mul_mont::<P>(zeta, *b);
            *b = sub_mont::<P>(*a, t);
            *a = add_mont::<P>(*a, t);
        });
    }
}

/// Inverse NTT. Input Mont-form, output canonical.
///
/// The final pass multiplies by the canonical `N_INV` through
/// `mul_mont`, folding the `256^-1` scaling and the Mont→canonical
/// strip into one REDC: `wide::mul(N_INV_canon, c_mont) / R = N_INV · c`
/// in canonical form.
pub fn inv_ntt<P: Personality + FieldExt<P>>(p: &mut Poly<u32>) {
    // The forward layers in reverse, each walking its zetas backwards.
    // ZETAS_MONT[1..] are public constants in 1..q, so Q - z is their
    // negation without a constant-time subtraction.
    for layer in 0..8 {
        let len: usize = 1 << layer;
        let blocks: usize = 128 >> layer;
        let zetas = layer_zetas(&ZETAS_MONT, blocks)
            .iter()
            .rev()
            .map(|&z| Q - z);
        butterfly_layer(&mut p.coeffs, len, zetas, |zeta, a, b| {
            let (x, y) = (*a, *b);
            *a = add_mont::<P>(x, y);
            *b = mul_mont::<P>(zeta, sub_mont::<P>(x, y));
        });
    }
    for c in p.coeffs.iter_mut() {
        *c = mul_mont::<P>(N_INV, *c);
    }
}

/// Elementwise multiply of two NTT-domain (Mont-form) polynomials.
pub fn mul_ntt<P: Personality + FieldExt<P>>(a: &Poly<u32>, b: &Poly<u32>) -> Poly<u32> {
    let mut out = Poly::<u32>::zero();
    for i in 0..N {
        out.coeffs[i] = mul_mont::<P>(a.coeffs[i], b.coeffs[i]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    use const_num_traits::{Ct, Nct};

    /// Every layer either transform runs gets one zeta per block and its
    /// blocks tile all 256 coefficients, so `butterfly_layer` never stops
    /// early on them.
    #[test]
    fn layers_cover_every_coefficient() {
        // (len, blocks) for ML-DSA forward/inverse and ML-KEM forward/inverse.
        let layers = (0..8)
            .flat_map(|l| [(128usize >> l, 1usize << l), (1 << l, 128 >> l)])
            .chain((0..7).flat_map(|l| [(128usize >> l, 1usize << l), (2 << l, 64 >> l)]));
        for (len, blocks) in layers {
            assert_eq!(layer_zetas(&ZETAS_MONT, blocks).len(), blocks);
            assert_eq!(blocks * 2 * len, N);
            let mut coeffs = [0u32; 256];
            let zetas = core::iter::repeat_n(1, blocks);
            butterfly_layer(&mut coeffs, len, zetas, |_, a, b| {
                *a += 1;
                *b += 1;
            });
            assert!(coeffs.iter().all(|&c| c == 1), "len {len}");
        }
    }

    #[test]
    fn layer_zetas_out_of_range_is_empty() {
        assert!(layer_zetas(&ZETAS_MONT, 256).is_empty());
        assert!(layer_zetas(&ZETAS_MONT, usize::MAX).is_empty());
        assert!(layer_zetas(&ZETAS_MONT, usize::MAX / 2 + 1).is_empty());
    }

    /// `butterfly_layer` stops at the first block that does not fit rather
    /// than reading past the polynomial.
    #[test]
    fn butterfly_layer_stops_at_short_block() {
        let mut coeffs = [0u32; 256];
        butterfly_layer(&mut coeffs, 100, core::iter::repeat_n(1, 3), |_, a, b| {
            *a += 1;
            *b += 1;
        });
        assert!(coeffs[..200].iter().all(|&c| c == 1));
        assert!(coeffs[200..].iter().all(|&c| c == 0));
    }

    /// `inv_ntt` negates zetas as `Q - z`, which needs every zeta it reads
    /// to be in 1..q.
    #[test]
    fn zetas_mont_in_open_range() {
        assert!(ZETAS_MONT[1..].iter().all(|&z| z > 0 && z < Q));
    }

    #[test]
    fn bitrev8_known() {
        assert_eq!(bitrev8(0), 0);
        assert_eq!(bitrev8(1), 0b1000_0000);
        assert_eq!(bitrev8(2), 0b0100_0000);
        assert_eq!(bitrev8(0xFF), 0xFF);
        assert_eq!(bitrev8(0b1010_1010), 0b0101_0101);
    }

    #[test]
    fn n_inv_is_correct() {
        assert_eq!(basic::mul(N_INV, N as u32, Q), 1);
    }

    #[test]
    fn zeta_is_primitive_512th_root() {
        // zeta^256 = -1 (mod q), zeta^512 = 1 (mod q)
        assert_eq!(basic::exp(ZETA, 256, Q), Q - 1);
        assert_eq!(basic::exp(ZETA, 512, Q), 1);
    }

    #[test]
    fn zetas_known_values() {
        let z = compute_zetas();
        assert_eq!(z[0], 1);
        assert_eq!(z[1], basic::exp(ZETA, 128, Q));
        assert_eq!(z[1], 4808194);
    }

    #[test]
    fn zetas_const_matches_computed() {
        let computed = compute_zetas();
        assert_eq!(ZETAS, computed);
    }

    #[test]
    fn zetas_mont_matches_to_mont_zetas() {
        for (i, &z) in ZETAS.iter().enumerate() {
            assert_eq!(
                ZETAS_MONT[i],
                <Nct as FieldExt<Nct>>::reduce(z, Q, Q_N_PRIME, Q_R2_MOD_Q),
                "ZETAS_MONT[{i}] mismatch"
            );
        }
    }

    #[test]
    fn ntt_invntt_roundtrip() {
        let mut p = Poly::<u32>::zero();
        for i in 0..N {
            p.coeffs[i] = ((i as u32) * 1234567 + 89) % Q;
        }
        let orig = p;
        ntt::<Nct>(&mut p);
        inv_ntt::<Nct>(&mut p);
        assert_eq!(p, orig);
    }

    #[test]
    fn ntt_pointwise_matches_schoolbook() {
        let mut a = Poly::<u32>::zero();
        let mut b = Poly::<u32>::zero();
        a.coeffs[0] = 2;
        a.coeffs[1] = 3;
        a.coeffs[5] = 7;
        b.coeffs[0] = 5;
        b.coeffs[2] = 11;
        b.coeffs[10] = 13;
        let want = a.schoolbook_mul(&b, Q);

        let mut na = a;
        let mut nb = b;
        ntt::<Nct>(&mut na);
        ntt::<Nct>(&mut nb);
        let mut prod = mul_ntt::<Nct>(&na, &nb);
        inv_ntt::<Nct>(&mut prod);
        assert_eq!(prod, want);
    }

    #[test]
    fn ntt_nct_ct_identical_output() {
        let mut a_nct = Poly::<u32>::zero();
        let mut state: u64 = 0xabcd_0123_4567_89ef;
        for i in 0..N {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            a_nct.coeffs[i] = (state as u32) % Q;
        }
        let mut a_ct = a_nct;
        ntt::<Nct>(&mut a_nct);
        ntt::<Ct>(&mut a_ct);
        assert_eq!(a_nct, a_ct, "forward NTT Nct vs Ct mismatch");

        let mut b_nct = a_nct;
        let mut b_ct = a_ct;
        inv_ntt::<Nct>(&mut b_nct);
        inv_ntt::<Ct>(&mut b_ct);
        assert_eq!(b_nct, b_ct, "inverse NTT Nct vs Ct mismatch");
    }

    #[test]
    fn mul_ntt_nct_ct_identical_output() {
        let mut a = Poly::<u32>::zero();
        let mut b = Poly::<u32>::zero();
        let mut state: u64 = 0x1357_2468_9bdf_ace0;
        for i in 0..N {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            a.coeffs[i] = (state as u32) % Q;
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            b.coeffs[i] = (state as u32) % Q;
        }
        ntt::<Nct>(&mut a);
        ntt::<Nct>(&mut b);
        let nct_prod = mul_ntt::<Nct>(&a, &b);
        let ct_prod = mul_ntt::<Ct>(&a, &b);
        assert_eq!(nct_prod, ct_prod, "mul_ntt Nct vs Ct mismatch");
    }

    #[test]
    fn ntt_pointwise_matches_schoolbook_random_dense() {
        let mut a = Poly::<u32>::zero();
        let mut b = Poly::<u32>::zero();
        let mut state: u64 = 0x1234_5678_9abc_def0;
        for i in 0..N {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            a.coeffs[i] = (state as u32) % Q;
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            b.coeffs[i] = (state as u32) % Q;
        }
        let want = a.schoolbook_mul(&b, Q);
        let mut na = a;
        let mut nb = b;
        ntt::<Nct>(&mut na);
        ntt::<Nct>(&mut nb);
        let mut prod = mul_ntt::<Nct>(&na, &nb);
        inv_ntt::<Nct>(&mut prod);
        assert_eq!(prod, want);
    }
}
