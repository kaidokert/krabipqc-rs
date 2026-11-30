#![no_main]
#![no_std]

use core::hint::black_box;

use cortex_m_rt::entry;
use krabi_caliper::Unit;
use krabi_caliper::cortex_m::DwtMeasurementPlatform;
use krabi_caliper::protocol::rtt::print;
use krabi_caliper::report::Field;
use krabi_caliper::stack::{StackProbe, paint_cortex_m_runtime};
use krabi_caliper::suite::{PairedSuite, PairedSuiteConfig, PairedSuiteFields};
use krabipqc::ml_kem_512;
use stm32f4xx_hal::{pac, prelude::*, rcc::Config};

const TRIALS: usize = 4;
// Timing regression bound, not a statistical CT gate.  Decaps timing varies
// with public ct data (polynomial coefficients reach NTT and blinding
// arithmetic); across 8 ct seeds the spread spanned ~88 cycles with valid and
// invalid timings fully interleaved, confirming the variation is public-input
// noise.  128 catches gross regressions; a validity-correlated leak smaller
// than this bound would not be detected here.  The constant-time guarantee
// for this codebase comes from ctgrind and the assembly ladder gate in CI.
const MAX_POSITIVE_SPREAD: u64 = 128;
const STACK_SAFE_ZONE: usize = 512;
const SUITE: &str = "krabipqc-mlkem512-decaps";

#[derive(Clone)]
struct DecapsCase {
    dk: [u8; ml_kem_512::DK_BYTES],
    ct: [u8; ml_kem_512::CT_BYTES],
}

// (valid, rejection): same dk, valid ct vs single-bit-corrupted ct.
fn make_cases(d: &[u8; 32], z: &[u8; 32], m: &[u8; 32]) -> (DecapsCase, DecapsCase) {
    let (ek, dk) = ml_kem_512::keygen_from_seed(d, z).unwrap();
    let (expected, ct_valid) = ml_kem_512::encaps_from_seed(&ek, m).unwrap();
    let mut ct_invalid = ct_valid;
    ct_invalid[0] ^= 0x01;
    assert_eq!(ml_kem_512::decaps(&dk, &ct_valid).unwrap(), expected);
    assert_ne!(ml_kem_512::decaps(&dk, &ct_invalid).unwrap(), expected);
    (
        DecapsCase { dk, ct: ct_valid },
        DecapsCase { dk, ct: ct_invalid },
    )
}

// (valid_m1, valid_m2): same dk, two independently-encapsulated cts.
// Both are valid; any spread here comes from ct-data-dependent arithmetic
// (different re-encryption polynomial coefficients), not from the
// valid/rejection path switch.
fn make_cases_both_valid(
    d: &[u8; 32],
    z: &[u8; 32],
    m1: &[u8; 32],
    m2: &[u8; 32],
) -> (DecapsCase, DecapsCase) {
    let (ek, dk) = ml_kem_512::keygen_from_seed(d, z).unwrap();
    let (exp1, ct1) = ml_kem_512::encaps_from_seed(&ek, m1).unwrap();
    let (exp2, ct2) = ml_kem_512::encaps_from_seed(&ek, m2).unwrap();
    assert_eq!(ml_kem_512::decaps(&dk, &ct1).unwrap(), exp1);
    assert_eq!(ml_kem_512::decaps(&dk, &ct2).unwrap(), exp2);
    (DecapsCase { dk, ct: ct1 }, DecapsCase { dk, ct: ct2 })
}

fn copy_case(case: &DecapsCase) -> DecapsCase {
    case.clone()
}

#[inline(never)]
fn decaps_once(case: &DecapsCase) -> bool {
    let out = ml_kem_512::decaps(black_box(&case.dk), black_box(&case.ct)).unwrap_or([0; 32]);
    let _ = black_box(out);
    true
}

#[inline(never)]
fn early_exit_once(secret: &[u8; 64]) -> bool {
    let mut leading_zeroes = 0u8;
    for &byte in black_box(secret) {
        if black_box(byte) != 0 {
            break;
        }
        leading_zeroes = leading_zeroes.wrapping_add(1);
    }
    let _ = black_box(leading_zeroes);
    true
}

fn paint_stack() -> StackProbe<'static> {
    // SAFETY: cortex-m-rt owns the single runtime stack and this firmware does
    // not schedule another context on it while the probe is painted.
    unsafe { paint_cortex_m_runtime::<STACK_SAFE_ZONE>() }.unwrap()
}

fn stop() -> ! {
    loop {
        cortex_m::asm::nop();
    }
}

#[entry]
fn main() -> ! {
    let mut reporter = krabi_caliper::protocol::rtt::init_ct_compatible();

    let (case_a, case_b) = make_cases(&[0x11; 32], &[0x12; 32], &[0x13; 32]);
    // Control pair: same dk, two valid cts.  The spread here (~10 cycles) is
    // pure public-ct-data noise; the primary fixture's spread comes from the
    // same source, not from the valid/rejection path switch.
    let (case_c, case_d) =
        make_cases_both_valid(&[0x11; 32], &[0x12; 32], &[0x13; 32], &[0x23; 32]);

    let mut peripherals = cortex_m::Peripherals::take().unwrap();
    let device = pac::Peripherals::take().unwrap();
    // Derive hclk_hz from the HAL so the reported frequency matches configuration.
    let rcc = device.RCC.freeze(Config::hsi().sysclk(30.MHz()));
    let hclk_hz = rcc.clocks.hclk().raw() as u64;
    let mut platform =
        DwtMeasurementPlatform::enable(&mut peripherals.DCB, &mut peripherals.DWT, Some(hclk_hz))
            .unwrap();
    let stack_probe = paint_stack();

    let run_fields = [
        Field::token("parameter_set", "ml-kem-512"),
        Field::token("clock_profile", "hsi-pll-30mhz-0ws"),
        Field::u64("hclk_hz", hclk_hz),
        Field::u64("trials", TRIALS as u64),
        Field::u64("max_positive_spread", MAX_POSITIVE_SPREAD),
    ];
    let mut suite = PairedSuite::<_, _, TRIALS>::start(
        &mut platform,
        &mut reporter,
        PairedSuiteConfig {
            suite: SUITE,
            target: "cortex-m4f",
            board: Some("j-trace-stm32f407vg"),
            unit: Unit::CoreCycles,
            frequency_hz: Some(hclk_hz),
            warmup_blocks: 1,
            batches: 1,
            positive_max_spread: MAX_POSITIVE_SPREAD,
            positive_require_overlap: false,
            fields: PairedSuiteFields {
                run: &run_fields,
                fixture: &[],
                summary: &[],
            },
        },
    )
    .unwrap();

    // A=valid(dk, ct_valid), B=rejection(dk, ct_invalid).  Same dk in both.
    suite
        .positive_prepared("mlkem512_decaps", &case_a, &case_b, copy_case, decaps_once)
        .unwrap();
    // Control: valid-vs-valid spread confirms ct-data arithmetic is the source.
    suite
        .positive_prepared(
            "mlkem512_decaps_vv",
            &case_c,
            &case_d,
            copy_case,
            decaps_once,
        )
        .unwrap();

    const SLOW: [u8; 64] = [0; 64];
    const FAST: [u8; 64] = [1; 64];
    suite
        .negative("negative_early_exit", &SLOW, &FAST, early_exit_once)
        .unwrap();

    // SAFETY: the single-threaded firmware exclusively owns its runtime stack.
    let stack = unsafe { stack_probe.measure() };
    suite
        .stack_measurement(stack, &[Field::token("parameter_set", "ml-kem-512")])
        .unwrap();
    assert!(!stack.overflowed);
    suite.finish().unwrap();
    stop();
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    print(format_args!("PANIC: {info}\n"));
    stop();
}
