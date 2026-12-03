//! The membership AIR: one width-16 Poseidon2 permutation per row, a
//! direction bit, and row flags.
//!
//! The flags are trace columns pinned by first-row and transition
//! constraints, so the prover has no choice in them:
//!
//! ```text
//! row         0   1   2 … 20   21   22 … 127
//! f_null      1   0   0    0    0    0
//! f_id        0   1   0    0    0    0      next.f_id = f_null
//! k          21  20  19    1    0   −1 …     next.k = k − 1
//! z           0   0   0    0    1    0      z = [k = 0] (with inv)
//! a           1   1   1    1    1    0      next.a = a − z
//! link = a − z − f_null: rows 1 … 20
//! ```
//!
//! (Periodic columns would say the same more simply, but Plonky3 then
//! measures each constraint's degree by walking its whole expression tree,
//! and the Poseidon2 expressions are deep: 16 ms natively per verification
//! instead of 0.6 ms, and far more in WASM.)
//!
//! The permutation's constraints (`eval_perm` and the round helpers) are
//! Plonky3's (`p3-poseidon2-air` 0.9.0-rc.2, MIT or Apache-2.0), copied
//! because the crate keeps them private; specialised to S-box degree 3 with
//! no extra registers, as KoalaBear's Poseidon2 uses.

use alloc::vec::Vec;
use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_poseidon2::{ExternalLayerConstants, GenericPoseidon2LinearLayers};
use p3_poseidon2_air::{num_cols, FullRound, PartialRound, Poseidon2Cols, RoundConstants};

use crate::hash::{TAG_IDENTITY, TAG_NULLIFIER};
use crate::DEPTH;

pub type F = KoalaBear;
type LL = GenericPoseidon2LinearLayersKoalaBear;
pub const HALF_FULL: usize = 4;
pub const PARTIAL: usize = 20;
pub type Cols<T> = Poseidon2Cols<T, 16, 3, 0, HALF_FULL, PARTIAL>;
pub type Constants = RoundConstants<F, 16, HALF_FULL, PARTIAL>;

/// Columns of the permutation, then the direction bit and the flags.
pub const PERM_COLS: usize = num_cols::<16, 3, 0, HALF_FULL, PARTIAL>();
pub const BIT: usize = PERM_COLS;
pub const F_NULL: usize = PERM_COLS + 1;
pub const F_ID: usize = PERM_COLS + 2;
pub const K: usize = PERM_COLS + 3;
pub const Z: usize = PERM_COLS + 4;
pub const INV: usize = PERM_COLS + 5;
pub const A: usize = PERM_COLS + 6;
pub const WIDTH: usize = PERM_COLS + 7;
/// Rows: 2 + DEPTH used, the rest padding.
pub const ROWS: usize = 128;
/// Public values: root 8, scope 7, nullifier 8, signal 9.
pub const PUBLIC: usize = 32;
const P_ROOT: usize = 0;
const P_SCOPE: usize = 8;
const P_NULLIFIER: usize = 15;

/// The standard KoalaBear width-16 constants, as the native hash uses.
pub fn constants() -> Constants {
    let external = ExternalLayerConstants::new(
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.to_vec(),
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.to_vec(),
    );
    RoundConstants::try_from_layers(&external, &KOALABEAR_POSEIDON2_RC_16_INTERNAL)
        .expect("KoalaBear width-16 shape")
}

pub struct MembershipAir {
    constants: Constants,
}

impl Default for MembershipAir {
    fn default() -> Self {
        Self::new()
    }
}

impl MembershipAir {
    pub fn new() -> Self {
        MembershipAir {
            constants: constants(),
        }
    }

    pub fn round_constants(&self) -> &Constants {
        &self.constants
    }
}

impl BaseAir<F> for MembershipAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for MembershipAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let cols: &Cols<AB::Var> = local[..PERM_COLS].borrow();
        eval_perm(&self.constants, builder, cols);

        let input: Vec<AB::Expr> = cols.inputs.iter().map(|&x| x.into()).collect();
        let out: Vec<AB::Expr> = cols.ending_full_rounds[HALF_FULL - 1].post[..8]
            .iter()
            .map(|&x| x.into())
            .collect();
        let next_in: Vec<AB::Expr> = next[..16].iter().map(|&x| x.into()).collect();
        let bit: AB::Expr = local[BIT].into();
        let next_bit: AB::Expr = next[BIT].into();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let c = |i: usize| -> AB::Expr { local[i].into() };
        let n = |i: usize| -> AB::Expr { next[i].into() };

        // The flags (see the module comment).
        builder.when_first_row().assert_one(c(F_NULL));
        builder.when_first_row().assert_zero(c(F_ID));
        builder
            .when_first_row()
            .assert_eq(c(K), AB::Expr::from_u32(DEPTH as u32 + 1));
        builder.when_first_row().assert_one(c(A));
        builder.when_transition().assert_zero(n(F_NULL));
        builder.when_transition().assert_eq(n(F_ID), c(F_NULL));
        builder
            .when_transition()
            .assert_eq(n(K), c(K) - AB::Expr::ONE);
        builder.when_transition().assert_eq(n(A), c(A) - c(Z));
        builder.assert_zero(c(K) * c(Z));
        builder.assert_eq(c(K) * c(INV), AB::Expr::ONE - c(Z));
        let (is_null, is_id, is_root) = (c(F_NULL), c(F_ID), c(Z));
        let link = c(A) - c(Z) - c(F_NULL);

        builder.assert_bool(bit);
        // Row 0: P(secret ‖ 1 ‖ scope) = nullifier; row 1 has the same secret.
        builder
            .assert_zero(is_null.clone() * (input[8].clone() - AB::Expr::from_u32(TAG_NULLIFIER)));
        for j in 0..7 {
            builder.assert_zero(
                is_null.clone() * (input[9 + j].clone() - public[P_SCOPE + j].clone()),
            );
        }
        for j in 0..8 {
            builder
                .assert_zero(is_null.clone() * (out[j].clone() - public[P_NULLIFIER + j].clone()));
            builder.assert_zero(is_null.clone() * (next_in[j].clone() - input[j].clone()));
        }
        // Row 1: P(secret ‖ 2 ‖ 0⁷) = the identity commitment.
        builder.assert_zero(is_id.clone() * (input[8].clone() - AB::Expr::from_u32(TAG_IDENTITY)));
        for j in 0..7 {
            builder.assert_zero(is_id.clone() * input[9 + j].clone());
        }
        // Rows 1..=20: the next input is (out ‖ sibling), or (sibling ‖ out)
        // when the next row's bit is 1.
        for j in 0..8 {
            builder.assert_zero(
                link.clone()
                    * (AB::Expr::ONE - next_bit.clone())
                    * (next_in[j].clone() - out[j].clone()),
            );
            builder.assert_zero(
                link.clone() * next_bit.clone() * (next_in[8 + j].clone() - out[j].clone()),
            );
        }
        // Row 21: the root.
        for j in 0..8 {
            builder.assert_zero(is_root.clone() * (out[j].clone() - public[P_ROOT + j].clone()));
        }
    }
}

fn eval_perm<AB: AirBuilder<F = F>>(c: &Constants, builder: &mut AB, local: &Cols<AB::Var>) {
    let mut state: [AB::Expr; 16] = local.inputs.map(|x| x.into());
    LL::external_linear_layer(&mut state);
    for round in 0..HALF_FULL {
        full_round(
            &mut state,
            &local.beginning_full_rounds[round],
            &c.beginning_full_round_constants()[round],
            builder,
        );
    }
    for round in 0..PARTIAL {
        partial_round(
            &mut state,
            &local.partial_rounds[round],
            &c.partial_round_constants()[round],
            builder,
        );
    }
    for round in 0..HALF_FULL {
        full_round(
            &mut state,
            &local.ending_full_rounds[round],
            &c.ending_full_round_constants()[round],
            builder,
        );
    }
}

fn full_round<AB: AirBuilder<F = F>>(
    state: &mut [AB::Expr; 16],
    round: &FullRound<AB::Var, 16, 3, 0>,
    rc: &[F; 16],
    builder: &mut AB,
) {
    for (s, r) in state.iter_mut().zip(rc.iter()) {
        *s += r.dup();
        *s = s.cube();
    }
    LL::external_linear_layer(state);
    for (s, post) in state.iter_mut().zip(round.post) {
        builder.assert_eq(s.clone(), post);
        *s = post.into();
    }
}

fn partial_round<AB: AirBuilder<F = F>>(
    state: &mut [AB::Expr; 16],
    round: &PartialRound<AB::Var, 3, 0>,
    rc: &F,
    builder: &mut AB,
) {
    state[0] += rc.dup();
    state[0] = state[0].cube();
    builder.assert_eq(state[0].dup(), round.post_sbox);
    state[0] = round.post_sbox.into();
    LL::internal_linear_layer(state);
}
