//! Soroban backend for UltraHonk verifier
//! Provides BN254 MSM and pairing operations using Soroban host functions.

use soroban_sdk::{
    crypto::bn254::{Bn254G1Affine, Bn254G2Affine, Fr as HostFr},
    Bytes, BytesN, Env, Vec as SorobanVec,
};

use ultrahonk_rust_verifier::{
    ec::{self, RHS_G2_BYTES, LHS_G2_BYTES},
    error::VerifierError,
    field::Fr,
    types::G1Point,
};

// Thread-local storage for the Soroban environment
// This is safe in Soroban since contracts are single-threaded
use core::cell::UnsafeCell;

struct EnvHolder {
    env: UnsafeCell<Option<Env>>,
}

unsafe impl Sync for EnvHolder {}

static ENV_HOLDER: EnvHolder = EnvHolder {
    env: UnsafeCell::new(None),
};

fn set_env(env: &Env) {
    unsafe {
        *ENV_HOLDER.env.get() = Some(env.clone());
    }
}

fn get_env() -> Env {
    unsafe {
        (*ENV_HOLDER.env.get()).clone().expect("Env not set")
    }
}

// ============================================================================
// Soroban Keccak hash function (static function pointer compatible)
// ============================================================================

fn soroban_keccak_hash(data: &[u8]) -> [u8; 32] {
    let env = get_env();
    let input = Bytes::from_slice(&env, data);
    let digest: BytesN<32> = env.crypto().keccak256(&input).into();
    digest.into()
}

// ============================================================================
// Soroban BN254 MSM function
// Works directly with G1Point bytes - no arkworks conversion needed
// ============================================================================

fn soroban_g1_msm(coms: &[G1Point], scalars: &[Fr]) -> Result<G1Point, VerifierError> {
    if coms.len() != scalars.len() {
        return Err(VerifierError::MsmLengthMismatch);
    }
    let env = get_env();
    let bn = env.crypto().bn254();

    // Soroban does not expose MSM, so use g1_mul plus g1_add in a loop.
    let mut acc: Option<Bn254G1Affine> = None;
    for (pt, scalar) in coms.iter().zip(scalars.iter()) {
        // Convert G1Point bytes directly to Soroban type
        let host_pt = Bn254G1Affine::from_bytes(BytesN::from_array(&env, &pt.bytes));
        let host_scalar = HostFr::from_bytes(BytesN::from_array(&env, &scalar.to_bytes()));
        let term = bn.g1_mul(&host_pt, &host_scalar);
        acc = Some(match acc {
            Some(current) => bn.g1_add(&current, &term),
            None => term,
        });
    }
    match acc {
        Some(result) => {
            // Convert result back to G1Point bytes
            let mut bytes = [0u8; 64];
            result.to_bytes().copy_into_slice(&mut bytes);
            Ok(G1Point::from_bytes(bytes))
        }
        None => Ok(G1Point::zero()),
    }
}

// ============================================================================
// Soroban pairing check function
// Works directly with G1Point bytes and hardcoded G2 bytes
// ============================================================================

fn soroban_pairing_check(p0: &G1Point, p1: &G1Point) -> bool {
    let env = get_env();

    // Convert G1 points directly from bytes
    let g1_p0 = Bn254G1Affine::from_bytes(BytesN::from_array(&env, &p0.bytes));
    let g1_p1 = Bn254G1Affine::from_bytes(BytesN::from_array(&env, &p1.bytes));

    // Use hardcoded G2 point bytes
    let g2_rhs = Bn254G2Affine::from_bytes(BytesN::from_array(&env, &RHS_G2_BYTES));
    let g2_lhs = Bn254G2Affine::from_bytes(BytesN::from_array(&env, &LHS_G2_BYTES));

    let mut g1_points = SorobanVec::new(&env);
    g1_points.push_back(g1_p0);
    g1_points.push_back(g1_p1);

    let mut g2_points = SorobanVec::new(&env);
    g2_points.push_back(g2_rhs);
    g2_points.push_back(g2_lhs);

    env.crypto().bn254().pairing_check(g1_points, g2_points)
}

// ============================================================================
// Public initialization function
// ============================================================================

/// Initialize the Soroban backends for hash and EC operations
/// Must be called at the start of each contract invocation
pub fn init_soroban_backends(env: &Env) {
    set_env(env);

    // Set the hash backend (function pointer, no allocation)
    ultrahonk_rust_verifier::hash::set_soroban_hash_backend(soroban_keccak_hash);

    // Set the EC backend (function pointers, no allocation)
    ec::set_soroban_backend(soroban_g1_msm, soroban_pairing_check);
}
