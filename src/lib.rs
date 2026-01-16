#![no_std]

use soroban_sdk::{contract, contracterror, contractimpl, symbol_short, Bytes, Env, Symbol};
use ultrahonk_rust_verifier::{utils::load_vk_from_bytes, UltraHonkVerifier, PROOF_BYTES};

mod backend;
use backend::init_soroban_backends;

/// Contract
#[contract]
pub struct UltraHonkVerifierContract;

#[contracterror]
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    VkParseError = 1,
    ProofParseError = 2,
    VerificationFailed = 3,
    VkNotSet = 4,
}

#[contractimpl]
impl UltraHonkVerifierContract {
    fn key_vk() -> Symbol {
        symbol_short!("vk")
    }

    /// Initialize the on-chain VK once at deploy time.
    pub fn __constructor(env: Env, vk_bytes: Bytes) -> Result<(), Error> {
        env.storage().instance().set(&Self::key_vk(), &vk_bytes);
        Ok(())
    }

    /// Verify an UltraHonk proof using the stored VK.
    pub fn verify_proof(env: Env, public_inputs: Bytes, proof_bytes: Bytes) -> Result<(), Error> {
        // Initialize backends with function pointers (no allocation)
        init_soroban_backends(&env);

        // Validate proof length
        if proof_bytes.len() as usize != PROOF_BYTES {
            return Err(Error::ProofParseError);
        }

        // Load VK from storage
        let vk_bytes: Bytes = env
            .storage()
            .instance()
            .get(&Self::key_vk())
            .ok_or(Error::VkNotSet)?;

        // Convert to slices without heap allocation
        // Use fixed-size buffers on the stack
        let mut vk_buf = [0u8; 2048]; // VK is typically ~1760 bytes
        let vk_len = vk_bytes.len() as usize;
        if vk_len > vk_buf.len() {
            return Err(Error::VkParseError);
        }
        vk_bytes.copy_into_slice(&mut vk_buf[..vk_len]);

        let mut proof_buf = [0u8; PROOF_BYTES];
        proof_bytes.copy_into_slice(&mut proof_buf);

        // Parse VK
        let vk = load_vk_from_bytes(&vk_buf[..vk_len]).ok_or(Error::VkParseError)?;

        // Create verifier
        let verifier = UltraHonkVerifier::new_with_vk(vk);

        // Public inputs
        let pub_inputs_len = public_inputs.len() as usize;
        let mut pub_inputs_buf = [0u8; 1024]; // Usually small
        if pub_inputs_len > pub_inputs_buf.len() {
            return Err(Error::ProofParseError);
        }
        public_inputs.copy_into_slice(&mut pub_inputs_buf[..pub_inputs_len]);

        // Verify
        verifier
            .verify(&proof_buf, &pub_inputs_buf[..pub_inputs_len])
            .map_err(|_| Error::VerificationFailed)?;

        Ok(())
    }
}
