//! A demonstration of a zero-knowledge proof, unrelated to media.
//!
//! It proves that somebody knows a number whose square is a public number. It is NOT a
//! proof about clips, hashes or Merkle trees, and no verification result uses it.

use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_snark::SNARK;
use ark_std::rand::{CryptoRng, RngCore};

/// Proves knowledge of `root`, where `root * root = square` in the BN254 scalar field.
pub struct FieldSquareCircuit<F: PrimeField> {
    pub root: Option<F>,
    pub square: Option<F>,
}

impl<F: PrimeField> ConstraintSynthesizer<F> for FieldSquareCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let root =
            cs.new_witness_variable(|| self.root.ok_or(SynthesisError::AssignmentMissing))?;
        let square =
            cs.new_input_variable(|| self.square.ok_or(SynthesisError::AssignmentMissing))?;

        cs.enforce_constraint(
            ark_relations::r1cs::LinearCombination::from(root),
            ark_relations::r1cs::LinearCombination::from(root),
            ark_relations::r1cs::LinearCombination::from(square),
        )?;

        Ok(())
    }
}

pub fn generate_zk_proof<R: RngCore + CryptoRng>(
    rng: &mut R,
    root: u128,
    square: u128,
) -> Result<(ProvingKey<Bn254>, Proof<Bn254>), SynthesisError> {
    let circuit = FieldSquareCircuit {
        root: Some(Fr::from(root)),
        square: Some(Fr::from(square)),
    };

    let (pk, _vk) = Groth16::<Bn254>::circuit_specific_setup(
        FieldSquareCircuit {
            root: None,
            square: None,
        },
        rng,
    )?;
    let proof = Groth16::<Bn254>::prove(&pk, circuit, rng)?;

    Ok((pk, proof))
}

pub fn verify_zk_proof(
    vk: &VerifyingKey<Bn254>,
    proof: &Proof<Bn254>,
    square: u128,
) -> Result<bool, SynthesisError> {
    let public_input = vec![Fr::from(square)];
    Groth16::<Bn254>::verify(vk, &public_input, proof)
}
