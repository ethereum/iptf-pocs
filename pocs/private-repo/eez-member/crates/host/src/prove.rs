//! Proving the leg, rule and batch statements. Every proof first runs its statement natively;
//! a receipt's journal must then equal the native output byte for byte.
use crate::{
    adapters::{
        ProvenRule,
        Unverified,
    },
    error::{
        Error,
        Result,
    },
    legs,
    zone::Zone,
};
use risc0_zkvm::{
    Digest,
    ExecutorEnv,
    ProverOpts,
    Receipt,
    ReceiptClaim,
    compute_image_id,
    default_executor,
    default_prover,
    sha::Digestible,
};
use std::borrow::Cow;
use zone_core::{
    Hash,
    model::{
        config::BatchConfig,
        leg::LegData,
    },
    statement::{
        batch::{
            BatchWitness,
            hints::Replay,
        },
        binding,
        leg::{
            self,
            witness::LegWitness,
        },
    },
};
use zone_rule::Vkey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Statements run natively; seals are RISC Zero mock seals for the mock verifier.
    Native,
    /// RISC Zero receipts: fake under `RISC0_DEV_MODE`, real otherwise.
    Prove,
}

pub fn image(id: [u32; 8]) -> Hash {
    Digest::from(id).into()
}

/// An external rule's program (SPEC 5.2): its ELF, and its vkey, which is the ELF's image ID.
/// A rule fixes nothing of a zone, so one program serves every zone.
#[derive(Clone)]
pub struct RuleProgram {
    vkey: Vkey,
    elf: Cow<'static, [u8]>,
}

impl RuleProgram {
    pub fn new(elf: impl Into<Cow<'static, [u8]>>) -> Result<Self> {
        let elf = elf.into();
        let id = compute_image_id(&elf).map_err(Error::Prover)?;
        Ok(Self {
            vkey: Vkey(id.into()),
            elf,
        })
    }

    pub fn vkey(&self) -> Vkey {
        self.vkey
    }
}

/// A rule's proof over one leg's input: its receipt when proving; without one, the claim
/// that a native execution of the rule's ELF accepted the input.
#[derive(Clone)]
pub struct RuleProof {
    pub(crate) vkey: Vkey,
    pub(crate) input: Vec<u8>,
    pub(crate) receipt: Option<Receipt>,
}

/// A proved leg: its data and, when proving, its succinct receipt.
#[derive(Clone)]
pub struct LegProof {
    pub data: LegData,
    pub bytes: Vec<u8>,
    pub receipt: Option<Receipt>,
}

/// A match and the proofs of its legs.
#[derive(Clone)]
pub struct Match {
    pub legs: [LegProof; 2],
}

impl Match {
    /// The leg data of both legs, as a batch includes them.
    pub fn leg_bytes(&self) -> [Vec<u8>; 2] {
        [self.legs[0].bytes.clone(), self.legs[1].bytes.clone()]
    }
}

/// The prover of one zone's statements.
pub struct Prover {
    pub mode: Mode,
    pub zone: Zone,
}

/// `selector ‖ claim digest`, the seal RISC Zero's mock verifier accepts.
fn mock_seal(image: Hash, journal: &[u8]) -> Vec<u8> {
    let claim = ReceiptClaim::ok(Digest::from(image), journal.to_vec()).digest();
    [&[0xff; 4][..], claim.as_bytes()].concat()
}

impl Prover {
    /// When proving, each leg of `m` carries a receipt of this zone's leg program whose
    /// journal is the leg's data.
    pub fn check_match(&self, m: &Match) -> Result<()> {
        if self.mode == Mode::Native {
            return Ok(());
        }
        let leg = Digest::from(self.zone.program.leg_id);
        for l in &m.legs {
            let receipt = l.receipt.as_ref().ok_or(Error::BadLegReceipt)?;
            if receipt.verify(leg).is_err() || receipt.journal.bytes != l.bytes {
                return Err(Error::BadLegReceipt);
            }
        }
        Ok(())
    }

    /// The proof of `rule` over the input of leg `w`, given the rule's private inputs. In
    /// native mode the rule's ELF is executed, not proved.
    pub fn prove_rule(
        &self,
        rule: &RuleProgram,
        w: &LegWitness,
        private: &[u8],
    ) -> Result<RuleProof> {
        let input = legs::rule_input(&self.zone.cfg.leg, w)?;
        let env = ExecutorEnv::builder()
            .write_slice(&input)
            .write_slice(private)
            .build()
            .map_err(Error::Prover)?;
        let (journal, receipt) = match self.mode {
            Mode::Native => {
                let session = default_executor()
                    .execute(env, &rule.elf)
                    .map_err(Error::RuleFails)?;
                (session.journal.bytes, None)
            }
            Mode::Prove => {
                let info = default_prover()
                    .prove_with_opts(env, &rule.elf, &ProverOpts::succinct())
                    .map_err(Error::RuleFails)?;
                let receipt = log_stats("rule", info);
                (receipt.journal.bytes.clone(), Some(receipt))
            }
        };
        if journal != input {
            return Err(Error::JournalMismatch("rule"));
        }
        Ok(RuleProof {
            vkey: rule.vkey,
            input,
            receipt,
        })
    }

    /// Proves a leg. `rule` is the proof of the external rule the leg names, if any.
    pub fn prove_leg(
        &self,
        w: &LegWitness,
        rule: Option<&RuleProof>,
    ) -> Result<LegProof> {
        let data = leg::leg(&self.zone.cfg.leg, w, &mut ProvenRule(rule))?;
        let bytes = data.journal(w.partner.as_ref());
        let program = self.zone.program;
        let receipt = match self.mode {
            Mode::Native => None,
            Mode::Prove => {
                let mut env = ExecutorEnv::builder();
                env.write_slice(&borsh::to_vec(w).map_err(Error::Encode)?);
                if let Some(r) = rule.and_then(|r| r.receipt.clone()) {
                    env.add_assumption(r);
                }
                let env = env.build().map_err(Error::Prover)?;
                let info = default_prover()
                    .prove_with_opts(env, program.leg_elf, &ProverOpts::succinct())
                    .map_err(Error::Prover)?;
                let receipt = log_stats("leg", info);
                if receipt.journal.bytes != bytes {
                    return Err(Error::JournalMismatch("leg"));
                }
                // The claim is `ok(leg image, journal)` with no assumptions left, so the receipt
                // names no rule image (4.8).
                if let Some(r) = rule {
                    receipt
                        .verify(program.leg_id)
                        .map_err(|e| Error::Prover(e.into()))?;
                    if receipt.journal.bytes.windows(32).any(|w| w == r.vkey.0) {
                        return Err(Error::RuleImageInJournal);
                    }
                    eprintln!(
                        "  leg receipt verifies as ok(LEG_ID, journal) with no assumptions; rule image absent"
                    );
                }
                Some(receipt)
            }
        };
        Ok(LegProof {
            data,
            bytes,
            receipt,
        })
    }

    /// Proves both legs of a match whose legs name no external rule.
    pub fn prove_match(&self, witnesses: [LegWitness; 2]) -> Result<Match> {
        self.prove_match_under(witnesses, [None, None])
    }

    /// Proves both legs of a match, each with the proof of the external rule it names.
    pub fn prove_match_under(
        &self,
        witnesses: [LegWitness; 2],
        rules: [Option<&RuleProof>; 2],
    ) -> Result<Match> {
        let [leg0, leg1] = [0, 1].map(|i| self.prove_leg(&witnesses[i], rules[i]));
        Ok(Match {
            legs: [leg0?, leg1?],
        })
    }

    /// The seal of a leg for an inbox append: a Groth16 seal, or a mock seal.
    pub fn leg_seal(&self, proof: &LegProof) -> Result<Vec<u8>> {
        match &proof.receipt {
            None => Ok(mock_seal(self.zone.program.leg_key(), &proof.bytes)),
            Some(receipt) => {
                let groth16 = default_prover()
                    .compress(&ProverOpts::groth16(), receipt)
                    .map_err(Error::Prover)?;
                risc0_ethereum_contracts::encode_seal(&groth16).map_err(Error::Prover)
            }
        }
    }

    /// Proves a batch. Runs the transition over the tape natively first and checks that it
    /// reaches the public inputs hash the host computed. `legs` are the receipts of the
    /// included matches' legs. Returns the seal.
    pub fn prove_batch(
        &self,
        w: &BatchWitness,
        expected: &Hash,
        legs: &[Receipt],
    ) -> Result<Vec<u8>> {
        let pih = replay(&self.zone.cfg, w)?;
        if &pih != expected {
            return Err(Error::PublicInputsMismatch);
        }
        match self.mode {
            Mode::Native => Ok(mock_seal(self.zone.program.batch_key(), &pih)),
            Mode::Prove => {
                let mut env = ExecutorEnv::builder();
                env.write_slice(&borsh::to_vec(w).map_err(Error::Encode)?);
                for r in legs {
                    env.add_assumption(r.clone());
                }
                let env = env.build().map_err(Error::Prover)?;
                let info = default_prover()
                    .prove_with_opts(
                        env,
                        self.zone.program.batch_elf,
                        &ProverOpts::groth16(),
                    )
                    .map_err(Error::Prover)?;
                let receipt = log_stats("batch", info);
                if receipt.journal.bytes != pih {
                    return Err(Error::JournalMismatch("batch"));
                }
                risc0_ethereum_contracts::encode_seal(&receipt).map_err(Error::Prover)
            }
        }
    }
}

fn log_stats(what: &str, info: risc0_zkvm::ProveInfo) -> Receipt {
    let s = &info.stats;
    eprintln!(
        "  {what}: {} user cycles, {} total, {} segments",
        s.user_cycles, s.total_cycles, s.segments
    );
    info.receipt
}

/// What the batch guest computes, run natively over the witness and its tape.
pub fn replay(cfg: &BatchConfig, w: &BatchWitness) -> Result<Hash> {
    let zh = cfg.leg.zh;
    let mut st = Replay::open(
        &zh,
        &w.pre_root,
        w.nf_root,
        w.history.clone(),
        w.cm.clone(),
        w.registry_root,
        w.tape.clone().into_iter(),
    )
    .ok_or(Error::PreRootMismatch)?;
    let (pih, _) =
        binding::statement(cfg, &mut st, w.rollup_id, &w.input, &mut Unverified)?;
    Ok(pih)
}
