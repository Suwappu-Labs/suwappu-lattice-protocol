//! Scratch host: execute the ML-DSA-65 guest on a real witness, print the
//! cycle count and program vkey, and (with `prove`) attempt a Groth16 proof.
//! Usage: ltp-sp1-host <guest.elf> <witness.bin> [prove]
use sp1_sdk::{Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};

fn parse_vectors(d: &[u8]) -> Vec<Vec<u8>> {
    let (mut v, mut o) = (Vec::new(), 0);
    while o + 4 <= d.len() {
        let n = u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) as usize;
        o += 4;
        v.push(d[o..o + n].to_vec());
        o += n;
    }
    v
}

#[tokio::main]
async fn main() {
    sp1_sdk::utils::setup_logger();
    let a: Vec<String> = std::env::args().collect();
    let elf: &'static [u8] = Box::leak(std::fs::read(&a[1]).unwrap().into_boxed_slice());
    let w = parse_vectors(&std::fs::read(&a[2]).unwrap());
    assert_eq!(w.len(), 3);
    let mut stdin = SP1Stdin::new();
    for x in &w {
        stdin.write_vec(x.clone());
    }
    let client = ProverClient::builder().cpu().build().await;

    let (pv, report) = client.execute(Elf::Static(elf), stdin.clone()).await.expect("execute failed");
    println!("CYCLES {}", report.total_instruction_count());
    println!("REPORT_GAS {:?}", report.gas());
    println!("PUBLIC_VALUES 0x{}", hex::encode(pv.as_slice()));

    let pk = client.setup(Elf::Static(elf)).await.expect("setup failed");
    println!("VKEY {}", pk.verifying_key().bytes32());

    if a.get(3).map(|s| s == "prove").unwrap_or(false) {
        let proof = client.prove(&pk, stdin).groth16().await.expect("groth16 proving failed");
        println!("PROOF 0x{}", hex::encode(proof.bytes()));
        println!("PROOF_PUBLIC_VALUES 0x{}", hex::encode(proof.public_values.as_slice()));
        client.verify(&proof, pk.verifying_key(), None).expect("local verify failed");
        proof.save(format!("{}.groth16.bin", a[2])).unwrap();
        println!("SAVED");
    }
}
