//! How many signed bytes fit one input under a node's default relay
//! policy (Bitcoin Knots: 1,650 bytes of witness an input): a leaf that
//! checks a key's signature and a Winternitz signature of `n` bytes.
use bitcoin::opcodes::all::*;
use bitcoin::script::Builder;
use bitcoin::{Amount, TxOut};
use lichen_btc::keys::{xonly, Seed};
use lichen_btc::regtest::Regtest;
use lichen_btc::sighash::sign_tapscript;
use lichen_btc::taptree::{Leaf, TapTree};
use lichen_btc::tx::{build_spend, Timelock};
use lichen_btc::witness::WitnessStack;
use lichen_wots::{WotsExt, WotsParams, WotsSecret};

#[test]
fn signed_bytes_an_input_under_standard_policy() {
    let rt = Regtest::start_standard().unwrap();
    let key = Seed::from_label("poster").keypair("leaf");
    let sink = TapTree::new(vec![Leaf::new("x", Builder::new().push_int(1).into_script(), Timelock::NONE)]).unwrap().script_pubkey();
    let mut most = 0;
    for n_bytes in 1u32..=8 {
        let sk = WotsSecret::from_entropy(WotsParams::for_bytes(n_bytes), [3u8; 32]);
        let msg: Vec<u8> = (0..n_bytes as u8).map(|i| i.wrapping_mul(59).wrapping_add(1)).collect();
        let mut b = Builder::new().wots_verify(&sk.public());
        for _ in 0..n_bytes {
            b = b.push_opcode(OP_2DROP);
        }
        let leaf = b.push_x_only_key(&xonly(&key)).push_opcode(OP_CHECKSIG).into_script();
        let tree = TapTree::new(vec![Leaf::new("w", leaf.clone(), Timelock::NONE)]).unwrap();
        let (op, prev) = rt.fund(&tree.script_pubkey(), Amount::from_sat(50_000)).unwrap();
        let mut tx = build_spend(op, &Timelock::NONE, vec![TxOut { value: Amount::from_sat(40_000), script_pubkey: sink.clone() }]);
        let sig = sign_tapscript(&key, &tx, 0, std::slice::from_ref(&prev), &leaf).unwrap();
        let mut w = WitnessStack::new();
        w.extend(sk.sign(&msg).unwrap().consumption_order());
        w.extend([sig.as_ref().to_vec()]);
        tx.input[0].witness = w.build(&leaf, &tree.control_block("w").unwrap());
        let res = rt.test_accept(&tx);
        println!("POLICY wots {n_bytes} bytes: leaf {} B, witness {} B: {res:?}", leaf.len(), tx.input[0].witness.size());
        if res.is_ok() {
            most = n_bytes;
        }
    }
    println!("POLICY wots: most signed bytes an input = {most}");
    assert!(most >= 1);
}
