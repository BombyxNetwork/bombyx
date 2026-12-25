use bombyx_crypto::{Address, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature, SpendPolicy};
use bombyx_primitives::{Amount, Hash32, Hash48, U256, domain, merkle_root, tagged_hash, tagged_hash32};
use bombyx_tx::{
    AccountMeta, BondLock, CallBody, ChainId, Deposit, Lock, OrderAction, OutPoint, Transaction, TxIn, TxOut, Witness,
    sighash,
};

use crate::{Header, HEADER_V3, tx_root};

fn h48(b: u8) -> Hash48 {
    Hash48([b; 48])
}
fn amt(a: u64) -> Amount {
    Amount::from_atoms(a).unwrap()
}
fn h32(b: u8) -> Hash32 {
    Hash32([b; 32])
}
fn pay(v: u64, b: u8) -> TxOut {
    TxOut::pay(amt(v), Address(h32(b)))
}
fn op(b: u8, index: u16) -> OutPoint {
    OutPoint { txid: h48(b), index }
}
fn policy() -> SpendPolicy {
    SpendPolicy::MlDsa65(PublicKey::from_bytes(&[0x77; PUBLIC_KEY_LEN]).unwrap())
}
fn ins(prevs: &[OutPoint]) -> Vec<TxIn> {
    let w = Witness::single(policy(), Signature::from_bytes(&[0x88; SIGNATURE_LEN]).unwrap());
    prevs.iter().map(|p| TxIn { prev: *p, witness: w.clone() }).collect()
}

const DOMAINS: [(&[u8], &str); 40] = [
    (domain::TX_ID, "3dbdd6e3ff6aedbf4c55c6f7e6c5c2b39b2bebe53f8d6bbf0bd1dd7f76eba209cfda1049ed90242f99e1a87e3ceda44e"),
    (domain::SIGHASH, "040288d91de1b52869aee9cf85783d8d598595e092f80daf6b32487c19520c945b5e65aa808929081b7e68b3d69a91b9"),
    (domain::BLOCK_ID, "fbc52328006d146c9ea3d28c654b412b2e4070f0f2853635ea2e82a311246cba287d79c13dc456570933c7eaa40ca63e"),
    (domain::MERKLE_LEAF, "7c3cf48af179a38b37b896332f126afbf0ee9150d70bac63f88e02f8de1f62d307652924ded26100affd23268727b84d"),
    (domain::MERKLE_NODE, "ed9a1abae203d557a0d755ee4d13c54ebcc69d85aad60300dc39f0fc3385f2cf6547b0fb742673a58fd85ef141f090e5"),
    (domain::MERKLE_EMPTY, "9f648755d162b1aac10d57a1c395d46467703f2cab9905dbceeaf656e85bd97a4a12271b5c90c28acbd8a9733519366d"),
    (domain::POUW_CHALLENGE, "5c3f6076eea83cc233c99312ab307a0316b8b4f54353f43ea619fc53d40d65ec08860ea043d6eef8a849cf71eae2fdba"),
    (domain::CERTIFICATE, "7bd1f1e4a3f6cf43da2a519aa250cf94d27cf295751b6daad685642ce70ddcb17c7d4f8da9279e78cc624bdac2e495ca"),
    (domain::DEV_WORK, "670155471fafbd1da56f93bcb35de31c164473f199e73ffaf71d2acdd4b28067f72edd266fa0ac319f063aeb268a32a7"),
    (domain::CHAIN_ID, "2ef87e8164187349b68498db50bc81737f763911c6fd327c3a2665e9386cb3a020edf3234d3e82d0a049f253bc57de9f"),
    (domain::WTX_ID, "d4c30ffff2f5d9172ef92a1ebede82c35a85c4315fd4e70e465eabca8c86187e9e76e8ceb7113417c95eba8d3a5c4364"),
    (domain::ORDER_ID, "7984bb86b2ebb71eb585587eb7a63117556a6c3a663c6df0c72c2933f5e8bcc6bf90b9cb34de3dce6e50a04c617fcfeb"),
    (domain::ORDER_MSG, "e34c81c306030746db271a7dee2be4932652a0c605c39f3858b632c377ec64f6c5786aeca1f94caade29e023b69723c8"),
    (domain::RECEIPT, "0cf444a5a54391aa7d817add29b65a3c156d44bcd6dde9bde698d89fe7c31fa942465e2554e8dbe9dfd8e0af82aba9a0"),
    (domain::POUW_STATEMENT, "1bb8f55c620b1429487cb3beb3733b7e89179c7a26f9d02d144035bafa9040ed30eda59b915f133178f7851c8a8de242"),
    (domain::P2P_KDF, "af9cd87424392f53167bb20cf3a33855cc50c6876f4b44ebc3b15be4a1d8ca42d1b325ae2554de354761066b75b573c5"),
    (domain::P2P_TRANSCRIPT, "f7258b0c0f29358102c31232d1756ddf693e79b4729c0fc857760e694379d71c8d5cfbafe1e3d1ddb656b5b5e779954b"),
    (domain::SVC_AUTH, "9620077b99142e093dccf05e2e760aa28f0715fd23c3184a28ecd406f94f29bf8e81417533e5e92d87f02a6a197ae5b8"),
    (domain::MODEL_MANIFEST, "19229db5e68bbc163d2637a2dcc37e65303da6bec32c1cf43d81bb41a3af7e31122836a43b160be561ede8fecc6d32dd"),
    (domain::BATCH_INPUT, "2869ae4299c3da5785df216bb085f81714dc241ba0c09be27557341f8c05e683a68722d4216d710e68a31df335c6a0af"),
    (domain::BATCH_RESULT, "f5afaaba9b3ceba3a1682d1aa09d89d130967a40973be5066c8e93f2ac08d13da4224153ffc8e89ae338f57ea0ceb7e9"),
    (domain::GATEWAY_BODY, "efd143e836de42a874d948888d11cdbf42ad6cfcbb51f3fc9f7cbe4b968290e2532ce3b37503efe1a8a19ade780439af"),
    (domain::GATEWAY_REQUEST, "f37dc9fedd8462a1ffa110790d63e66e4992f709e4398cedd553a92e93f16bc254fef92c79d5ce78a47729963b2e4570"),
    (domain::WALLET_KEY, "f947448c545ba09398d1ed35123e003388fd9f604276d3ffb9f827fc9d191e794127c8e3aa62be47cfe154c8618fbe2e"),
    (domain::MULTISIG_COMMIT, "9fef9d6d92091e2dda7aa1410b21a4e14ccae982cce1a42dbc20590d24c866be8afaae3ea7b5a31a2e22a64d1b48fa7a"),
    (domain::CONTRACT_SIG, "ac3322e05df2ec2b0661a2380a11e41882af49be63f743523abb881a44336609a24d9413221cbd6832a795b6a94af82a"),
    (domain::CONTRACT_HASH, "f2f174e1b6a3043cd50da6aed0a5f91d9a8b4de3c7712c991cd859810c4ee2e4615c68855378ad7f58afeaad7c5f2c64"),
    (domain::STATE_ACCOUNT, "d0bb6488c128565575ee427805bcd383975cdb93fcf27a259291bf6bfeedc7beee2a5c88e088d2b035ff7a8b2db67a62"),
    (domain::STATE_LEAF, "8ca6fb075b2a418ae3ce58b27c48bf6fbfffc9e42f90385388418fca416ec4eddc6694047677de2313a366caec3fdddc"),
    (domain::STATE_NODE, "daa1f9d26a1b9c0a3991556e56d08c3ec99aaaafaf9175caed9149b073a808c252eb568f90f5267df953bd4ba8c70bdf"),
    (domain::STATE_EMPTY, "f1ccc9c89eebf587c55101ad2da330dee44cf9f97f3d0f50aeade044baa37d22e823f12e0be8afdd657ea245ea0e2903"),
    (domain::VOTE_KEY, "e6d568312f1c52a674c510f345352d959f7ca5a2d69f54fa36cddb115aa5e264e846e878b3d0637efe529bdc79682031"),
    (domain::VOTE, "b43cbb07fd24d6e2e72365b82b59f281c1ec010f647ea2ca39ef0500200932e978bfdb31a8cc8dedd27e9f930b45279d"),
    (domain::TBLOCK_ID, "b787a3b9b32956d68e26c0a58489c36b8bf9c881e36965c49b58dbf449bfb5c97968800dc4b8608ba99bd913f839f73d"),
    (domain::TBLOCK_AUX, "59b971944ce92d0c6a6c775a9c44232ac02db09be7b5112cd345f046c4b034dc4cb942fe8ece90bc7d5356445f4c7787"),
    (domain::LEADER, "e521da80b0457b41bd79108d7c3a1a20190d5b28b4afa8b0388f5f79a077cf195323b603743f9638d34048d9e725f363"),
    (domain::PARTICIPATION_SLOT, "406e1ee4e55426c419e62e89f07e61ca30986b16796b31fa0368767e8e37a66ef081fe0eceab5db7bfd08f164f07d88b"),
    (domain::SEAT_FEES, "ca38a4d223f1f832f9901fbc48e11949b3b1a53551fddc882427f68cacb582752987ba3c63abb9052a7938272e8b21ad"),
    (domain::VOTE_ID, "bb99fe2259bb9f6d90f0385c08c68db4ed7a2d642efcd0242f69735aa88bb4380b5272d5575d287b0af8ffb7e73e6454"),
    (domain::FINAL_PROOF_ID, "13a3bc529105a8ddb894c3245053fb023a96836e0ef6dbbfb8c1e9aaf464e30d3a5e3a5852033de1729ba47a4563ce59"),
];
const DOMAINS32: [(&[u8], &str); 6] = [
    (domain::ADDRESS, "cff495362f2f97f3a2457ac0c91b66c60e107bf92719b308d3e717c593aa3de3"),
    (domain::DEV_FUND, "6c95c8440ec0e418acf10f115a6f714ae7104a02e4d74bbfe33c9b81d6602878"),
    (domain::PROGRAM_ID, "682089ba10fc507a46a76b155756ca0ccce460104bb18ea05f5fb96576e087c6"),
    (domain::PDA, "241084b5cbdfa75a78195a3a51dc8df2629a58f389692111ce5e0c52e7c8b497"),
    (domain::LOADER, "ee3c6d1742abb6d253904a510d11a00dcfb3231fb407fdd88d52bb084df4e8b9"),
    (domain::PROGRAM_META, "929859c9f816dc7f426a4ccd6b985f0cb0b592abe2eb2f5c4a814326aa2124cc"),
];

#[test]
fn domain_tags_vectors() {
    let mut seen = std::collections::HashSet::new();
    for (tag, hex) in DOMAINS {
        assert!(seen.insert(tag), "duplicate domain tag");
        assert_eq!(tagged_hash(tag, b"bombyx-vector").to_string(), hex, "{}", String::from_utf8_lossy(tag));
    }
    for (tag, hex) in DOMAINS32 {
        assert!(seen.insert(tag), "duplicate domain tag");
        assert_eq!(tagged_hash32(tag, b"bombyx-vector").to_string(), hex, "{}", String::from_utf8_lossy(tag));
    }
    assert_eq!(ChainId::from_network("devnet").0.to_string(), "b30f2c162bb3656bc8a27b5be02809a857163b3925dac0fc8a6cb1ccd6e23423aeed2e1b7c4299f4cf3b34ed28d1539e");
    assert_eq!(policy().address().0.to_string(), "022b2aae057ffa31f1b5c4d26218e195385337b46d8eaa64d06697cda644ee68");
}

#[test]
fn merkle_root_vectors() {
    for (n, hex) in [
        (0u8, "54e63da75a2faa38120a8e361cc7be96ca33df8f75d180bbfe2bd5c10566f39a5b05e4bd8fa79aba069f84f770b7a6a4"),
        (1u8, "e23b38f71dbc515288da8143d6033075d04d294bb7084a7ef700c368b1b02ffbad3d74461afa7505fe8d1a8ee57deadf"),
        (2u8, "3b4c117b9d11b726d49ba02f774a643afa5927702b538ef021c64095be39eafa4d33b58a9e142e491c911adff7305421"),
        (3u8, "91d7fcf541d1b33c66bd0c48b3e63ca5e630a8aa5e074dd56a11a2c63af18eecdf3ad6b85b9857404551b4c970d128e9"),
        (5u8, "bf93ceb1542208b5ff48ba03d813e9e32fbaa1e9d8d23af4a97ce9f35a5f565be1399802367af1753efb2786094e90ec"),
    ] {
        let leaves: Vec<Hash48> = (1..=n).map(h48).collect();
        assert_eq!(merkle_root(&leaves).to_string(), hex, "n={n}");
    }
}

fn samples() -> [(&'static str, Transaction, Vec<TxOut>); 5] {
    let coinbase = Transaction::Coinbase { height: 7, outputs: vec![pay(5_000_000_000, 0x11), pay(1_250, 0x12)] };
    let transfer = Transaction::Transfer { inputs: ins(&[op(0x21, 0), op(0x22, 3)]), outputs: vec![pay(900, 0x23), pay(95, 0x24)] };
    let transfer_spent = vec![pay(600, 0x25), TxOut { value: amt(400), lock: Lock::Bond(BondLock { provider: Address(h32(0x26)), order: None }) }];
    let order = Transaction::Order {
        escrow_in: op(0x31, 0),
        bond_in: Some(op(0x32, 1)),
        action: OrderAction::Finalize,
        funding: ins(&[op(0x33, 2)]),
        outputs: vec![pay(1_000, 0x34)],
    };
    let funding = ins(&[op(0x31, 2), op(0x32, 0)]);
    let deploy = Transaction::Deploy { funding: funding.clone(), code: b"\0asm\x01\0\0\0".to_vec(), salt: Some(bombyx_tx::Salt { authority: Address(h32(0x45)), salt: h32(0x46) }), outputs: vec![pay(500, 0x41)] };
    let call = Transaction::Call {
        funding,
        call: CallBody {
            program: h32(0x50),
            accounts: vec![AccountMeta { id: h32(0x51), writable: true }, AccountMeta { id: h32(0x52), writable: false }],
            data: b"hello".to_vec(),
            deposit: Some(Deposit { account: 0, amount: amt(136_000) }),
            gas_limit: 1_000_000,
            gas_price: 3,
        },
        outputs: vec![pay(700, 0x42)],
    };
    let contract_spent = vec![pay(800_000, 0x43), pay(300_000, 0x44)];
    [
        ("coinbase", coinbase, vec![]),
        ("transfer", transfer, transfer_spent),
        ("order", order, vec![pay(50, 0x35)]),
        ("deploy", deploy, contract_spent.clone()),
        ("call", call, contract_spent),
    ]
}

#[test]
fn txid_and_sighash_vectors() {
    let txids = [
        ("coinbase", 94, "bd91f7f6911ff60e5d3794af976acc08f84b3732a28d7517850b21b0ccb4b98e29dd014e6216340fe17c40c327d8920c", 94, "3894996563fc15bf36407d96fadbd13266cc99da5da2a31623ad96252059b8471355f7b117c2fece42f9a4a40a9c732f"),
        ("transfer", 188, "005fdd95389417447068901cc81acef1ea7cd5fd61ed3a27fc1c893f9de06bed5d0241e434e7c516a772f2907e34b1cf", 10730, "f4e20a9f19769e43a9cac8669b37162bcaf8c167dc80cdd362209ea2d70d2da902a6a33dead562a604ca948718314714"),
        ("order", 199, "4c4050063bcd17c81c47a4df725f154c1375e1277f6f16c398a0c2e24366d29ce93f26b1fbb708b47af65e8ab182212c", 5470, "b61312227c8ab630c705bc7de2b2c2fca88d0e5b2859251025fcba670f8374de2abd15a46f607972bd996b4e6d30b419"),
        ("deploy", 224, "e003e634edb44176e52b30739fa9929eabad2268a183e9473cded3c428d18abe1511c2b66499f3d1ac61d54f109af89a", 10766, "0641b73059657cae7305a53a8238c8e82c1d1aae89194027f630fa5adf464b85405bb1c351e6cdaedf0a789adddc1dbb"),
        ("call", 282, "f1da7cfd09f59d52ea7b2344cbeaf7219960ad55568e17810e3959b1b744793998b86f3d586794f5b18c43020a469b2d", 10824, "99cb40c7152131d6abe3d8a8b8335ac054beb3fd80674a746f18c96e18b91711f35ec895b33891cfa79cbf491559fea2"),
    ];
    let sighashes = [
        ("transfer", 0usize, "8491182d1a738f9435c4d2b68cc235703900343abf3a6cfbf7ba2163722348df704e33f25529b57a172e453bd6428cf4"),
        ("transfer", 1usize, "c9f44998e0f4af8ff55a6efed306177b24274eb97d016e7a5928d2a5529ec91b0151f2377a440c5f5008dfb9a2d8b4e2"),
        ("order", 0usize, "b9a569323436e2bb6b08c42180b2001aa6ca1fe1eced46d82a336c4cdcfc82a229a20e9c00e43aedcee7589c8212d409"),
        ("deploy", 0usize, "2b9970c03b1a7c06a7bf53f34a8366e9ce69ca97bae5a80f3992690cafb0bc8c96d22a861577929668243223c98ab6fe"),
        ("deploy", 1usize, "94ae424d92468b727220b510bc08605c14e3ecc7def3b913df9c24b788069886cdaba6899857fce0209c5b091eaa6fb4"),
        ("call", 0usize, "08affbd7977a7011e890e95dc3f46e2985e4b9c488c2b37fdfde3f8f84dc2e90cdcdb0109939d24bcde1a43fecb6b31c"),
        ("call", 1usize, "dac4ca6d8f1d3ca9a325687ea9a3444b3d418eac27288c3751674f764b52fd4dafcef12d476c4335fb30c2c41442a222"),
    ];
    let chain = ChainId::from_network("devnet");
    let mut got_sig = Vec::new();
    for ((name, tx, spent), (n, len, hex, full_len, whex)) in samples().into_iter().zip(txids) {
        assert_eq!(name, n);
        assert_eq!(tx.encode_stripped().len(), len, "{name}");
        assert_eq!(tx.txid().to_string(), hex, "{name}");
        assert_eq!(tx.encode().len(), full_len, "{name}");
        assert_eq!(tx.wtxid().to_string(), whex, "{name}");
        assert_eq!(Transaction::decode(&tx.encode()).unwrap(), tx, "{name}");
        for i in 0..spent.len() {
            got_sig.push((name, i, sighash(&chain, &tx, &spent, i).unwrap().to_string()));
        }
        assert!(sighash(&chain, &tx, &spent, spent.len()).is_err(), "{name}");
        if !spent.is_empty() {
            assert!(sighash(&chain, &tx, &spent[1..], 0).is_err(), "{name}");
        }
    }
    let expect: Vec<_> = sighashes.iter().map(|(n, i, h)| (*n, *i, (*h).to_string())).collect();
    assert_eq!(got_sig, expect);
}

#[test]
fn header_challenge_and_block_id_vectors() {
    let [(_, coinbase, _), (_, transfer, _), ..] = samples();
    let txs = [coinbase, transfer];
    assert_eq!(tx_root(&txs).to_string(), "cd9008b356c967d1c219c1e301e5703d710a7acc28f50cf7329bca1529277bfa51a65f97eb7a14aab165646e393730d9");
    let header = Header {
        version: HEADER_V3,
        chain_id: ChainId::from_network("devnet"),
        height: 7,
        parent: h48(0x61),
        anchor: h48(0x65),
        tx_root: tx_root(&txs),
        state_root: h48(0x62),
        vote_key: h48(0x66),
        timestamp: 1_765_000_000,
        target: (U256::one() << 240) - U256::one(),
        kernel_profile_id: 0x0102_0304,
        statement_commitment: h48(0x63),
    };
    assert_eq!(header.challenge().to_string(), "fd2375788043154a6b7712180c39f3af8717b0611a8c89dd70e44e35c5132ef17780766c691dad1ab7aee1b7ee94d8d3");
    assert_eq!(header.id().to_string(), "d8710247fa689cec424d2d6d2ea78dd2c44231aea0e2a4eaef0344094db9d77533d942d70a5d1bd933a67bcc75723fe6");
    let mut h2 = header;
    h2.statement_commitment = h48(0x64);
    assert_eq!(h2.challenge(), header.challenge());
    assert_ne!(h2.id(), header.id());
    assert_eq!(tx_root(&txs), merkle_root(&[txs[0].wtxid(), txs[1].wtxid()]));
    assert_eq!(header.challenge(), tagged_hash(domain::POUW_CHALLENGE, &header.encode_base()));
}

#[test]
fn multisig_vectors() {
    use bombyx_crypto::Threshold;
    let key = |b: u8| PublicKey::from_bytes(&[b; PUBLIC_KEY_LEN]).unwrap();
    let sig = |b: u8| Signature::from_bytes(&[b; SIGNATURE_LEN]).unwrap();
    let ms = SpendPolicy::Threshold(Threshold::new(2, vec![key(0x93), key(0x91), key(0x92)]).unwrap());
    assert_eq!(ms.to_bytes().len(), 5_860);
    assert_eq!(ms.address().0.to_string(), "7a2908ad6811ac3845502a2213a23d22fdbf22e6c3e1d021f8ab2d4ccf37cd51");
    for (b, hex) in [
        (0x91, "e3a3dace7ecb108d1ee8928abd81597216d739adfffb6fdeb9941373545a6bad9130aef4e92251aaa6aae1acb22ef7ae"),
        (0x92, "678ec8f123b04db4daae604a76e67b21b9e4277eaa66544bde4bcb92a15a18106e8b24a5a55aa191864423118d0e5c53"),
        (0x93, "3ef198e2b5fc5458889cceff9954f56fb66c7f8c6542e38d84bb98d46b34297b0490fe9e3cc9a540eccb0f56d0df2b46"),
    ] {
        assert_eq!(bombyx_crypto::multisig_commitment(&key(b)).to_string(), hex);
    }
    let seven = SpendPolicy::Threshold(Threshold::new(7, (0..7).map(|i| key(0x80 + i)).collect()).unwrap());
    assert_eq!(seven.to_bytes().len(), 13_668);
    assert_eq!(seven.address().0.to_string(), "ac43949c045908f3f286270aa00495910cc33d3bfcc4093b118506bcfa707a63");

    let tx = Transaction::Transfer {
        inputs: vec![
            TxIn { prev: op(0x21, 0), witness: Witness::inline(ms.clone(), vec![(0, sig(0xA1)), (2, sig(0xA2))]) },
            TxIn { prev: op(0x22, 1), witness: Witness::single(policy(), sig(0x88)) },
        ],
        outputs: vec![pay(1_000_000, 0x23), TxOut::pay(amt(98_000), ms.address())],
    };
    let spent = vec![TxOut::pay(amt(800_000), ms.address()), TxOut::pay(amt(300_000), policy().address())];
    assert_eq!(tx.encode_stripped().len(), 188);
    assert_eq!(tx.txid().to_string(), "a69757e5f4ba4aa176a030d33a55ff1c0b7db5436d3684298ba4536ab9513bd177280244bb2f0d384ec1d7387a5cef2d");
    let full = tx.encode();
    assert_eq!(full.len(), 17_951);
    assert_eq!(tx.wtxid().to_string(), "f54ea791ae06af4527f2cafb35f1bcb08d6f8688726228f302c0c499b9d04947919363705477a28a347a37dffe9f6ecd");
    assert_eq!(Transaction::decode(&full).unwrap(), tx);
    let chain = ChainId::from_network("devnet");
    assert_eq!(sighash(&chain, &tx, &spent, 0).unwrap().to_string(), "f7968e1fb3d479157c17edc76a81ac3b1a167aa3694fbdf440f9c49485a47cfb2d00c78d674379267250423b1cc7733d");
    assert_eq!(sighash(&chain, &tx, &spent, 1).unwrap().to_string(), "7a57c99d3d3fa388ae7065feebe6c775f83f826f23459f1f9936589b37879344093cd9d0e0c58f6305f8ad7f0de8926c");

    let mut by_ref = tx.clone();
    for inp in by_ref.signed_inputs_mut() {
        inp.witness = inp.witness.to_reference();
    }
    assert_eq!(by_ref.txid(), tx.txid());
    let full = by_ref.encode();
    assert_eq!(full.len(), 10_140);
    assert_eq!(&full[full.len() - 3_319..][..7], [0, 0, 0, 0, 1, 0, 0xED]);
    assert_eq!(by_ref.wtxid().to_string(), "b96329bae060e54553d42dcecb7b2f4318473614ce684e27728a2a946ef715e95a8bc406ba01c819386d04e38fcdafec");
    assert_eq!(Transaction::decode(&full).unwrap(), by_ref);
    assert_eq!(sighash(&chain, &by_ref, &spent, 0), sighash(&chain, &tx, &spent, 0));
}

#[test]
fn ledger_vectors() {
    use crate::ConsensusParams;
    use crate::ledger::{Aux, Evidence, FinalProof, Link, MEntry, SignedTBlock, TBLOCK_V1, TBlockHeader, Vote, genesis_tblock, mined_root};
    use bombyx_crypto::{VOTE_PUBLIC_KEY_LEN, VOTE_SIGNATURE_LEN, VotePublicKey, VoteSignature};

    for (p, m, t) in [
        (ConsensusParams::devnet(), "8f13b306698f27d0f4253f2fce2e6f78c24aa27d1440fc22f700f8af647bbd97fab275d33d3c450da6483e3e70e9f2b7", "2e876b75ce0428a8e44b24dc3b11d1693e7b3b61f705164af5a07110b7b0cc4fd4cae694fed10ec1d2be5d2226432077"),
        (ConsensusParams::devnet_pouw(), "00a532c28c5d776d4a8314a98fbd862de8594ccede558ce7b81a4aef36aee16a01fdce0e84787062a8be3f112c7b5de3", "049d74ef53314b5ac0268be35152867a895f8f8a646f56aeb732a2e16b577fb83af4a7d07ce689fda99ae292eacd5ad4"),
        (ConsensusParams::testnet(), "49027e1c42c29dc8da87c2ca409cff4f6d7a7cc5cd1c6ee8bd261c4670bcaec658f4cbf1eceef9ba5f89eb3fba4e6c1a", "673b1978e0c91afed4bc8d1849689e69c287506884194cf56017389033fce324ac4ddddb7ba5f2117cd3211c3da08ed6"),
    ] {
        assert_eq!(crate::genesis_block(&p).id().to_string(), m);
        assert_eq!(genesis_tblock(&p).id().to_string(), t);
    }
    assert_eq!(Aux::default().root().to_string(), "e7856f0a581c1325e0d1bac3cef6e002ac6a0fcc6bf0bbe7828be96743e4521a3e81708a7d71213bc1b628256209357d");

    let enc = |b: &[u8]| tagged_hash(b"vector/encoding", b).to_string();
    let sig = |b: u8| VoteSignature::from_bytes(&[b; VOTE_SIGNATURE_LEN]).unwrap();
    let chain = ChainId::from_network("devnet");
    let vpk = VotePublicKey::from_bytes(&[0x77; VOTE_PUBLIC_KEY_LEN]).unwrap();
    assert_eq!(vpk.key_id().to_string(), "1e1e44154af972473d34d5ecf6c49692b9d937f0b5b3c8a64a0c910ac09ebfec106cb9b2b0816ec516bfe967e150a407");
    let coinbase = Transaction::Coinbase { height: 11, outputs: vec![pay(5_000_000_000, 0x11)] };
    let mheader = Header {
        version: HEADER_V3,
        chain_id: chain,
        height: 11,
        parent: h48(0x81),
        anchor: h48(0x82),
        tx_root: tx_root(std::slice::from_ref(&coinbase)),
        state_root: Hash48::ZERO,
        vote_key: vpk.key_id(),
        timestamp: 1_765_000_000,
        target: (U256::one() << 240) - U256::one(),
        kernel_profile_id: 0,
        statement_commitment: h48(0x83),
    };
    let mentry = MEntry { header: mheader, coinbase, vote_pk: vpk };
    assert_eq!(mentry.id().to_string(), "1f6688680c299b240a4b2ac987db58aa95ce509227dad2a6944d5b7c8a3715b0af0b27cb2fb4c86929e83115f24f8553");
    let cert = crate::Certificate { version: 2, proof: vec![0xe1; 100] };
    let wire = mentry.encode_mined(&cert);
    assert_eq!(enc(&wire), "4e765580d83840accf3a3766e3fef7da93c70100895111e9cee0bd19ac0341f1b515e7409798d20a6fcdf3124b0e3100");
    assert_eq!(MEntry::decode_mined(&wire).unwrap(), (mentry.clone(), cert));
    assert!(MEntry::decode_mined(&wire[..wire.len() - 1]).is_err());

    let [_, (_, transfer, _), ..] = samples();
    let key = h48(0xb1);
    let link = |target: u8| Link { epoch: 3, committee: h48(0x71), source: h48(0x72), source_slot: 40, target: h48(target), target_slot: 41 };
    assert_eq!(link(0x73).vote_msg(&chain).to_string(), "b7d419f9a0d7b3efc5c03d705d49f121a524861d19f4cfdba3437380911f8a04feb7a7ee78263b9ecf64f749a92874fc");
    let v_a = Vote { link: link(0x73), key, sig: sig(0x91) };
    let v_b = Vote { link: link(0x74), key, sig: sig(0x92) };
    let ev0 = Evidence::Votes(v_a.clone(), v_b);
    let th = |tx: u8| TBlockHeader {
        version: TBLOCK_V1,
        chain_id: chain,
        slot: 99,
        ledger_height: 7,
        parent: h48(0xc1),
        mined_root: h48(0xc2),
        tx_root: h48(tx),
        state_root: h48(0xc4),
        leader_key: key,
        final_epochs: 0,
        aux_root: h48(0xc5),
    };
    let (x, y) = ((th(0xc3), sig(0x93)), (th(0xc6), sig(0x94)));
    let ev1 = if x.0.id().as_bytes() < y.0.id().as_bytes() { Evidence::Blocks(x, y) } else { Evidence::Blocks(y, x) };
    assert!(ev0.is_canonical() && ev1.is_canonical());
    assert_eq!(enc(&ev0.encode()), "a0db874321a3436cfead1065e9bc1af8f7d83491f2dd2ebf3d2e8fd6233d6e05d32c82713260783c05cf5f9a7b5c73c6");
    assert_eq!(enc(&ev1.encode()), "3571b440cb0ec80f10a06c1def28fc0ebe81b2369ae1b083c6141fe7f2f0c70b6517e058d5a97fdf154d18969fd980ef");

    let aux = Aux {
        votes: vec![v_a],
        evidence: vec![ev0, ev1],
        final_proof: Some(FinalProof { link: link(0x73), sigs: vec![(h48(0xd1), sig(0x95)), (h48(0xd2), sig(0x96))] }),
    };
    assert_eq!(aux.root().to_string(), "2c4964d518f3891eb59c34759db6d18432758819a26fb277fdee44821d58184c7c2cf814862576da2bc39cca6a0689ba");
    let txs = vec![transfer];
    let mined = vec![mentry];
    let header = TBlockHeader {
        version: TBLOCK_V1,
        chain_id: chain,
        slot: 1_234,
        ledger_height: 56,
        parent: h48(0xa1),
        mined_root: mined_root(&mined),
        tx_root: tx_root(&txs),
        state_root: h48(0xa2),
        leader_key: h48(0xa3),
        final_epochs: 2,
        aux_root: aux.root(),
    };
    assert_eq!(header.id().to_string(), "a4cc488e743c1cfe7d44dd9a31c0469b19c2ca338fe9e270c549d6b858d49fac142a3b21947cb611d7490650150b147a");
    let block = SignedTBlock { header, leader_sig: sig(0x98), mined, txs, aux };
    let bytes = block.encode();
    assert_eq!((bytes.len(), enc(&bytes)), (33_864, "61fe48a22836ca29868abc57938fe0b91d03636e4ef79a779a60d22252263d5ae06b0382d6130e2e9ed18c2b92eb226a".to_string()));
    assert_eq!(SignedTBlock::decode(&bytes).unwrap(), block);
    assert_eq!(block.check_stateless(&chain), Ok(()));
    assert_eq!(block.aux.votes[0].id().to_string(), "da51f5ffb157bcaddb17aee578bf8af7187bbc28c8b29a69441b100d1bef8f6b80b0bb40940fa0fa0f2539401c96de23");
    assert_eq!(block.aux.final_proof.as_ref().unwrap().id().to_string(), "f8840f746e5ee63e2cdd06d2ee65d8a289a4ebde26ae5c63597d54c43cb79c581b18c3c881e7df804360db99662aa58d");
    let compact = crate::CompactTBlock::of(&block).encode();
    assert_eq!((compact.len(), enc(&compact)), (14_045, "d7f466daef1194d6c0b8b79fb104d82843d85af57bfee3b44606c84fabd88da45a15c7c9480e94db8fe9432d941f998d".to_string()));
}

#[test]
fn ledger_context_vectors() {
    use crate::{leader_seat, participation_slot, seat_fees_txid};
    let chain = ChainId::from_network("devnet");
    let seats: Vec<u64> = [0, 1, 1_234, u64::MAX].iter().map(|&s| leader_seat(&chain, 41, &h48(0x61), s, 401)).collect();
    assert_eq!(seats, vec![65, 253, 21, 29]);
    assert_eq!(seat_fees_txid(&h48(0x62)).to_string(), "7a8e7f1e122cd4ee24e2fb79f57fa521c01960fe6d3cc010fef08f61c48cde5d72f165315f33d37a4d156948f5197a37");
    let part: Vec<u64> = [(100, 100), (100, 699), (7, 1 << 40)].iter().map(|&(a, b)| participation_slot(&chain, &h48(0x63), a, b)).collect();
    assert_eq!(part, vec![100, 564, 853_052_542_541]);
}
