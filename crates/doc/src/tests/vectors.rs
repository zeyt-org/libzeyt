// SPDX-License-Identifier: Apache-2.0
//! office/vectors.txt, which office/vectors.py prints from fixed keys and nonces with its own HKDF, AES-GCM and Ed25519:
//! every record of the design notes, byte for byte. The values are copied here; the documents stay in their branch.

use super::{hex, unhex};
use crate::attribute;
use crate::binding::{Binding, DocKind};
use crate::comment::{Comment, CommentContent, CommentHeader, Event};
use crate::epoch::{Epoch, EpochKey, EpochKeys};
use crate::presence::{Presence, PresenceContent, PresenceHeader};
use crate::snapshot::{Head, Manifest, SnapshotKey, SnapshotState, heads_digest};
use crate::update::{Update, UpdateContent, UpdateHeader};
use crate::{Author, DeviceKeys, EngineId, Key, Place, crypto};

/// office/vectors.txt (vectors.py at docs/zeyt-office 2d6dc14e: the author `ann` | `44…`).
pub(crate) const VECTORS: &str = "\
device signing key       8a86000094aceedebebcac7fad8c3f16b9f57b891d2d39f462b4d770f1174397
attribute name hash      c2c3385f3c80111ee46f151146999be3b0fa20792db5e1eb6566a6cba3f03115
attribute sealed         010101010101010101010101d52c2888b0b94765dddd6ae6b3ddd0fc2a30a35acc5c4435cdfc04f433cb41106c764c062d57572bc87eff82a5
binding                  0111111111111111111111111111111111222222222222222222222222222222223333333333333333333333333333333303646f6303616e6e44444444444444444444444444444444000000000000000000000000000000000000000000000000000000000000000000000000
binding signature        cc12b3771c86ca704fc7aab49c83df6aaaf2ec703b946304068278633d68e5c3489fb65842e3c055f0912f38d2959cca407c15f036e403194a75b6b938f36f0c
binding hash             f6ed5740d459a77eebc168d098c958ceaf25b7140ab9375e9ab76eecc7cb0d23
epoch                    011111111111111111111111111111111122222222222222222222222222222222000000010000000103616e6e44444444444444444444444444444444003c0202020202020202020202020c642843df8a0fcb73d53d23635d6030ccb17fa1fd5cb1fd3bdef78f70d2df82fe162140ae791792d61c7ff73e3a6620
epoch signature          3b82dc8862b5ac2e41a5757842bd8d1adc656b1d1b7e99da626597ba8925fdeec971f6fc91a4a7937ec1fea5f3737ec934189f95db24a574ab0088e30f246705
H(epoch)                 2170a0106a3bbdae450c4674e7e9df00384953cab96151e938660972746591f5
updates key              3cbb786580d7a1686f280f930e957ff8d6eab10ad2ac28915133f20da2734bf1
comments key             966dcdfd1aef5d983bd30a9d4a4d84b24044bb6d697307408837203f80dcd5df
presence key             3a2be50500812d120c96cd42332d45a3a3a7822ad356142f718b99dca8c858cb
snapshot wrap key        62b7d84def1794989e61b10a34916845c3a0f8e1e5fb7f27ee09609d7d0233c0
update header            0111111111111111111111111111111111222222222222222222222222222222222170a0106a3bbdae450c4674e7e9df00384953cab96151e938660972746591f503616e6e4444444444444444444444444444444401020304050607080000000000000000000000030000000000000000000000000000000000000000000000000000000000000000
update body              030303030303030303030303fa599364e1024cb20f9aafb6d0af2f4256396ca8806d7afcc747cb70ab32baaf391a21e51aaa43c423d761c247814007598819e48a966ff97a95d2cc2e93e86183fdbe4f3fc5d673a3e0b83dc9506319cff180c939c50c64365f6c32e408e39623f78d4d1ed2e390cf0588b9fe95ee087cba4d6dfc878381caf91eea3d161b399a478961c2283daa1cf7895b4c34d60b4ff89e82ef9fa7b3eea07206c92330efa995f169108fe42b52050b3e36ff3b81029993cf2aa52a453609dfb82fdfede1a2042f7dcb4e4d8b3b1cbce4f9461d560d18a0c2173e81c8b25e5bbd3d10e483925c77d847123c0528659c5700e59d1d7734ebe894de2d0b8d98dccc7fa1c387cd0cae4e9412c9753c82ea2d891683e9
update signature         e50c6e9d060611b53f136dbd59b285d1140d6b82c135d3b8f9d6a56a9590e60a62506f64053151c1c70ea1acfce0c6699545740c5cb31411b1cfd5540d33b508
update hash              634fc92e8be376fa97b8d2c9fd36066149ccf0027248eda26667ee04f35c821b
snapshot manifest        0111111111111111111111111111111111222222222222222222222222222222222170a0106a3bbdae450c4674e7e9df00384953cab96151e938660972746591f503616e6e444444444444444444444444444444445555555555555555555555555555555500000000000000000000000000000000000000000000000000000000000000000000000000000005666666666666666666666666666666660000000101020304050607080000000000000003634fc92e8be376fa97b8d2c9fd36066149ccf0027248eda26667ee04f35c821b003c040404040404040404040404083ad42faf2f1b7ad96cdb3a7dfecfd485a71810790bd81c33a2c4e604509c7774142f28b7e6713b410098d67d67a276
snapshot signature       5f4a84ba613993af21aebf35dfc75e51ac514133953f922838e925d9b050518b6e29d681543d87912bc57bd1ec210a7f49d11202fb42f9586e68a3a05b59190e
snapshot plain head      01010001
comment header           0111111111111111111111111111111111222222222222222222222222222222222170a0106a3bbdae450c4674e7e9df00384953cab96151e938660972746591f503616e6e4444444444444444444444444444444400000000000000000000000000000000000000000000000000000000000000000000000000000000
comment body             050505050505050505050505ae138f36fe029a1e3af6c1d9b3269aa06e1143c85173c4130757580a6edafa6bcea7f329ac46fcfe9b9eecf1684eb7a1891ff5acefc9524f301c40c62571cb31705595ec5fb40acde7f43d5a1913408e809d8a923e75a57ac55f86181cb35907490ded586dc1c97e22e4429ad67678d0c4aef49375df5aab624fd8bdb0f8161caea87656cf1892e70937351e78b2293b87f6df66c6fa6629f697f77f25b691cd6b27bac386cedadb1c780e53a3e53229514f473563724eb630dd9da064ef6a5a7106e31e8f58dcd13817401d23fa2a1875ddeb30d62f7fe546c54e5a7d95409ed9681d5015d4c8b10a13af165cd045c89c033e83cf4400ffa7d4ab8affe48a42dcd06ca05626ba3f3cca37211b102170
comment signature        9195c2faf3cebde7374b5b168fff580e26926f0b3f7df1d64a489d2f2c725068bcffb24d5816ff58feb7d61e988e1c0ddcb17e92cf108d2e9ac67e31b5461d06
presence header          0111111111111111111111111111111111222222222222222222222222222222222170a0106a3bbdae450c4674e7e9df00384953cab96151e938660972746591f503616e6e4444444444444444444444444444444400000000000000070000000000000001
presence body            060606060606060606060606e1b3b3cd6801b9cbf208e8ab6860cf77dbf74b926a4e5a629b86793cf1e683023c168e194bd78ddd33dc79bedd051ff51c89582c95f0a4c8fcbce577f575b224767c349ac69f1b1962cee5dc92f1884c63fad18b57a0f8dbaf7dd597195e5432b1c84de51541f4dc3f0d575d0dc34be7f075dfcd1a6529a7f6c5067c388f384393a2b215435f9d9adaeab8d2ec457bfb74e68bcc150b2dfe224275f04914befaa10edae658ddc4324749f7aac344900d5ab588b0cca4fccadfa25140450e645e62dd5fc39b78b329b837dc369a6972ddbaa18007a776a6bdc920c82fe4632f96494cc09c3fd5e5d9ce9f2608c51f7acaaf637eae54357ffc7f2ce8f359db89a23c14243205ddaf419fd16edb0f7fdb7e
presence signature       caeeecea1c88257ed452b74d121f62bb790a5b3535fa1c6fd65205d9f01818851c65ce11a23c88cccef6d28b6ff94b89ca3d8d7e5158f53917940a2e5c408201
";

pub(crate) const VOLUME: [u8; 16] = [0x11; 16];
pub(crate) const DOC: [u8; 16] = [0x22; 16];
pub(crate) const NODE: [u8; 16] = [0x33; 16];
pub(crate) const DEVICE: [u8; 16] = [0x44; 16];

/// The vectors' author.
pub(crate) fn author() -> Author {
    Author { account: "ann".into(), device: DEVICE }
}
pub(crate) const SNAPSHOT_ID: [u8; 16] = [0x55; 16];
pub(crate) const BLOB: [u8; 16] = [0x66; 16];
pub(crate) const THREAD: [u8; 16] = [0x77; 16];
pub(crate) const PEER: u64 = 0x0102_0304_0506_0708;
pub(crate) const PLACE: Place = Place { volume: VOLUME, doc_id: DOC };

pub(crate) fn nonce(i: u8) -> Option<[u8; 12]> {
    Some([i; 12])
}

pub(crate) fn expected(name: &str) -> Vec<u8> {
    let line = VECTORS.lines().find(|line| line.get(..24).map(str::trim_end) == Some(name)).unwrap();
    unhex(line[24..].trim())
}

/// Every record of the vectors, made by this crate, with its signature.
pub(crate) struct Made {
    pub(crate) device: DeviceKeys,
    pub(crate) volume_key: Key,
    pub(crate) keys: EpochKeys,
    pub(crate) binding: Binding,
    pub(crate) epoch: Epoch,
    pub(crate) update: Update,
    pub(crate) manifest: Manifest,
    pub(crate) comment: Comment,
    pub(crate) presence: Presence,
}

pub(crate) fn made() -> Made {
    let device = DeviceKeys::from_seed(&[5; 32]).unwrap();
    let volume_key = Key::from_bytes(&[1; 32]).unwrap();
    let k_e = EpochKey::from_bytes(&[2; 32]).unwrap();
    let binding = Binding { place: PLACE, node: NODE, kind: DocKind::Doc, author: author(), b: 0, prev: [0; 32] };
    let epoch = Epoch::seal_with(&volume_key, PLACE, 1, 1, author(), &k_e, nonce(2)).unwrap();
    let h_epoch = epoch.hash().unwrap();
    let keys = k_e.derive(&PLACE, 1).unwrap();
    let header = UpdateHeader { place: PLACE, epoch: h_epoch, author: author(), peer: PEER, n: 0, len: 3, prev: [0; 32] };
    let content = UpdateContent { engine: EngineId::Loro, changes: b"loro changes of p, counters 0..3".to_vec() };
    let update = Update::seal_with(&device, &keys, header, &content, nonce(3)).unwrap();
    let k_s = SnapshotKey::from_bytes(&[3; 32]).unwrap();
    let manifest = Manifest {
        place: PLACE,
        epoch: h_epoch,
        author: author(),
        snapshot: SNAPSHOT_ID,
        prev: [0; 32],
        covered: 5,
        blob: BLOB,
        heads: vec![Head { peer: PEER, next: 3, hash: update.hash().unwrap() }],
        sealed_key: Manifest::seal_key_with(&keys, &PLACE, &h_epoch, &SNAPSHOT_ID, &k_s, nonce(4)).unwrap(),
    };
    let comment = Comment::seal_with(
        &device,
        &keys,
        CommentHeader { place: PLACE, epoch: h_epoch, author: author(), n: 0, prev: [0; 32] },
        &CommentContent { carried: None,
            thread: THREAD,
            event: Event::Create,
            target: [0; 32],
            text: "Проверьте цифры".into(),
            mentions: vec!["anna".into()],
        },
        nonce(5),
    )
    .unwrap();
    let presence = Presence::seal_with(
        &device,
        &keys,
        PresenceHeader { place: PLACE, epoch: h_epoch, author: author(), session: 7, counter: 1 },
        &PresenceContent { applied: 5, heads: heads_digest(&manifest.heads), selection: b"loro cursor".to_vec() },
        nonce(6),
    )
    .unwrap();
    Made { device, volume_key, keys, binding, epoch, update, manifest, comment, presence }
}

#[test]
fn every_vector_byte_for_byte() {
    let m = made();
    let check = |name: &str, value: &[u8]| assert_eq!(hex(value), hex(&expected(name)), "{name}");
    check("device signing key", &m.device.public().signing);

    // §3: the attribute, through libzeyt drive's own sealing, and its bytes with the vectors' nonce.
    let names = Key::from_bytes(&[9; 32]).unwrap();
    check("attribute name hash", &attribute::name_hash(&names).unwrap());
    let attr_key = crypto::kdf(&m.volume_key, "zeyt-drive-attr-v1", b"").unwrap();
    let aad = [NODE.as_slice(), &attribute::name_hash(&names).unwrap()].concat();
    let plain = [&[11u8][..], attribute::NAME.as_bytes(), &attribute::value(&DOC)].concat();
    check("attribute sealed", &crypto::seal_with(&attr_key, nonce(1), &aad, &plain).unwrap());
    let opened = attribute::open(&m.volume_key, &names, &NODE, &attribute::name_hash(&names).unwrap(), &expected("attribute sealed"));
    assert_eq!(opened.unwrap(), DOC);
    let (hash, sealed) = attribute::seal(&m.volume_key, &names, &NODE, &DOC).unwrap();
    assert_eq!(attribute::open(&m.volume_key, &names, &NODE, &hash, &sealed).unwrap(), DOC);

    check("binding", &m.binding.to_bytes().unwrap());
    check("binding signature", &m.binding.sign(&m.device).unwrap());
    check("binding hash", &m.binding.hash().unwrap());

    check("epoch", &m.epoch.to_bytes().unwrap());
    check("epoch signature", &m.epoch.sign(&m.device).unwrap());
    check("H(epoch)", &m.epoch.hash().unwrap());
    assert_eq!(m.epoch.open_key(&m.volume_key).unwrap().as_bytes(), &[2; 32]);

    check("updates key", m.keys.updates.as_bytes());
    check("comments key", m.keys.comments.as_bytes());
    check("presence key", m.keys.presence.as_bytes());
    check("snapshot wrap key", m.keys.snapshot_wrap.as_bytes());

    check("update header", &m.update.header.to_bytes().unwrap());
    check("update body", &m.update.body);
    check("update signature", &m.update.signature);
    check("update hash", &m.update.hash().unwrap());

    check("snapshot manifest", &m.manifest.to_bytes().unwrap());
    check("snapshot signature", &m.manifest.sign(&m.device).unwrap());
    assert_eq!(m.manifest.open_key(&m.keys).unwrap().as_bytes(), &[3; 32]);
    let state = SnapshotState { engine: EngineId::Loro, state: vec![] }.to_bytes();
    check("snapshot plain head", &state);

    check("comment header", &m.comment.header.to_bytes().unwrap());
    check("comment body", &m.comment.body);
    check("comment signature", &m.comment.signature);

    check("presence header", &m.presence.header.to_bytes().unwrap());
    check("presence body", &m.presence.body);
    check("presence signature", &m.presence.signature);
}

#[test]
fn every_vector_reads_back() {
    let m = made();
    let public = m.device.public();
    let binding = Binding::from_bytes(&expected("binding")).unwrap();
    binding.verify(&public, &expected("binding signature")).unwrap();
    assert_eq!(binding, m.binding);
    let epoch = Epoch::from_bytes(&expected("epoch")).unwrap();
    epoch.verify(&public, &expected("epoch signature")).unwrap();
    let update = Update::from_parts(&expected("update header"), &expected("update body"), &expected("update signature")).unwrap();
    update.verify(&public).unwrap();
    assert_eq!(update.open(&m.keys).unwrap().changes, b"loro changes of p, counters 0..3");
    let manifest = Manifest::from_bytes(&expected("snapshot manifest")).unwrap();
    manifest.verify(&public, &expected("snapshot signature")).unwrap();
    assert_eq!(manifest, m.manifest);
    let comment = Comment::from_parts(&expected("comment header"), &expected("comment body"), &expected("comment signature")).unwrap();
    comment.verify(&public).unwrap();
    let content = comment.open(&m.keys).unwrap();
    assert_eq!((content.text.as_str(), content.mentions.as_slice()), ("Проверьте цифры", &["anna".to_owned()][..]));
    let presence =
        Presence::from_parts(&expected("presence header"), &expected("presence body"), &expected("presence signature")).unwrap();
    presence.verify(&public).unwrap();
    assert_eq!(presence.open(&m.keys).unwrap().selection, b"loro cursor");
}
