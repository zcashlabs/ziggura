//! Hybrid `X25519MLKEM1024` (`0xFE24`) key exchange composition for Zakura `p2p-v2/5` (`TLS-9`).
//!
//! Composes native FIPS 203 ML-KEM-1024 (`crypto/mlkem/root.zig`) with
//! `std.crypto.dh.X25519` using the
//! concatenation layout mandated by `zakura-quic` v3.0.0:
//! - Client key share (1,600 bytes): `mlkem1024_ek (1568 B) || x25519_pk (32 B)`
//! - Server key share (1,600 bytes): `mlkem1024_ct (1568 B) || x25519_pk (32 B)`
//! - Combined shared secret (64 bytes): `mlkem1024_ss (32 B) || x25519_ss (32 B)`
//!
//! Pure Zig, zero heap allocation, zero I/O, explicit caller-supplied entropy, and automatic
//! secret scrubbing via `std.crypto.secureZero`.
//!
//! Provenance & licenses:
//! - Hybrid share/secret concatenation and private-use TLS NamedGroup `0xFE24` follow
//!   `zakura-quic` v3.0.0 (`src/tls/hybrid.rs`, MIT OR Apache-2.0) and
//!   `draft-ietf-tls-ecdhe-mlkem` layout conventions.
//! - Independent cross-implementation known-answer test vectors (`theyDial` and `theyListen`,
//!   recorded against RustCrypto `ml-kem` 0.2.3 + `graviola` 0.4.5) are taken from
//!   `zakura-quic` v3.0.0 (`src/tls/hybrid/independent_answers.json`, MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const X25519 = std.crypto.dh.X25519;
const mlkem = @import("../../crypto/root.zig").mlkem;
const wire = @import("wire.zig");

pub const key_share_bytes: u32 = wire.hybrid_key_share_bytes;
pub const shared_secret_bytes: u32 = wire.hybrid_shared_secret_bytes;
pub const mlkem_seed_bytes: u32 = mlkem.seed_bytes;
pub const mlkem_entropy_bytes: u32 = mlkem.entropy_bytes;
pub const x25519_seed_bytes: u32 = wire.x25519_share_bytes;

comptime {
    assert(mlkem.public_key_bytes == wire.mlkem1024_ek_bytes);
    assert(mlkem.ciphertext_bytes == wire.mlkem1024_ct_bytes);
    assert(mlkem.public_key_bytes + wire.x25519_share_bytes == key_share_bytes);
    assert(mlkem.shared_secret_bytes + wire.x25519_share_bytes == shared_secret_bytes);
    assert(key_share_bytes == 1_600);
    assert(shared_secret_bytes == 64);
}

/// Explicit fail-closed error set for `X25519MLKEM1024` hybrid key exchange.
pub const HybridError = error{
    InvalidKeyShare,
    KeyGenFailed,
};

/// Client-side ephemeral state for one `X25519MLKEM1024` handshake (`0xFE24`).
pub const HybridKeyExchange = struct {
    mlkem_secret_key: [mlkem.secret_key_bytes]u8,
    x25519_secret_key: [x25519_seed_bytes]u8,
    client_share: [key_share_bytes]u8,

    /// Initializes ephemeral ML-KEM-1024 and X25519 keys in place from explicit caller entropy.
    pub fn init_in_place(
        self: *HybridKeyExchange,
        mlkem_seed: [mlkem_seed_bytes]u8,
        x25519_seed: [x25519_seed_bytes]u8,
    ) HybridError!void {
        var ml_seed = mlkem_seed;
        var x_seed = x25519_seed;
        defer std.crypto.secureZero(u8, &ml_seed);
        defer std.crypto.secureZero(u8, &x_seed);

        var ml_kp = mlkem.keypair(ml_seed) catch return error.KeyGenFailed;
        defer std.crypto.secureZero(u8, &ml_kp.secret_key);
        var x_kp = X25519.KeyPair.generateDeterministic(x_seed) catch {
            return error.InvalidKeyShare;
        };
        defer std.crypto.secureZero(u8, &x_kp.secret_key);

        self.mlkem_secret_key = ml_kp.secret_key;
        self.x25519_secret_key = x_kp.secret_key;
        @memcpy(self.client_share[0..mlkem.public_key_bytes], &ml_kp.public_key);
        @memcpy(self.client_share[mlkem.public_key_bytes..key_share_bytes], &x_kp.public_key);
        assert(self.client_share.len == key_share_bytes);
        assert(self.mlkem_secret_key.len == mlkem.secret_key_bytes);
    }

    /// Completes the hybrid exchange against `server_share` and unconditionally wipes secrets.
    pub fn complete(
        self: *HybridKeyExchange,
        server_share: []const u8,
    ) HybridError![shared_secret_bytes]u8 {
        defer self.wipe();
        if (server_share.len != key_share_bytes) return error.InvalidKeyShare;

        const ct: *const [mlkem.ciphertext_bytes]u8 = server_share[0..mlkem.ciphertext_bytes];
        const peer_x: [x25519_seed_bytes]u8 =
            server_share[mlkem.ciphertext_bytes..key_share_bytes].*;

        var ml_ss = mlkem.decapsulate(&self.mlkem_secret_key, ct) catch {
            return error.InvalidKeyShare;
        };
        defer std.crypto.secureZero(u8, &ml_ss);
        var x_ss = X25519.scalarmult(self.x25519_secret_key, peer_x) catch {
            return error.InvalidKeyShare;
        };
        defer std.crypto.secureZero(u8, &x_ss);

        var combined: [shared_secret_bytes]u8 = undefined;
        @memcpy(combined[0..mlkem.shared_secret_bytes], &ml_ss);
        @memcpy(combined[mlkem.shared_secret_bytes..shared_secret_bytes], &x_ss);
        assert(combined.len == shared_secret_bytes);
        assert(std.mem.eql(u8, combined[0..32], &ml_ss));
        return combined;
    }

    /// Zeroizes all ephemeral secret keys stored in this exchange state.
    pub fn wipe(self: *HybridKeyExchange) void {
        std.crypto.secureZero(u8, &self.mlkem_secret_key);
        std.crypto.secureZero(u8, &self.x25519_secret_key);
        const zero = [_]u8{0} ** 32;
        assert(std.mem.eql(u8, self.mlkem_secret_key[0..32], &zero));
        assert(std.mem.eql(u8, &self.x25519_secret_key, &zero));
    }
};

/// Server-side `X25519MLKEM1024` encapsulation output (`server_share` and 64-byte `shared_secret`).
pub const HybridEncapsulation = struct {
    server_share: [key_share_bytes]u8,
    shared_secret: [shared_secret_bytes]u8,
};

/// Responder-side `X25519MLKEM1024` encapsulation against `client_share` (`TLS-9`).
pub fn encapsulate_in_place(
    out: *HybridEncapsulation,
    client_share: []const u8,
    mlkem_entropy: [mlkem_entropy_bytes]u8,
    x25519_seed: [x25519_seed_bytes]u8,
) HybridError!void {
    if (client_share.len != key_share_bytes) return error.InvalidKeyShare;

    var ml_ent = mlkem_entropy;
    var x_seed = x25519_seed;
    defer std.crypto.secureZero(u8, &ml_ent);
    defer std.crypto.secureZero(u8, &x_seed);

    const ek: *const [mlkem.public_key_bytes]u8 = client_share[0..mlkem.public_key_bytes];
    const peer_x: [x25519_seed_bytes]u8 =
        client_share[mlkem.public_key_bytes..key_share_bytes].*;

    var encap = mlkem.encapsulate(ek, ml_ent) catch return error.InvalidKeyShare;
    defer std.crypto.secureZero(u8, &encap.shared_secret);

    var x_kp = X25519.KeyPair.generateDeterministic(x_seed) catch return error.InvalidKeyShare;
    defer std.crypto.secureZero(u8, &x_kp.secret_key);
    var x_ss = X25519.scalarmult(x_kp.secret_key, peer_x) catch return error.InvalidKeyShare;
    defer std.crypto.secureZero(u8, &x_ss);

    @memcpy(out.server_share[0..mlkem.ciphertext_bytes], &encap.ciphertext);
    @memcpy(out.server_share[mlkem.ciphertext_bytes..key_share_bytes], &x_kp.public_key);
    @memcpy(out.shared_secret[0..mlkem.shared_secret_bytes], &encap.shared_secret);
    @memcpy(out.shared_secret[mlkem.shared_secret_bytes..shared_secret_bytes], &x_ss);
    assert(out.server_share.len == key_share_bytes);
    assert(out.shared_secret.len == shared_secret_bytes);
}

const testing = std.testing;

fn decode_hex_fixed(comptime n: usize, hex: []const u8) [n]u8 {
    assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

// Recorded cross-implementation X25519MLKEM1024 KATs from `zakura-quic` v3.0.0
// (`src/tls/hybrid/independent_answers.json`, MIT OR Apache-2.0).
const kat_they_dial_dialer_share_hex =
    "573c4c35a94aaa208f78aba5716c1ca863b2feaba01c775e87da562f64cd1ca7" ++
    "72cb540c21c68f1b690ee351b0e9307c797089c7673b3ae501b6021d4441357e" ++
    "888a4ef78869210a06a7badf84be16b3999f06b22ecc3f5d46903ce5b668d32f" ++
    "06491e06f6285a6281649b50696c5fb0c11cbad832ecb3970ef963f157a4ba03" ++
    "0e7d06abbb9604bb117c2ce56fa38a8d4fb2b8cb119a75a642967497578c2007" ++
    "13b688bb15e341a00ec98296f7bc91dc83d0c98c1e062d1ca00fbb11a857702e" ++
    "4a968d0f752c532152600cc3cc43c817d08dcaa33f50619b4e2b0be7575cc0c2" ++
    "326434a568466e08b8ab8647333294757d9c76f0b9c36bdb5d3a7c083f693aff" ++
    "17ce1d2722ab446c32749ba9094841c483345563d2f2b53821a308303a1eb521" ++
    "be827c3dba199960a102930014781b669796e8c99fc2777b2d7453f9e6003ea1" ++
    "29f8fb4981a853d485acce636c7748a00d493efa9a7f08c8a0eda32d343a9375" ++
    "420e0a5b16ede92f4f05299f59b3ec53893eeacdc9995089c1bab4dcb654f281" ++
    "dcb83c041b3735a49c3cbb272078312bb7190dbc0a51789a5ef36cbd7c532928" ++
    "258048342e60979f1b923d5b67797b3ea75772dc152189468f13679d78f0153b" ++
    "31627c980d77c4717e902e0e890d909b8819230bdc110eda75bd48b76abe5b6e" ++
    "ece663ffec8934fa6e377411f3eb6e82d65cf836506d6a05cc005dba13715f4b" ++
    "17a614789b6392386cce081215718c55ae83655410511de8b375f23fa16c01ab" ++
    "c528ea925c2b57563e67430eec5f85b2166c2673a7e187cceaa3fce151dce8cc" ++
    "fc56c55d8c83957cb4763831c7d31e8fb80360085dd9f17282c64e1843b4248a" ++
    "2aedcc7bdf3052c1a7c9d1b38ff06c98bd062b3719aa9ef200ab4ac0f45106d3" ++
    "acc6a69376a5a04919a602e4f8c7edeb6578347f41574ec003be8d856aad7a64" ++
    "c1b31363a39ded0ad036b84b5c97709974b156d9a8cd2091850278d2548f6942" ++
    "cd0485610d789eae2ccd2573bb21a02ca3f9b178ea13a70c34643386f91627bf" ++
    "027d67a17cbd672eed47a903057bc4148d21c306dd14027ac41e1df925ec3a23" ++
    "3243862f350483a9a478caa24217c42ab65e60e628b23233053a972c352ddc95" ++
    "cb5051b4f7ca12a5865a7114864f8405c7ccbbfe143518480eee04968103a186" ++
    "278e4d989847d6838be50b5f5c32bb092817210ed5798c482423c26108e6f245" ++
    "cd9b27e3c7bf7b9704f5692547f17123081fc2da0efc340a51e57c0ae743d244" ++
    "1a81c32e539b4e2de21dfc1a74d4449adeea0328829e8fe94a8ea5058e27a957" ++
    "3bc16615019179a35a5a8675fa10e892c9f18263eadb31638ca6d5794e07d044" ++
    "e3a1ace7ebbce0a82270b83ddb83126866cb0d26449683bf0c71b2588b21a8dc" ++
    "5fa1190d68cc350eb11d84d75d339bc6baa1b04c1375b8a7be279c0356386cb0" ++
    "80a4eabcac93862d9f7ba83b13acd0cab124d5a459c6bb32e12c721a4d361002" ++
    "12365408d58f7bd888bde742b2d67183d35d7d6914ef5aa136140da4e91cca44" ++
    "4b06e4cc2f9783b49900dbcb0d6a4c7bc282429e6197bc0c070b7c78f7c971bf" ++
    "90a5634258c5543a91749ef636b41ddc79018086d1d855ac2cce502370307a69" ++
    "389347924bc0b469511d5a71eb036d8462c27cd72a29c20c60d16348b1a30a48" ++
    "44435121c6924642aa0c8fb327a639a29288610ad1b579457327c94ddf2b43de" ++
    "211479589576a88cea5a4131fab99e251675a065e2bc811535a48b8c20c39411" ++
    "2ee557fbd1ce2ce75d0c2b078ec3ae12a093b8c2726075ab835a4b24970334e1" ++
    "8c34c545640467672b119e08a15836bc653887e0c67adf1071efb72cfec95f27" ++
    "738d59d75f3ad810909977f600af6e0b7e92f9707c745ff24a6be88c27c6296f" ++
    "b41a13b6b795527a5ab56bc7420b1d49875f73f2c70bf5c3e672539d199b1f19" ++
    "1d81b054869bab58bb81d9503f99e73e5f817d8727ac66520100683f96508a19" ++
    "85ac9b1b59bf001d24021f58e8cf89b33d15ea39a5a09019ac48f8cc51b1d081" ++
    "fe2bbe3a7a2a4e79cb3f6aa36be640d0e31113b7848626b5e12a22e61c498624" ++
    "92637808483a5e95830da6fc725811bcf1a80e5bc260f0046595269113569b3e" ++
    "d2136d3b5dbd02aef56587e2798cdb47736d38c3f7b76a8bd09f1bd327984b01" ++
    "978fdd401fd830f51ed9ee72b6521d49c20500937c597bc6f8e66a6c3207507f" ++
    "163d9feae9ca8d29525570c88ea7dbcaf165fcedc916693fdef3cdb75d0dea02";

const kat_they_dial_listener_share_hex =
    "16c9fce88ac3249c420eab05a95ededeccb8dcf118d657e04bc4cb336e9cc507" ++
    "c3fc0aa4392a40902a0dd1dd7d8297029ed162f0a62f11eedbd30d6da079f656" ++
    "d054e2f8c7b926b402e2ab6d68f33b992d429880b43b57552c18604d96b6b703" ++
    "52e0bee0cb83bc00dba3e63e5ca244a7165e55feaabd71644b293740440415e5" ++
    "b61573b46927b319696f8dddd6c6b7b441c3da5f7379756c58ee96be16c94a01" ++
    "09bfbfc52f6014a2259ce84b3a07134a0640de505c08b635b8488c088c4b39bf" ++
    "6ddf477093ad8b14b40887a37210956245e4b09f5585d8c533328b2ed4397431" ++
    "f36d523a8b3da83fd62a721fa30c7787a6e1737d7c2c2dbaf98da87f7222bf17" ++
    "5875d92fb72e715f884e3bf7a3954017e58412f18e2329845058c8e8e52931f7" ++
    "f56d53fb058356767dc045d77fdb05b2a2f723b50f6de55a532b045199275277" ++
    "06a12072c6752bdc566492a00b90b7bd01ff40976e800dfdea967105dd1cc340" ++
    "51c917bffc8f310b70ac23de9591ee50241b6e5cf3b3340c1eb7477b2776b797" ++
    "b94eeaffb3d2e030c2b1ff002e854211f01bef93b296d5c5950e8da22ea3ee14" ++
    "0b87d0dc297dbed71cd47204087b8669de9b2ab0143fab2e376bff80da655198" ++
    "46fb405dd85d6c19225a41cb60eac4ed86b860eb3e82d02d1fa46a4b5efc7f2c" ++
    "eb07fdb6a6b1afba10e660c3f57b511a6e40c94e4e7da20f77d96fdf94d66e5d" ++
    "7d043b777b13ddd50f581d7bc528c071bc6fd7f0b21be2ea8396da5b5992dd67" ++
    "780efe00a73d86a5440539014a8c9d22e9215f6e6c9b41da2a76eba9f5614c59" ++
    "e11807d126d81cb7baba87a6dc7699420a91b6d2cbeb217971723b919ee019da" ++
    "3f727de6b86cb3ee2b76055c55e53ce23862b59ae3936f5c7cf12359d6c0592e" ++
    "caab228f624ba6e326d33852ab78910517a0bfcf64de2240efc6d7bdae048d10" ++
    "0611c294f87157fbbc286d9c59561b348f80117e9feb06ede9c162766a1a5477" ++
    "2e38f2edb5b51196d2071ea90490548c4f8cd5da8bd5b0df054c4f26206c9a1a" ++
    "7d8457c31710ac8f77513b512bd4447930a7188c35506fb13a8784f02494ea5d" ++
    "3ce2148226b6791bdffcad3d01fec06a3b234fc0b5638afa4b5c4e851819f81e" ++
    "a2f470acdf3c8f6ffe846e933d955782f7c0ee706a56b728f8c68c2087aec523" ++
    "0358c672e2e7c628383c429e330624afcc0a9e51048abdc6e423c029eb8bde95" ++
    "3e41fc3ea6a3c41552e318139b464a49b0acaf1dee841f108ad13b9023acaf08" ++
    "a2e388a5a77d307b064714e8585dbd0c861a8fa50e73a105a2c44c3749291c3e" ++
    "a089d5994fb361f18c572d64a6aa470663c4d5c5ae1f8dca0f81c306e3b09d50" ++
    "1b4f33440c8edae89d329c4bdd742dfe2c18112b6d5bddfeda088b9644a7a3d7" ++
    "fcf40367709cd7d5999a68535c1ac101b825b404b92fb0411adcb8436a87c1d3" ++
    "bbcf075913f37d7d0ac857b4ac4796aaa0e62215c8a758aaeab64a3518d53e6c" ++
    "a71eb9b3107c7d111230f73d01132da20b9148ea7ea52f6f9319dee2c113f7a3" ++
    "f8340b256ae0561db38a63a5be9fdc8185055ffeb8f12fcb6d9eb9b30af9ee3d" ++
    "049d2de1224eef2500063876c42a098d5773cccd296e6d57ade0ed24e68c8f1b" ++
    "a73cafb0caa513e60d872b0a404a2c306b251b39bffa151790dd298a1d26591c" ++
    "66fbcee1d33c7f12486c750428a53d8d291a5e39aefc3cb6eae211f9b4f4acf7" ++
    "a3571724766c48a4554c3d7459c4d102aebf9ba10d445b05255148fd639b1d00" ++
    "6cbebd4244f5a0e44abd1a0fa380b8d2aea2ceecd001ec9ca388016880b55120" ++
    "f775db717b0467f5e072ce9dd3139e72b16bb895cf8537c64dcbf15f10c3f12b" ++
    "8c7d17ccd04e53ad31e37e57cf05f214777ebb19470424054eae6d721e32e821" ++
    "623280c3fb8f491de5d321185b795fdc6901df5132d4fd7ac7cba6ad1e5ff3fb" ++
    "49290f63ea6eee5fdcf33593810e450064d7260f28a5a66722dac7156145bb1f" ++
    "a02fdeefc23a79d932add705da76cfb50ee44cd5e5e7402567559bdf2b34a781" ++
    "5dbbf6a41e571b9191af9d70c8f3dfe8cd7a88dddf606270fb92323d0ebda264" ++
    "4afacc494696e2d77b421efaa57917bc6c691734a092acc723490dcb01b3a3de" ++
    "9aae4e3203e5147b5a5e50b7570e902c4fdff87891dffe9821cdbb7b05327925" ++
    "6faccc4d36485310f103982817de817a1390f961f36e852d51b08797660b5f8a" ++
    "b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c";

const kat_they_dial_secret_hex =
    "d763a7a07f7348fbfeef95280194d3f2feda9178cecdd666b4caf165834db511" ++
    "bc714a51d8755d1d9fa3e4addf8893df357afab8fc470aef99f4577f89484f5b";

const kat_they_listen_dialer_share_hex =
    "a4f7b97dab1c6e8cab32f125944b1b6f7bafaf1b46d5cc4408035b9f6b49a082" ++
    "8f295a3cc5156447b9048135ca698650e814388769986f22631f9841ec8b36d3" ++
    "a3552e536b0c1848cf384e4713a58e7812a17b6f7800053e198963e39bd008ae" ++
    "75978459780479ea14527096b20914d9566917019fcf267bd3264f6ce7170b27" ++
    "6e65e92386c258738b37799a87bd2a173b6064255434683b5639f74c3c4bc1e1" ++
    "88aa39338c40ab0207830cbe2a675c6511b3a1a59ec7ab3511afc6f77df3375f" ++
    "a507bb0951aee3d497844b735c51942db22beb4c1a74d24900ca8c6b16309a39" ++
    "b45f8b8cdaf5188a184b92d4253bb3c1f2826147cc05fa0c0fb8a1c462b91bfd" ++
    "8435c2f048623111e542beb3255987a0782862348059ca82d91d021c62c4c979" ++
    "1b607aee43898b971dd810935951bc81804040b5c22e1a30e5a088126b802481" ++
    "311ebaa0460423b46b784018563b547f60e80833f07e9d0c025ff946f2f5ae0e" ++
    "57b41d50c585b8ca90c704ee386fe3da6070010e23e27e7e35531fda509c4b93" ++
    "eaa74fe7faba6fd2bb8d308eff74809a84b254028adb83c5c9b88ab6135d4907" ++
    "aa1c983604185feeea63adc856011bb67c63bfb0c0bf3e1c8b70a98978372ade" ++
    "e0bc9aeb1d401a3c08859bbd928be96a3ef767a08a36ccfb0aace1c0a5f07858" ++
    "9f185a54c131700521c0c2baf521086dba5121f74258723e627848018c1e6248" ++
    "80dc9b1e1a80b2e9f5b1d000b8e6b0c39b6a5596eb2d5d7887de9579e855afe3" ++
    "183a81660824264daf08cc354822de9222a8cb97cf557d0b7cc96114880571a1" ++
    "325c48d0f4573419cec049234b32760b3a3de22b9cca4230e2ebb1a0e8bc93f8" ++
    "bbd74a4fe8d9bff727a299785e172451bc8cb20d9a7a1cb8c32209b9429b0b3c" ++
    "96cc3dc118da004cb438a489e94d5949b56f1608b23c6edaa5cef19c30cf4b1c" ++
    "f534324a3466078a9f05b7bf0a86289edbc8ee2a67b899769ec77a00144c1b89" ++
    "387e120e2eb3cbc7151cebbc87a7e2966c8837e0a96baf061dac3c3a23251f2a" ++
    "9ab90db7bd3d0b73de96000c5c638639731c20b9bc78b56c94ce2ce9b31c06bc" ++
    "f0b676012760327b039e85b468451293c539f98c8c05771fd0040ac4dc805eab" ++
    "6ec72a496f6a4c1c2012889ca954229567570c1f566a21fc84daa4b752620b5a" ++
    "d198274a522e12bfdec519df039de3595f5ab935f508c0cc88ce67026f1b705b" ++
    "e8f46b4922797ab171485578ce38556f10acc1f74edca0748d6892197a6a6db2" ++
    "43a8d07ee4a10b12fa71a354018c07196ea40f47c112624799667972de042970" ++
    "550ca432436e936c89762c33d4af7e94327a7c26d77a32f8702a747b783bc60f" ++
    "d9283a5ea331289b73bb968e54d32d4035498d9316b46b826595c0ca27a718f2" ++
    "136e2c982f50a65f358900c9669eca3f5909c55ae4b513d539f8db7045b3a6c0" ++
    "d9b521b131099048a89b5912c3606a456b7777b0f7c185f0bc2b25d9c02e864d" ++
    "b6e10af7805727332d1677ce7360cca6381d2d2c2a08bb7d283473d6592477c2" ++
    "96cb43191a3b56cfda4daa7238dadccc9a82581d7ccf9f05883af218175359a3" ++
    "373116cc3ddaf72fd7f4a842817e675c98c220283d9c63ceb781cacc556ee595" ++
    "c9da91253223ba3837baf8c61cd942dd7a48fce307bb72a1ed4c22797537cae4" ++
    "9840735f0b16a1e611a40066125ad864ced8761514744f594f862022b5ea3c1e" ++
    "9823abbc4d4704ad2403cde51a8f6e6c21dd90cdb91261d6e7a74ba60ff4ab03" ++
    "247ac702a96bd2c698eb994e66faac01052e3341295e0bbac89580b50563b639" ++
    "b27230b9a8992833cc34a5b26ceb939dc5c88fa30b3b6ac84df92c9fef60a686" ++
    "62895f14cd8936362b59b44d16b2f07b2f1074895dd0c7a6528e78887c46a26c" ++
    "363c1fe47b1381747be2a949c1f57f4ea4ba0ef8ced8ac829b57559a814b1340" ++
    "0d0a59317b43996da8355f5b65747a3e5ef31a8d2b1385271a3fe48283cc5136" ++
    "540bb9db8a9699b6b3b6947923201bd5b16bf480317b42b02463e5a6a8262647" ++
    "883119afa93ec550c0d9381b749657e5ea3d6c243d30b319c73cbc18e5c8f382" ++
    "1d1f111cc159bf94eb314e58b2df00b431b622e0f72b229bc30ca515d3b3c170" ++
    "6c66b754b3e85c47b85b82a4b75b59222f4c059fd1b1886df828839001533bba" ++
    "c95536ce4d041d2475a41c7ab45ca2a7bec3f10fbd504fa8aebe4c21f8dacf88" ++
    "b0d08f35b4683381489afb32825e59152d47d19bc9e050d6d5a954984c9d1e2c";

const kat_they_listen_listener_share_hex =
    "d56768775ec2dc75ae735bd176f53f1df41bdf94abea7b2e87c4c23913a98096" ++
    "d61ac97892b16ac1656ce7193908b670cb6a3e476802c86665b613583a7ecd66" ++
    "a3ad693a083d6a6a68adbb464fd17319db7c9e02ebdaf8d3090fc5ea8d999e12" ++
    "39b3311b8c01ad41b881b429db7e9b1aa95886b8d0d5938ddc78f98d6f1ce32b" ++
    "81741b8c8f90fd34389d372591ef04f313e360c9e74af1b68b383b1fef2d0193" ++
    "8eeed9582c2d9f06557f8921e429564db12853380a44dc39b0d60a1d4dd7d3bb" ++
    "4a18e7c4d35cdfe05975c01670a5f1fd0d4678c4f3b90e69f43f057b4bdff189" ++
    "50fcf8a1776fa8fc5c382279829e887ce4f2fac9b711ed9edc7cab8aefafbfaa" ++
    "e0eb8b55f5b7e27264ebdba026323d0fec784e5432ad03627b81b3b0c39a9472" ++
    "9fe215d25defad5cd0bb2501540b937aedf447fead5ef54a797009a9b1069a87" ++
    "429f2af8337303b4003039af48a33209d9e80b4bdeb82f0c2d76c818e43c21c7" ++
    "61b8391fe510086280678abcf6c8d4855068d749232ef346fda8e34ed60240c2" ++
    "a3477fb673bbfa1377af86bcf11541cd46fdd83f12b98800345d4a7b6ccbe490" ++
    "880aab9505b4c2e47ab0ac336f3465c215fc8f46e2e7172b1760c8c0d09ee64c" ++
    "e23975833742ab45655b1f0c750ddc03a228bc6649029f850a460e1d754af9d5" ++
    "d7d76589a30acb72c99590231d98ffe2a9ab0d8d6d3cfc6504d00ea0886cf0c0" ++
    "bb676cb2aa5cc9b9313200083cf6b0de2db5703fa1c105e0be24db9993a6f45c" ++
    "185e1c73e3d7663ec4feb796bfd2fed4a2ed6f59891ec135ed3a202b5e057943" ++
    "553832856f92b0ecb1e851fe2e8414a730ea3e257007554fee7d21971296ec34" ++
    "c249ccfc84764c2f04182ae37f7dceb152e9afe7b202af81a8448d499593c229" ++
    "eeb07ccb828c9b664fd86d9691a1349364e4d2bd8719be3b01531e05a0737e67" ++
    "e8ebdec49615fa6a1097e3150a30ad7910a6647546f702d6b3dbe8e53efd87c9" ++
    "fbef9080abf31cc2a393af0c40acbc1800c5824ea80ba8bb227dbe1ae65ceac1" ++
    "05489ce9d66cae9033e4f713ccd1f337af0cc3c730dce8cae9830f20240543ba" ++
    "88759a078169e8d1bad6e85f0f22a3a59923ab940e58414cda447be60de1e2f6" ++
    "3dc6c89c8eb8a2ee8e0a8099610efc9514ebbff30e3aafe0f7b7bbcbec57c3a9" ++
    "739b76d605dd2e91be33b5528612ca87c1ef0ddc7c125af81491e997ef0a109f" ++
    "c1c7934351729d99d7f01779cfd35e2cc05cde88cb40857c1d405a597285cbc5" ++
    "5653bbefa61f13f6e8b45500967afc88b0549868b200cac024bac67eb6cb6958" ++
    "f9d83ee9113f3c739b6fc3249edfc390bffe076180eb64446f0e5413bcd4f18c" ++
    "0f8c1dcf179c4280fdea8ce4368c38126ae0510d1418af4ea9fb0c9d5f8a996d" ++
    "d8ea05a12d4335ab6d6ba3cef13d696f533690ec921794f45fdd2c76e7d9d6d8" ++
    "1c77eed70db32be06995cca879e276983c313ff33898fcb5f8311b11a3309c36" ++
    "4825f2aded8339c4430b437b2cd6ddfa6af655015b06200ccb1cb342ef058191" ++
    "1eb13e591d9018703574cb3e7940f15f38fe071e44b99da60b42e41c8ec1a7e1" ++
    "33e8b491c04e9c8f6262a350d83d4287652dd3cc4fca0c5b889c6ae910a9836a" ++
    "f19afe859448b4c096846f231fd363ebb0f9d89756da0ca8e91f87dc575dbc5d" ++
    "084e027d536a6bfc551992f89c9caf74f64e8bb43fe78ae673a6190766bcf5a4" ++
    "b00c8fac29192c1b2bef920d74f1e59d78771952d6aa3b24a3d58442bd85dcca" ++
    "1653d5a71fd19fa23849f758189837e7d1601f380db4f2c8a2db9fdb1b133fcc" ++
    "df1498a546761bbb3580f99130861c19f7beac70fdff1d6a412931e26fa527ff" ++
    "7e7fe8385a34e326a22f97dc0339efba2431e3d4256b28d1d268b3d5b93825a1" ++
    "b8e9b62515fb9c070434af884c8da809c524edaf43667a3898bde45cfa2e9d43" ++
    "3279e128e3acd25d2a9b80aaedf0e3a09a071e5d3297bdc20dff5ab0ea8cc4e6" ++
    "030c81632b5290d5a4f0a9d9fbca54e6bd8d142eb4e1471f30b0e93955e7988d" ++
    "2a578dc31ca77069fabe5031f21e8abeb9a87ea39b0a3f72826c568730952dd0" ++
    "001fb5c9597ae87f91298848d117d2d3e6dbed80cb8e355b798dff3293508978" ++
    "07e1a48f13552039083d4e97bc4c2024854f678ccd0ed9289100343c26f34b7c" ++
    "6dd5f4797cface8c37f087232ac5b688c983afe06c9eb3250d5c4c9e063eea97" ++
    "c4babc1406ab4df46272800af2b40f95ace0ef973f9da927b4f2052b84d7e856";

const kat_they_listen_secret_hex =
    "a5f38262073e072165a6df18bf93ff784e8287a6250fa09baaf4bc75e696d332" ++
    "800ac3209de46f5a37c308e867f72ff669805b015102505ebb39a15c38812c53";

test "X25519MLKEM1024 matches zakura-quic independent_answers.json KATs byte-for-byte" {
    // 1. theyListen: we act as dialer with ML-KEM seed = [0x42]*64 and X25519 scalar = [0x5a]*32.
    var dialer: HybridKeyExchange = undefined;
    try dialer.init_in_place([_]u8{0x42} ** mlkem_seed_bytes, [_]u8{0x5a} ** x25519_seed_bytes);
    const exp_dialer_share = decode_hex_fixed(key_share_bytes, kat_they_listen_dialer_share_hex);
    try testing.expectEqualSlices(u8, &exp_dialer_share, &dialer.client_share);

    const peer_listener_share = decode_hex_fixed(
        key_share_bytes,
        kat_they_listen_listener_share_hex,
    );
    const exp_listen_secret = decode_hex_fixed(shared_secret_bytes, kat_they_listen_secret_hex);
    const got_listen_secret = try dialer.complete(&peer_listener_share);
    try testing.expectEqualSlices(u8, &exp_listen_secret, &got_listen_secret);
    // Secret keys were scrubbed immediately by complete().
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), dialer.mlkem_secret_key[0..32]);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &dialer.x25519_secret_key);

    // 2. theyDial: act as listener with ML-KEM entropy = [0x42]*32 and X25519 scalar = [0x5a]*32.
    const peer_dialer_share = decode_hex_fixed(key_share_bytes, kat_they_dial_dialer_share_hex);
    const exp_listener_share = decode_hex_fixed(
        key_share_bytes,
        kat_they_dial_listener_share_hex,
    );
    const exp_dial_secret = decode_hex_fixed(shared_secret_bytes, kat_they_dial_secret_hex);
    var encap: HybridEncapsulation = undefined;
    try encapsulate_in_place(
        &encap,
        &peer_dialer_share,
        [_]u8{0x42} ** mlkem_entropy_bytes,
        [_]u8{0x5a} ** x25519_seed_bytes,
    );
    try testing.expectEqualSlices(u8, &exp_listener_share, &encap.server_share);
    try testing.expectEqualSlices(u8, &exp_dial_secret, &encap.shared_secret);
}

test "X25519MLKEM1024 negative checks: bad lengths, low-order X25519, and ML-KEM implicit reject" {
    var kx: HybridKeyExchange = undefined;
    try kx.init_in_place([_]u8{0x11} ** mlkem_seed_bytes, [_]u8{0x22} ** x25519_seed_bytes);

    var encap: HybridEncapsulation = undefined;
    try encapsulate_in_place(
        &encap,
        &kx.client_share,
        [_]u8{0x33} ** mlkem_entropy_bytes,
        [_]u8{0x44} ** x25519_seed_bytes,
    );

    // Wrong share lengths fail closed.
    try testing.expectError(error.InvalidKeyShare, kx.complete(encap.server_share[0..1599]));
    try testing.expectError(
        error.InvalidKeyShare,
        encapsulate_in_place(
            &encap,
            kx.client_share[0..32],
            [_]u8{0x33} ** mlkem_entropy_bytes,
            [_]u8{0x44} ** x25519_seed_bytes,
        ),
    );

    // Re-init after complete() wiped keys; verify low-order all-zero X25519 half is rejected.
    try kx.init_in_place([_]u8{0x11} ** mlkem_seed_bytes, [_]u8{0x22} ** x25519_seed_bytes);
    var bad_x_share = encap.server_share;
    @memset(bad_x_share[mlkem.ciphertext_bytes..key_share_bytes], 0);
    try testing.expectError(error.InvalidKeyShare, kx.complete(&bad_x_share));

    // Tampered ML-KEM ciphertext triggers FIPS 203 implicit rejection (secret differs from server).
    try kx.init_in_place([_]u8{0x11} ** mlkem_seed_bytes, [_]u8{0x22} ** x25519_seed_bytes);
    var tampered_ct = encap.server_share;
    tampered_ct[0] ^= 0x01;
    const rejected_ss = try kx.complete(&tampered_ct);
    try testing.expect(!std.mem.eql(u8, rejected_ss[0..32], encap.shared_secret[0..32]));
    try testing.expectEqualSlices(u8, encap.shared_secret[32..64], rejected_ss[32..64]);
}
