//! Compact live-only RAM arena (`LiveCoin` 32 B + live-only `LiveAddr` 64 B + bucket heads)
//! for exact spend resolution and `O(live)` `getaddressutxos` / `O(1)` live balance queries.
//!
//! Key invariants (committee-verified):
//! - Zero-balance historical addresses consume 0 bytes in `live_addrs`; an entry is freed
//!   strictly when `utxo_count == 0` (NOT `balance == 0`, preserving zero-valued UTXOs).
//! - Unaddressed spendable coins (`addr_slot == unaddressed_slot`) stay in the outpoint hash
//!   table so spends resolve accurately and `total_live_balance` matches `utxo_stats`.
//! - Hash-collision probes (`max_op_probes`, `max_addr_probes`) are bounded independently
//!   from legitimate per-address UTXO fan-out in the doubly-linked coin list.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const addr = @import("../../chain/root.zig").address;
const t = @import("types.zig");

pub const SpentCoin = struct {
    key: ?addr.AddrKey,
    tx_ord: u32,
    vout: u32,
    value_zat: u64,
    txid_tag: u16,
};

pub const LiveArena = struct {
    op_heads: []u32,
    addr_heads: []u32,
    coins: []t.LiveCoin,
    addrs: []t.LiveAddr,
    salt: u64,
    op_mask: u32,
    addr_mask: u32,
    coin_used: u32 = 0,
    coin_live: u32 = 0,
    coin_free: u32 = t.none,
    addr_used: u32 = 0,
    addr_live: u32 = 0,
    addr_free: u32 = t.none,
    unaddressed_count: u32 = 0,
    unaddressed_balance: u64 = 0,
    total_live_balance: u64 = 0,

    pub fn init(storage: t.Storage, salt: u64) LiveArena {
        assert(std.math.isPowerOfTwo(storage.op_heads.len));
        assert(std.math.isPowerOfTwo(storage.addr_heads.len));
        @memset(storage.op_heads, t.none);
        @memset(storage.addr_heads, t.none);
        return .{
            .op_heads = storage.op_heads,
            .addr_heads = storage.addr_heads,
            .coins = storage.live_coins,
            .addrs = storage.live_addrs,
            .salt = salt,
            .op_mask = @as(u32, @intCast(storage.op_heads.len)) - 1,
            .addr_mask = @as(u32, @intCast(storage.addr_heads.len)) - 1,
        };
    }

    pub fn clear(self: *LiveArena) void {
        assert(self.coin_used <= self.coins.len);
        assert(self.addr_used <= self.addrs.len);
        @memset(self.op_heads, t.none);
        @memset(self.addr_heads, t.none);
        self.coin_used = 0;
        self.coin_live = 0;
        self.coin_free = t.none;
        self.addr_used = 0;
        self.addr_live = 0;
        self.addr_free = t.none;
        self.unaddressed_count = 0;
        self.unaddressed_balance = 0;
        self.total_live_balance = 0;
    }

    /// Inserts a newly created transparent output into the live outpoint + address indexes.
    pub fn insert_coin(
        self: *LiveArena,
        txid: *const c.Hash,
        tx_ord: u32,
        vout: u32,
        value_zat: u64,
        key_opt: ?addr.AddrKey,
    ) t.Error!void {
        assert(value_zat <= @as(u64, @intCast(c.max_money)));
        const coin_slot = try self.alloc_coin_slot();
        const op_bucket = self.op_bucket_of(txid, vout);
        const tag = t.txid_tag13(self.salt, txid);

        const addr_slot: u32 = if (key_opt) |key|
            self.find_or_insert_addr(key) catch |err| {
                self.free_coin_slot(coin_slot);
                return err;
            }
        else
            t.unaddressed_slot;

        const coin = &self.coins[coin_slot - 1];
        coin.* = .{
            .tx_ord = tx_ord,
            .vout = vout,
            .value_and_tag = t.LiveCoin.pack_value(value_zat, tag),
            .addr_slot = addr_slot,
            .next_op = self.op_heads[op_bucket],
            .next_addr = t.none,
            .prev_addr = t.none,
        };
        self.op_heads[op_bucket] = coin_slot;
        self.link_coin_to_addr(coin_slot, addr_slot, value_zat);
        self.coin_live += 1;
        self.total_live_balance += value_zat;
        assert(self.coin_live <= self.coin_used);
    }

    /// Resolves and removes a spent outpoint using exact 32-byte txid lookup via `txid_lookup`.
    /// `txid_lookup` must provide `fn get_txid(*const anytype, tx_ord: u32) t.Error!c.Hash`.
    pub fn spend_coin(
        self: *LiveArena,
        prev_txid: *const c.Hash,
        prev_vout: u32,
        txid_ctx: anytype,
    ) t.Error!SpentCoin {
        assert(self.coin_live <= self.coin_used);
        const op_bucket = self.op_bucket_of(prev_txid, prev_vout);
        const want_tag = t.txid_tag13(self.salt, prev_txid);
        var prev_slot: u32 = t.none;
        var cur: u32 = self.op_heads[op_bucket];
        var probes: u32 = 0;

        while (cur != t.none) : (probes += 1) {
            if (probes >= t.max_op_probes) return error.ProbeLimit;
            const coin = self.coins[cur - 1];
            if (coin.vout == prev_vout and coin.txid_tag() == want_tag) {
                const candidate_txid = try txid_ctx.get_txid(coin.tx_ord);
                if (std.mem.eql(u8, &candidate_txid, prev_txid)) {
                    const out = self.unlink_and_free_coin(op_bucket, prev_slot, cur);
                    assert(out.vout == prev_vout);
                    return out;
                }
            }
            prev_slot = cur;
            cur = coin.next_op;
        }
        return error.MissingOutpoint;
    }

    /// Removes a specific created coin during LIFO reorg unwind (exact `(tx_ord, vout)` match).
    pub fn remove_created_coin(
        self: *LiveArena,
        txid: *const c.Hash,
        tx_ord: u32,
        vout: u32,
    ) t.Error!void {
        assert(self.coin_live > 0);
        const op_bucket = self.op_bucket_of(txid, vout);
        var prev_slot: u32 = t.none;
        var cur: u32 = self.op_heads[op_bucket];
        var probes: u32 = 0;
        while (cur != t.none) : (probes += 1) {
            if (probes >= t.max_op_probes) return error.ProbeLimit;
            const coin = self.coins[cur - 1];
            if (coin.tx_ord == tx_ord and coin.vout == vout) {
                _ = self.unlink_and_free_coin(op_bucket, prev_slot, cur);
                assert(self.coin_live <= self.coin_used);
                return;
            }
            prev_slot = cur;
            cur = coin.next_op;
        }
        return error.MissingOutpoint;
    }

    /// Returns O(1) current confirmed live balance in zatoshis for `key`.
    pub fn live_balance_of(self: *const LiveArena, key: addr.AddrKey) t.Error!u64 {
        assert(key.is_valid());
        const slot = (try self.find_addr_slot(key)) orelse return 0;
        const entry = self.addrs[slot - 1];
        assert(entry.active == 1 and entry.utxo_count > 0);
        return entry.balance;
    }

    /// Appends all live UTXOs belonging to `key` into `out[count.*..]`.
    /// Note: walks the doubly-linked per-address chain (`O(live UTXOs)`), never tripping
    /// hash-collision probe limits even on addresses holding hundreds of thousands of UTXOs.
    pub fn collect_utxos(
        self: *const LiveArena,
        key: addr.AddrKey,
        txid_ctx: anytype,
        block_height_ctx: anytype,
        out: []t.UtxoHit,
        count: *u32,
    ) t.Error!void {
        assert(key.is_valid());
        assert(count.* <= out.len);
        const slot = (try self.find_addr_slot(key)) orelse return;
        const entry = self.addrs[slot - 1];
        var cur = entry.first_coin;
        var visited: u32 = 0;
        while (cur != t.none) : (visited += 1) {
            assert(visited <= entry.utxo_count);
            if (count.* >= out.len) return error.ResponseTooLarge;
            const coin = self.coins[cur - 1];
            const txid = try txid_ctx.get_txid(coin.tx_ord);
            const height = try block_height_ctx.height_of_tx_ord(coin.tx_ord);
            out[count.*] = .{
                .key = key,
                .txid = txid,
                .tx_ord = coin.tx_ord,
                .vout = coin.vout,
                .value_zat = coin.value_zat(),
                .height = height,
            };
            count.* += 1;
            cur = coin.next_addr;
        }
        assert(visited == entry.utxo_count);
    }

    fn op_bucket_of(self: *const LiveArena, txid: *const c.Hash, vout: u32) u32 {
        assert(self.op_mask + 1 == self.op_heads.len);
        const idx: u32 = @intCast(t.outpoint_hash(self.salt, txid, vout) & self.op_mask);
        assert(idx < self.op_heads.len);
        return idx;
    }

    fn addr_bucket_of(self: *const LiveArena, key: addr.AddrKey) u32 {
        assert(key.is_valid());
        const idx: u32 = @intCast(key.hash(self.salt) & self.addr_mask);
        assert(idx < self.addr_heads.len);
        return idx;
    }

    fn find_addr_slot(self: *const LiveArena, key: addr.AddrKey) t.Error!?u32 {
        assert(key.is_valid());
        const bucket = self.addr_bucket_of(key);
        var cur = self.addr_heads[bucket];
        var probes: u32 = 0;
        while (cur != t.none) : (probes += 1) {
            if (probes >= t.max_addr_probes) return error.ProbeLimit;
            const entry = self.addrs[cur - 1];
            if (entry.key.eql(key)) {
                assert(entry.active == 1);
                return cur;
            }
            cur = entry.next_bucket;
        }
        return null;
    }

    fn find_or_insert_addr(self: *LiveArena, key: addr.AddrKey) t.Error!u32 {
        assert(key.is_valid());
        if (try self.find_addr_slot(key)) |existing| return existing;
        const slot = try self.alloc_addr_slot();
        const bucket = self.addr_bucket_of(key);
        self.addrs[slot - 1] = .{
            .key = key,
            .active = 1,
            .utxo_count = 0,
            .first_coin = t.none,
            .next_bucket = self.addr_heads[bucket],
            .balance = 0,
        };
        self.addr_heads[bucket] = slot;
        self.addr_live += 1;
        assert(self.addr_live <= self.addr_used);
        return slot;
    }

    fn link_coin_to_addr(self: *LiveArena, coin_slot: u32, addr_slot: u32, value_zat: u64) void {
        assert(coin_slot != t.none and coin_slot <= self.coin_used);
        if (addr_slot == t.unaddressed_slot) {
            self.unaddressed_count += 1;
            self.unaddressed_balance += value_zat;
            return;
        }
        assert(addr_slot != t.none and addr_slot <= self.addr_used);
        var entry = &self.addrs[addr_slot - 1];
        const old_head = entry.first_coin;
        self.coins[coin_slot - 1].next_addr = old_head;
        self.coins[coin_slot - 1].prev_addr = t.none;
        if (old_head != t.none) {
            self.coins[old_head - 1].prev_addr = coin_slot;
        }
        entry.first_coin = coin_slot;
        entry.utxo_count += 1;
        entry.balance += value_zat;
    }

    fn unlink_and_free_coin(
        self: *LiveArena,
        op_bucket: u32,
        prev_op_slot: u32,
        coin_slot: u32,
    ) SpentCoin {
        assert(coin_slot != t.none and self.coin_live > 0);
        const coin = self.coins[coin_slot - 1];
        if (prev_op_slot == t.none) {
            self.op_heads[op_bucket] = coin.next_op;
        } else {
            self.coins[prev_op_slot - 1].next_op = coin.next_op;
        }

        const value = coin.value_zat();
        var key_opt: ?addr.AddrKey = null;
        if (coin.addr_slot == t.unaddressed_slot) {
            assert(self.unaddressed_count > 0);
            self.unaddressed_count -= 1;
            self.unaddressed_balance -= value;
        } else {
            key_opt = self.unlink_coin_from_addr(coin, value);
        }

        self.free_coin_slot(coin_slot);
        self.coin_live -= 1;
        self.total_live_balance -= value;
        assert(self.coin_live <= self.coin_used);
        return .{
            .key = key_opt,
            .tx_ord = coin.tx_ord,
            .vout = coin.vout,
            .value_zat = value,
            .txid_tag = coin.txid_tag(),
        };
    }

    fn unlink_coin_from_addr(
        self: *LiveArena,
        coin: t.LiveCoin,
        value: u64,
    ) addr.AddrKey {
        assert(coin.addr_slot != t.none and coin.addr_slot <= self.addr_used);
        var entry = &self.addrs[coin.addr_slot - 1];
        assert(entry.active == 1 and entry.utxo_count > 0);
        const key = entry.key;

        if (coin.prev_addr == t.none) {
            entry.first_coin = coin.next_addr;
        } else {
            self.coins[coin.prev_addr - 1].next_addr = coin.next_addr;
        }
        if (coin.next_addr != t.none) {
            self.coins[coin.next_addr - 1].prev_addr = coin.prev_addr;
        }
        entry.utxo_count -= 1;
        entry.balance -= value;

        // Free address strictly when utxo_count == 0 (never on balance == 0 alone!).
        if (entry.utxo_count == 0) {
            assert(entry.balance == 0 and entry.first_coin == t.none);
            self.unlink_and_free_addr(coin.addr_slot, key);
        }
        return key;
    }

    fn unlink_and_free_addr(self: *LiveArena, addr_slot: u32, key: addr.AddrKey) void {
        assert(addr_slot != t.none and self.addr_live > 0);
        const bucket = self.addr_bucket_of(key);
        var prev: u32 = t.none;
        var cur = self.addr_heads[bucket];
        var steps: u32 = 0;
        while (cur != t.none) : (steps += 1) {
            assert(steps < t.max_addr_probes);
            if (cur == addr_slot) {
                const next = self.addrs[cur - 1].next_bucket;
                if (prev == t.none) {
                    self.addr_heads[bucket] = next;
                } else {
                    self.addrs[prev - 1].next_bucket = next;
                }
                self.addrs[cur - 1].active = 0;
                self.addrs[cur - 1].next_bucket = self.addr_free;
                self.addr_free = cur;
                self.addr_live -= 1;
                return;
            }
            prev = cur;
            cur = self.addrs[cur - 1].next_bucket;
        }
        unreachable;
    }

    fn alloc_coin_slot(self: *LiveArena) t.Error!u32 {
        assert(self.coin_used <= self.coins.len);
        if (self.coin_free != t.none) {
            const slot = self.coin_free;
            self.coin_free = self.coins[slot - 1].next_op;
            assert(slot >= 1 and slot <= self.coin_used);
            return slot;
        }
        if (self.coin_used >= self.coins.len) return error.CapacityExceeded;
        self.coin_used += 1;
        assert(self.coin_used <= self.coins.len);
        return self.coin_used;
    }

    fn free_coin_slot(self: *LiveArena, slot: u32) void {
        assert(slot >= 1 and slot <= self.coin_used);
        self.coins[slot - 1].next_op = self.coin_free;
        self.coin_free = slot;
        assert(self.coin_free == slot);
    }

    fn alloc_addr_slot(self: *LiveArena) t.Error!u32 {
        assert(self.addr_used <= self.addrs.len);
        if (self.addr_free != t.none) {
            const slot = self.addr_free;
            self.addr_free = self.addrs[slot - 1].next_bucket;
            assert(slot >= 1 and slot <= self.addr_used);
            return slot;
        }
        if (self.addr_used >= self.addrs.len) return error.CapacityExceeded;
        self.addr_used += 1;
        assert(self.addr_used <= self.addrs.len);
        return self.addr_used;
    }
};
