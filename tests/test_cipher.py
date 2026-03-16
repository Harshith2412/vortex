"""
tests/test_cipher.py — VORTEX-SC block cipher unit tests
"""
import unittest
import os


class TestKeySchedule(unittest.TestCase):

    def setUp(self):
        from vortex.core.key_schedule import KeySchedule
        self.KeySchedule = KeySchedule
        self.key_512 = os.urandom(64)

    def test_produces_24_round_keys(self):
        ks = self.KeySchedule(self.key_512)
        self.assertEqual(len(ks.round_keys), 24)

    def test_each_round_key_is_256_bits(self):
        ks = self.KeySchedule(self.key_512)
        for rk in ks.round_keys:
            self.assertEqual(len(rk), 32)

    def test_round_keys_are_distinct(self):
        ks = self.KeySchedule(self.key_512)
        self.assertEqual(len(set(ks.round_keys)), 24)

    def test_deterministic(self):
        key = os.urandom(64)
        self.assertEqual(self.KeySchedule(key).round_keys,
                         self.KeySchedule(key).round_keys)

    def test_different_keys_give_different_schedules(self):
        self.assertNotEqual(self.KeySchedule(os.urandom(64)).round_keys,
                            self.KeySchedule(os.urandom(64)).round_keys)

    def test_rejects_wrong_key_size(self):
        from vortex.exceptions import VortexKeySizeError
        with self.assertRaises(VortexKeySizeError):
            self.KeySchedule(os.urandom(32))


class TestSBox(unittest.TestCase):

    def setUp(self):
        from vortex.core.sbox import SBox
        self.sbox = SBox()

    def test_bijective(self):
        outputs = [self.sbox.sub(i) for i in range(256)]
        self.assertEqual(sorted(outputs), list(range(256)))

    def test_no_fixed_points(self):
        for i in range(256):
            self.assertNotEqual(self.sbox.sub(i), i, f"Fixed point at {i}")

    def test_inverse_is_correct(self):
        for i in range(256):
            self.assertEqual(self.sbox.inv_sub(self.sbox.sub(i)), i)

    def test_nonlinearity_not_affine(self):
        found = False
        for a in range(1, 32):
            for b in range(1, 32):
                if self.sbox.sub(a ^ b) != (self.sbox.sub(a) ^ self.sbox.sub(b)):
                    found = True
                    break
            if found:
                break
        self.assertTrue(found, "S-box appears to be linear")

    def test_max_differential_probability(self):
        max_count = 0
        for d_in in range(1, 256):
            counts: dict[int, int] = {}
            for x in range(256):
                d_out = self.sbox.sub(x) ^ self.sbox.sub(x ^ d_in)
                counts[d_out] = counts.get(d_out, 0) + 1
            max_count = max(max_count, max(counts.values()))
        self.assertLessEqual(max_count, 4, f"DDT max entry {max_count} too high")


class TestMDSMatrix(unittest.TestCase):

    def setUp(self):
        from vortex.core.mds import MDSMatrix
        self.mds = MDSMatrix()

    def test_output_length(self):
        out = self.mds.multiply(bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        self.assertEqual(len(out), 8)

    def test_invertible(self):
        row = bytes(range(8))
        self.assertEqual(self.mds.inverse_multiply(self.mds.multiply(row)), row)

    def test_branch_number_at_least_5(self):
        min_branch = 256
        for x_int in range(1, 10_001):
            x = (x_int & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
            if not any(x):
                continue
            mx = self.mds.multiply(x)
            wt_x  = sum(b != 0 for b in x)
            wt_mx = sum(b != 0 for b in mx)
            min_branch = min(min_branch, wt_x + wt_mx)
            if min_branch <= 1:
                break
        self.assertGreaterEqual(min_branch, 5, f"MDS branch number {min_branch} < 5")


class TestVortexSCCipher(unittest.TestCase):

    def setUp(self):
        from vortex.core.cipher import VortexSC
        self.VortexSC = VortexSC
        self.key = os.urandom(64)

    def test_encrypt_decrypt_roundtrip(self):
        cipher = self.VortexSC(self.key)
        block  = os.urandom(32)
        self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(block)), block)

    def test_output_differs_from_input(self):
        cipher = self.VortexSC(self.key)
        block  = os.urandom(32)
        self.assertNotEqual(cipher.encrypt_block(block), block)

    def test_different_keys_different_output(self):
        block = os.urandom(32)
        ct1   = self.VortexSC(os.urandom(64)).encrypt_block(block)
        ct2   = self.VortexSC(os.urandom(64)).encrypt_block(block)
        self.assertNotEqual(ct1, ct2)

    def test_avalanche_effect(self):
        """Flipping 1 bit should flip ~50% of output bits — tested over 10 blocks."""
        cipher   = self.VortexSC(self.key)
        max_diff = 0
        for _ in range(10):
            block     = os.urandom(32)
            ct_ref    = cipher.encrypt_block(block)
            flip      = bytearray(block)
            flip[0]  ^= 0x01
            ct_flip   = cipher.encrypt_block(bytes(flip))
            bits      = sum(bin(a ^ b).count("1") for a, b in zip(ct_ref, ct_flip))
            max_diff  = max(max_diff, bits)
        self.assertGreater(max_diff, 64,
            f"Avalanche too weak: max {max_diff}/256 over 10 blocks")
        self.assertLess(max_diff, 230,
            f"Avalanche suspicious: {max_diff}/256")

    def test_wrong_key_size_rejected(self):
        from vortex.exceptions import VortexKeySizeError
        with self.assertRaises(VortexKeySizeError):
            self.VortexSC(os.urandom(32))

    def test_wrong_block_size_rejected(self):
        from vortex.exceptions import VortexKeySizeError
        cipher = self.VortexSC(self.key)
        with self.assertRaises(VortexKeySizeError):
            cipher.encrypt_block(os.urandom(16))


if __name__ == "__main__":
    unittest.main()