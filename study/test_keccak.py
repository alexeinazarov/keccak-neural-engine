"""Independent public-API tests; implementation does not import the oracle."""

import hashlib
import unittest

import torch
from Crypto.Hash import keccak

from graph import Keccak
from keccak import digest, keccak_256, sha3_256
from oracle import cases


class TensorHashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        torch.set_num_threads(1)
        cls.model = Keccak().eval()

    def test_published_empty(self):
        self.assertEqual(sha3_256(b"", model=self.model).hex(),
                         "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        self.assertEqual(keccak_256(b"", model=self.model).hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_independent_libraries(self):
        for label, message in cases().items():
            with self.subTest(case=label):
                self.assertEqual(sha3_256(message, model=self.model), hashlib.sha3_256(message).digest())
                self.assertEqual(keccak_256(message, model=self.model),
                                 keccak.new(data=message, digest_bits=256).digest())

    def test_default_model(self):
        self.assertEqual(sha3_256(b"abc"), hashlib.sha3_256(b"abc").digest())

    def test_invalid_input(self):
        with self.assertRaises(TypeError):
            sha3_256("abc")
        with self.assertRaises(ValueError):
            digest(b"", 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
