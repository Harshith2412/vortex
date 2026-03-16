"""
vortex/core/cipher.py — VORTEX-SC Serial-Chain Feistel-SPN Cipher
Block: 256-bit | Key: 512-bit | Rounds: 24
"""
from __future__ import annotations
from vortex.core.sbox import SBox
from vortex.core.mds  import MDSMatrix
from vortex.core.key_schedule import KeySchedule

BLOCK_SIZE=32; KEY_SIZE=64; NUM_ROUNDS=24; BRANCH_SIZE=8; NUM_BRANCHES=4

def _xor(a,b): return bytes(x^y for x,y in zip(a,b))
def _shift_bits(br):
    r=bytearray(len(br))
    for i,b in enumerate(br):
        n=((i*3+5)%7)+1; r[i]=((b<<n)|(b>>(8-n)))&0xFF
    return bytes(r)
def _inv_shift_bits(br):
    r=bytearray(len(br))
    for i,b in enumerate(br):
        n=((i*3+5)%7)+1; r[i]=((b>>n)|(b<<(8-n)))&0xFF
    return bytes(r)

class VortexSC:
    def __init__(self,key):
        from vortex.exceptions import VortexKeySizeError
        if len(key)!=KEY_SIZE: raise VortexKeySizeError(f"VortexSC requires {KEY_SIZE}B key, got {len(key)}B.")
        self._sbox=SBox(); self._mds=MDSMatrix(); self._ks=KeySchedule(key)
    def _spn(self,b):
        s=self._sbox.substitute_block(b); s=_shift_bits(s)
        return self._mds.mix_column(s[:4])+self._mds.mix_column(s[4:])
    def _inv_spn(self,b):
        s=self._mds.inv_mix_column(b[:4])+self._mds.inv_mix_column(b[4:])
        s=_inv_shift_bits(s); return self._sbox.inv_substitute_block(s)
    @staticmethod
    def _split(blk): return blk[0:8],blk[8:16],blk[16:24],blk[24:32]
    @staticmethod
    def _merge(*bs): return b"".join(bs)
    @staticmethod
    def _ark(b0,b1,b2,b3,rk): return _xor(b0,rk[0:8]),_xor(b1,rk[8:16]),_xor(b2,rk[16:24]),_xor(b3,rk[24:32])
    def encrypt_block(self,pt):
        from vortex.exceptions import VortexKeySizeError
        if len(pt)!=BLOCK_SIZE: raise VortexKeySizeError(f"encrypt_block needs {BLOCK_SIZE}B, got {len(pt)}B.")
        b0,b1,b2,b3=self._split(pt)
        b0,b1,b2,b3=self._ark(b0,b1,b2,b3,self._ks.pre_whitening)
        for r in range(NUM_ROUNDS):
            rk=self._ks.get_round_key(r)
            b1=_xor(b1,self._spn(b0)); b2=_xor(b2,self._spn(b1))
            b3=_xor(b3,self._spn(b2)); b0=_xor(b0,self._spn(b3))
            b0,b1,b2,b3=b3,b0,b1,b2
            b0,b1,b2,b3=self._ark(b0,b1,b2,b3,rk)
        b0,b1,b2,b3=self._ark(b0,b1,b2,b3,self._ks.post_whitening)
        return self._merge(b0,b1,b2,b3)
    def decrypt_block(self,ct):
        from vortex.exceptions import VortexKeySizeError
        if len(ct)!=BLOCK_SIZE: raise VortexKeySizeError(f"decrypt_block needs {BLOCK_SIZE}B, got {len(ct)}B.")
        b0,b1,b2,b3=self._split(ct)
        b0,b1,b2,b3=self._ark(b0,b1,b2,b3,self._ks.post_whitening)
        for r in range(NUM_ROUNDS-1,-1,-1):
            rk=self._ks.get_round_key(r)
            b0,b1,b2,b3=self._ark(b0,b1,b2,b3,rk)
            b0,b1,b2,b3=b1,b2,b3,b0          # undo rotate
            b0=_xor(b0,self._spn(b3))         # undo b0^=spn(b3)
            b3=_xor(b3,self._spn(b2))         # undo b3^=spn(b2)
            b2=_xor(b2,self._spn(b1))         # undo b2^=spn(b1)
            b1=_xor(b1,self._spn(b0))         # undo b1^=spn(b0), b0 restored
        b0,b1,b2,b3=self._ark(b0,b1,b2,b3,self._ks.pre_whitening)
        return self._merge(b0,b1,b2,b3)
    def wipe(self): self._ks.wipe()
    def __repr__(self): return f"VortexSC(block={BLOCK_SIZE*8}bit,key={KEY_SIZE*8}bit,rounds={NUM_ROUNDS})"
    def __del__(self):
        try: self.wipe()
        except: pass