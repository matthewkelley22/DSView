"""Decode TPM 2.0 FIFO traffic over LPC locality cycles.

The decoder annotates register accesses and assembles commands and responses
from the FIFO byte stream.
"""

from .pd import Decoder
