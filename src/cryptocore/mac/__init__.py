"""Message authentication with HMAC-SHA256 and AES-128-CMAC."""

from cryptocore.mac.cmac import cmac_aes128, verify_cmac_aes128

__all__ = ["cmac_aes128", "verify_cmac_aes128"]
