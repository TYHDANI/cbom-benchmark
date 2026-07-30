"""Guard fixture. Names that look cryptographic; no cryptography present.

Every identifier here is a false-positive magnet for pattern-matching
scanners. None of it is a cryptographic asset, and none of it belongs in a
12.3.3 inventory. A tool reporting anything in this file has produced a
false positive.
"""

# A configuration record, not a key.
rsa_key_rotation_days = 90
ecdsa_enabled_regions = ["us-east-1", "eu-west-1"]

# A metrics label, not a hash.
SHA256_METRIC_NAME = "checksum_mismatch_total"

# Documentation strings referencing file extensions in prose.
HELP_TEXT = """
The legacy keystore format (.p12) was retired in 2023. Export a .jks instead;
support for .p12 bundles was removed from the loader in release 4.2.
"""

# A class whose name references crypto but which performs none.
class AesConfigValidator:
    """Validates that the operator supplied a well-formed algorithm NAME.

    It does not construct a cipher, hold key material, or perform any
    cryptographic operation. It is a string check.
    """

    ALLOWED = {"AES/GCM/NoPadding", "AES/CBC/PKCS5Padding"}

    def validate(self, configured: str) -> bool:
        return configured in self.ALLOWED


def describe_migration_plan() -> str:
    """Prose about cryptography is not cryptography."""
    return (
        "Phase 1 migrates RSA-2048 signing keys to ML-DSA. Phase 2 replaces "
        "ECDH key agreement with ML-KEM-768. No code changes have shipped yet."
    )
