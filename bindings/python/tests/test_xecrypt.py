"""Tests of the `xex2.xecrypt` module.

Keyvault values are the ones the `xecrypt` crate's snapshots record for the committed fixtures
in `crates/xecrypt/tests/fixtures`. Primitive vectors come from the crate's tests where it has
them and from the published standards otherwise.
"""

from __future__ import annotations

import pathlib

import pytest

import xex2
from xex2 import xecrypt

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[3]
FIXTURES = WORKSPACE_ROOT / "crates" / "xecrypt" / "tests" / "fixtures"

DIGEST = bytes.fromhex("3a1f007c529ed46108bb472de59013cf6a8421f7")

# The devkit LIVE signature of KNOWN_LIVE_DIGEST from the crate's `known_devkit_live_sig`.
KNOWN_LIVE_DIGEST = bytes.fromhex("b6744c859ab768ccea4165132e0c9c7a3ca5df2b")
KNOWN_LIVE_SIGNATURE = bytes.fromhex(
	"650b89abac116abe5c8ef3acf3370740b3313fe242e49554bed07e547efdbb1395fb7fab41ee762694daaf1e68deacad"
	"8d49d6c3f51f0fd703979c4096c7f6e83e692a252610d48d683fcd680183c4f2f000c20368e95d762a03a4feeff8bdc7"
	"5ab968881c937b95ab0fa01efb3b0d69702f1222277a159ab1229a79c8eb08f3b019135341e3d0d2ce8bcdbfebe20a58"
	"44aa087696caa68b056d70bae5c2ba1a4c1ae4d345e274fb2d1ab554a9bd4463a455df0f031414c86f265d859c266081"
	"45cc3b2914cec7a781774f110eb5ad7806347e3b21771ff7923dc0e51ab5a94f7ca839146486164ec580663a8d6c1a51"
	"3a4acdbd8da963fcd2dd41a1d3048296"
)


def read_fixture(name: str) -> bytes:
	return (FIXTURES / name).read_bytes()


def raised_error(raised: pytest.ExceptionInfo) -> str:
	assert isinstance(raised.value.args[0], xex2.Error)
	return str(raised.value.args[0])


@pytest.mark.parametrize(
	("name", "layout", "serial", "console_id", "part_number", "date", "console_type", "kind"),
	[
		(
			"kv_01.bin",
			xecrypt.KeyVaultLayout.Full,
			"358483917657",
			"0b42a03a49",
			"00443155623",
			"11-13-09",
			0x40000001,
			xecrypt.ConsoleKind.Devkit,
		),
		(
			"kv_02.bin",
			xecrypt.KeyVaultLayout.Full,
			"804287655006",
			"0c070ca800",
			"X803955-002",
			"12-13-05",
			1,
			xecrypt.ConsoleKind.Devkit,
		),
		(
			"kv_03.bin",
			xecrypt.KeyVaultLayout.TruncatedTail,
			"804287655006",
			"0c070ca800",
			"X803955-002",
			"12-13-05",
			1,
			xecrypt.ConsoleKind.Devkit,
		),
		(
			"kv_le_fluffie.bin",
			xecrypt.KeyVaultLayout.WithoutDigest,
			"015523563807",
			"0912ba26e3",
			"X803395-001",
			"09-18-06",
			2,
			xecrypt.ConsoleKind.Retail,
		),
	],
)
def test_keyvault_fields(name, layout, serial, console_id, part_number, date, console_type, kind):
	kv = xecrypt.KeyVault.parse(read_fixture(name))
	assert kv.layout == layout
	assert kv.console_serial == serial
	assert bytes(kv.console_id).hex() == console_id
	assert kv.console_kind == kind

	certificate = kv.console_certificate
	assert certificate.size == 0x1A8
	assert bytes(certificate.console_id).hex() == console_id
	assert certificate.part_number == part_number
	assert certificate.manufacturing_date == date
	assert certificate.console_type == console_type
	assert certificate.public_exponent == 65537
	assert certificate.privileges == 0


def test_keyvault_keys_and_region():
	kv = xecrypt.KeyVault.parse(read_fixture("kv_01.bin"))
	assert kv.game_region == 0x7FFF
	assert bytes(kv.dvd_key).hex() == "0a0d200aa738920e132f8fead4197730"
	assert bytes(kv.motherboard_serial).hex() == "a56d554a94d23f09a96f807a"
	assert bytes(kv.field(xecrypt.KeyVaultField.DvdKey)) == bytes(kv.dvd_key)
	assert kv.config.restricted_privileges == 0
	assert kv.config.manufacturing_mode == 0
	assert kv.console_certificate.is_testkit
	assert kv.revision == xecrypt.ConsoleRevision.Xenon

	retail = xecrypt.KeyVault.parse(read_fixture("kv_le_fluffie.bin"))
	assert retail.game_region == 0xFF
	assert retail.revision is None


def test_keyvault_fields_follow_the_layout():
	full = read_fixture("kv_02.bin")
	kv = xecrypt.KeyVault.parse(full)
	certificate = bytes(kv.field(xecrypt.KeyVaultField.ConsoleCertificate))
	assert certificate == full[0x9C8:0xB70]
	assert certificate == bytes(kv.console_certificate.to_bytes())
	assert bytes(kv.field(xecrypt.KeyVaultField.HmacDigest)) == bytes(kv.hmac_digest)
	assert len(kv.field(xecrypt.KeyVaultField.CardeaCertificate)) == 0x2108

	truncated = xecrypt.KeyVault.parse(read_fixture("kv_03.bin"))
	assert len(truncated.field(xecrypt.KeyVaultField.CardeaCertificate)) == 0x20F8

	without_digest = xecrypt.KeyVault.parse(full[0x10:])
	assert without_digest.layout == xecrypt.KeyVaultLayout.WithoutDigest
	assert without_digest.hmac_digest is None
	assert without_digest.field(xecrypt.KeyVaultField.HmacDigest) is None
	assert bytes(without_digest.field(xecrypt.KeyVaultField.ConsolePrivateKey)) == bytes(
		kv.field(xecrypt.KeyVaultField.ConsolePrivateKey)
	)


def test_keyvault_full_image_restores_the_missing_parts():
	full = read_fixture("kv_02.bin")
	assert bytes(xecrypt.KeyVault.parse(full[0x10:]).full_image()) == bytes(0x10) + full[0x10:]
	truncated = read_fixture("kv_03.bin")
	assert bytes(xecrypt.KeyVault.parse(truncated).full_image()) == full[:0x3FF0] + bytes(0x10)


def test_keyvault_without_structure_raises():
	with pytest.raises(Exception) as raised:
		xecrypt.KeyVault.parse(bytes([0x5A]) * 0x4000)
	assert "no console certificate or console key" in raised_error(raised)

	with pytest.raises(Exception) as raised:
		xecrypt.KeyVault.parse(b"")
	assert raised_error(raised) == "a keyvault is 0x4000 or 0x3ff0 bytes, not 0x0"


def test_keyvault_encryption_round_trips():
	cpu_key = xecrypt.CpuKey.parse("C0FFEE00112233445566778899AABBCC")
	dumped = read_fixture("kv_le_fluffie.bin")

	encrypted = bytes(xecrypt.encrypt_keyvault(dumped, cpu_key))
	assert len(encrypted) == 0x4000
	with pytest.raises(Exception):
		xecrypt.KeyVault.parse(encrypted)

	decrypted = bytes(xecrypt.decrypt_keyvault(encrypted, cpu_key))
	assert decrypted[:0x10] == encrypted[:0x10]
	assert decrypted[0x10:] == dumped

	kv = xecrypt.KeyVault.decrypt(encrypted, cpu_key)
	assert kv.layout == xecrypt.KeyVaultLayout.Full
	assert bytes(kv.hmac_digest) == encrypted[:0x10]
	assert kv.console_serial == "015523563807"
	assert bytes(kv.encrypt(cpu_key)) == encrypted
	assert bytes(xecrypt.KeyVault.parse(dumped).encrypt(cpu_key)) == encrypted


def test_keyvault_with_wrong_cpu_key_raises():
	encrypted = bytes(
		xecrypt.encrypt_keyvault(read_fixture("kv_02.bin"), xecrypt.CpuKey.parse("C0FFEE00112233445566778899AABBCC"))
	)
	with pytest.raises(Exception) as raised:
		xecrypt.KeyVault.decrypt(encrypted, xecrypt.CpuKey.parse("C0FFEE00112233445566778899AABBCD"))
	assert raised_error(raised) == "the keyvault digest does not match: wrong CPU key"


def test_cpu_key_text():
	key = xecrypt.CpuKey.parse("8E413B52 6C07D9A1 15f02b64 C39D702E")
	assert str(key) == "8E413B526C07D9A115F02B64C39D702E"
	assert bytes(key.bytes) == bytes.fromhex("8E413B526C07D9A115F02B64C39D702E")
	assert str(xecrypt.CpuKey.from_bytes(bytes(key.bytes))) == str(key)

	with pytest.raises(Exception) as raised:
		xecrypt.CpuKey.parse("8E413B")
	assert raised_error(raised) == "a CPU key is 32 hex digits, not 6"
	with pytest.raises(Exception) as raised:
		xecrypt.CpuKey.parse("8E413B526C07D9A115F02B64C39D70ZE")
	assert raised_error(raised) == "'Z' is not a hex digit"


def test_certificate_round_trips_and_verifies():
	certificate = xecrypt.KeyVault.parse(read_fixture("kv_le_fluffie.bin")).console_certificate
	stored = bytes(certificate.to_bytes())
	assert bytes(xecrypt.ConsoleCertificate.parse(stored).to_bytes()) == stored
	assert bytes(certificate.signed_bytes()) == stored[:0xA8]
	assert bytes(certificate.signature) == stored[0xA8:]

	status = certificate.verify()
	assert status.verified
	assert status.key == xecrypt.CertificateKey.Key3C

	tampered = bytearray(stored)
	tampered[0x10] ^= 1
	assert not xecrypt.ConsoleCertificate.parse(bytes(tampered)).verify().verified


def test_recovery_generated_certificate_signs_with_the_devkit_key():
	stored = bytearray(bytes(xecrypt.KeyVault.parse(read_fixture("kv_01.bin")).console_certificate.to_bytes()))
	stored[0x18] |= 0x80
	certificate = xecrypt.ConsoleCertificate.parse(bytes(stored))
	assert certificate.is_recovery_generated
	assert certificate.certificate_key == xecrypt.CertificateKey.Key3A
	assert not certificate.verify().verified

	signed = certificate.signed()
	assert bytes(signed.signed_bytes()) == bytes(stored[:0xA8])
	status = signed.verify()
	assert status.verified
	assert status.key == xecrypt.CertificateKey.Key3A


def test_retail_certificate_cannot_be_signed():
	certificate = xecrypt.KeyVault.parse(read_fixture("kv_le_fluffie.bin")).console_certificate
	with pytest.raises(Exception) as raised:
		certificate.signed()
	assert raised_error(raised) == "No private key exists for key kind Console and console kind Retail"


@pytest.mark.parametrize("name", ["kv_01.bin", "kv_le_fluffie.bin"])
def test_console_key_signs_con_headers(name):
	kv = xecrypt.KeyVault.parse(read_fixture(name))
	key = kv.console_signing_key()
	assert bytes(key.certificate.to_bytes()) == bytes(kv.console_certificate.to_bytes())

	signature = key.sign(DIGEST)
	checks = signature.verify(DIGEST)
	assert checks.signature == xecrypt.ConsoleSignatureStatus.Verified
	assert signature.verify(bytes(20)).signature == xecrypt.ConsoleSignatureStatus.Mismatch

	stored = bytes(signature.to_bytes())
	assert len(stored) == 0x228
	assert bytes(xecrypt.ConsoleSignature.parse(stored).to_bytes()) == stored

	verification = xecrypt.verify_xcontent_signature(xecrypt.XContentSignatureType.Console, stored, DIGEST)
	assert verification.console_kind is None
	assert verification.console.signature == xecrypt.ConsoleSignatureStatus.Verified
	assert verification.verified == checks.certificate.verified


def test_known_devkit_live_signature():
	key = xecrypt.RsaKey.builtin(xecrypt.RsaKeyKind.Live, xecrypt.ConsoleKind.Devkit)
	assert bytes(key.sign(KNOWN_LIVE_DIGEST)) == KNOWN_LIVE_SIGNATURE
	assert key.verify(KNOWN_LIVE_SIGNATURE, KNOWN_LIVE_DIGEST)
	assert not key.verify(KNOWN_LIVE_SIGNATURE, DIGEST)

	assert (
		xecrypt.verify_xcontent_strong_signature(
			xecrypt.StrongSignatureKind.Live, KNOWN_LIVE_SIGNATURE, KNOWN_LIVE_DIGEST
		)
		== xecrypt.ConsoleKind.Devkit
	)
	assert (
		xecrypt.verify_xcontent_strong_signature(xecrypt.StrongSignatureKind.Live, KNOWN_LIVE_SIGNATURE, DIGEST)
		is None
	)


@pytest.mark.parametrize("kind", [xecrypt.StrongSignatureKind.Live, xecrypt.StrongSignatureKind.Pirs])
def test_devkit_strong_signatures_verify(kind):
	signature = bytes(xecrypt.StrongSigningKey.builtin(xecrypt.ConsoleKind.Devkit).sign(kind, DIGEST))
	assert xecrypt.verify_xcontent_strong_signature(kind, signature, DIGEST) == xecrypt.ConsoleKind.Devkit

	signature_type = {
		xecrypt.StrongSignatureKind.Live: xecrypt.XContentSignatureType.Live,
		xecrypt.StrongSignatureKind.Pirs: xecrypt.XContentSignatureType.Pirs,
	}[kind]
	verification = xecrypt.verify_xcontent_signature(signature_type, signature + bytes(0x128), DIGEST)
	assert verification.verified
	assert verification.console_kind == xecrypt.ConsoleKind.Devkit
	assert verification.console is None


def test_unverified_strong_signature_raises():
	with pytest.raises(Exception) as raised:
		xecrypt.verify_xcontent_signature(xecrypt.XContentSignatureType.Live, bytes(0x228), DIGEST)
	assert raised_error(raised) == "RSA operation failed"


def test_truncated_key_material_raises():
	kind = xecrypt.StrongSignatureKind.Pirs
	signature = bytes(xecrypt.StrongSigningKey.builtin(xecrypt.ConsoleKind.Devkit).sign(kind, DIGEST))
	with pytest.raises(Exception) as raised:
		xecrypt.verify_xcontent_signature(xecrypt.XContentSignatureType.Pirs, signature + bytes(0x100), DIGEST)
	assert raised_error(raised) == "XContent key material is 552 bytes, not 512"

	with pytest.raises(Exception) as raised:
		xecrypt.verify_xcontent_strong_signature(kind, signature + bytes(1), DIGEST)
	assert raised_error(raised) == "a strong signature is 256 bytes, not 257"


def test_retail_keys_do_not_sign():
	with pytest.raises(Exception) as raised:
		xecrypt.StrongSigningKey.builtin(xecrypt.ConsoleKind.Retail).sign(xecrypt.StrongSignatureKind.Live, DIGEST)
	assert raised_error(raised) == "No private key exists for key kind Live and console kind Retail"

	retail_pirs = xecrypt.RsaKey.builtin(xecrypt.RsaKeyKind.Pirs, xecrypt.ConsoleKind.Retail)
	with pytest.raises(Exception):
		retail_pirs.sign(DIGEST)


def test_unknown_public_key_raises():
	with pytest.raises(Exception) as raised:
		xecrypt.RsaKey.builtin(xecrypt.RsaKeyKind.XMacs, xecrypt.ConsoleKind.Retail)
	assert raised_error(raised) == "No public key is known for key kind XMacs and console kind Retail"


def test_xcontent_signature_type_of_magic():
	assert xecrypt.xcontent_signature_type(b"CON ") == xecrypt.XContentSignatureType.Console
	assert xecrypt.xcontent_signature_type(b"LIVE") == xecrypt.XContentSignatureType.Live
	assert xecrypt.xcontent_signature_type(b"PIRS") == xecrypt.XContentSignatureType.Pirs
	assert xecrypt.xcontent_signature_type(b"XEX2") is None


def test_xex_signature_round_trip():
	public_key = bytes(
		xecrypt.RsaKey.builtin(xecrypt.RsaKeyKind.Executable, xecrypt.ConsoleKind.Devkit).public_key_xecrypt()
	)
	assert len(public_key) == 0x110
	assert public_key[:8] == bytes([0, 0, 0, 0x20, 0, 0, 0, 3])

	digest = bytes([0x5A]) * 20
	other = bytes([0xA5]) * 20
	signature = bytes(xecrypt.sign_xex_signature_devkit(digest))
	salt = xecrypt.XexSignatureSalt.Xex
	assert xecrypt.verify_xex_signature(signature, digest, salt, public_key)
	assert xecrypt.verify_xex_signature_as_console(signature, digest, salt, public_key)
	assert not xecrypt.verify_xex_signature_as_console(signature, other, salt, public_key)
	assert not xecrypt.verify_xex_signature(signature, digest, xecrypt.XexSignatureSalt.Expansion, public_key)
	assert xecrypt.verify_xex_signature_devkit(signature, digest)
	assert not xecrypt.verify_xex_signature_devkit(signature, other)

	wrong_size = bytearray(public_key)
	wrong_size[:4] = (31).to_bytes(4, "big")
	with pytest.raises(Exception):
		xecrypt.verify_xex_signature(signature, digest, salt, bytes(wrong_size))


def test_non_2048_bit_key_has_no_xecrypt_form():
	with pytest.raises(Exception):
		xecrypt.RsaKey.builtin(xecrypt.RsaKeyKind.Xsm3, xecrypt.ConsoleKind.Retail).public_key_xecrypt()


def test_rot_sum_sha_matches_console_borrow_rule():
	assert bytes(xecrypt.rot_sum_sha(bytes(range(0x74)), b"")).hex() == "213645359a41fa502f80d5c38f3a4a3c7c55b0ec"


def test_sha_and_hmac():
	# FIPS 180 "abc" and RFC 2202 test case 1.
	assert bytes(xecrypt.sha(b"abc")).hex() == "a9993e364706816aba3e25717850c26c9cd0d89d"
	assert bytes(xecrypt.hmac_sha(b"\x0b" * 20, b"Hi There")).hex() == "b617318655057264e28bc0b6fb378c8ef146be00"


def test_rc4():
	assert bytes(xecrypt.rc4(b"Key", b"Plaintext")).hex() == "bbf316e8d940af0ad3"
	assert bytes(xecrypt.rc4(b"Key", bytes.fromhex("bbf316e8d940af0ad3"))) == b"Plaintext"
	with pytest.raises(Exception):
		xecrypt.rc4(b"", b"data")


def test_boot_rom_key_derives_the_boot_loader_key():
	assert bytes(xecrypt.boot_rom_cb_key()).hex() == "dd88ad0c9ed669e7b56794fb68563efa"


# NIST SP 800-38A F.1.1 and F.2.1, the first two blocks.
AES_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
AES_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
AES_PLAINTEXT = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")


def test_aes_cbc():
	encrypted = bytes(xecrypt.aes_cbc_encrypt(AES_KEY, AES_IV, AES_PLAINTEXT))
	assert encrypted.hex() == "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
	assert bytes(xecrypt.aes_cbc_decrypt(AES_KEY, AES_IV, encrypted)) == AES_PLAINTEXT


def test_aes_ecb():
	encrypted = bytes(xecrypt.aes_ecb_encrypt(AES_KEY, AES_PLAINTEXT))
	assert encrypted.hex() == "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
	assert bytes(xecrypt.aes_ecb_decrypt(AES_KEY, encrypted)) == AES_PLAINTEXT


def test_aes_leaves_a_partial_block():
	encrypted = bytes(xecrypt.aes_cbc_encrypt(AES_KEY, AES_IV, AES_PLAINTEXT + b"xyz"))
	assert encrypted[-3:] == b"xyz"
	assert bytes(xecrypt.aes_ecb_encrypt(AES_KEY, AES_PLAINTEXT + b"xyz"))[-3:] == b"xyz"


def test_aes_key_of_wrong_size_raises():
	with pytest.raises(Exception) as raised:
		xecrypt.aes_cbc_encrypt(AES_KEY[:15], AES_IV, AES_PLAINTEXT)
	assert raised_error(raised) == "an AES-128 key is 16 bytes, not 15"
