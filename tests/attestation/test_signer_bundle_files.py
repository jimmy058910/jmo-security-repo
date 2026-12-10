"""The signer and the verifier start the installed sigstore, and the signer
reads the bundle sigstore writes.

No test here signs or reaches the network. Where a real child process runs, it
runs ``sigstore --version``, ``sigstore sign --help``, or a short Python
snippet that imports the package or prints one environment variable.
"""

import base64
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificate

from scripts.core.attestation import signer as signer_module
from scripts.core.attestation import verifier as verifier_module

FIXTURES = Path(__file__).parent / "fixtures"
# Made with the sigstore and sigstore-models versions uv.lock pins, with a
# certificate made for these fixtures. The v0.3 bundle holds the certificate as
# the pinned sigstore writes it; the v0.2 bundle holds it in
# x509CertificateChain, as older bundles do. Both hold the same certificate, the
# same signature and the log index 123456789.
V03 = "bundle-v03.sigstore.json"
CHAIN = "bundle-v02-chain.sigstore.json"
BUNDLES = (V03, CHAIN)
BUNDLE_BYTES = {name: (FIXTURES / name).read_bytes() for name in BUNDLES}

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_VARIABLE = "ACTIONS_ID_TOKEN_REQUEST_URL"
CI_VALUE = "https://ci.invalid/token"

_REAL_RUN = subprocess.run


def leaf_certificate(bundle: dict):
    """The signing certificate the bundle holds, read without the signer's code."""
    material = bundle["verificationMaterial"]
    entry = (
        material.get("certificate")
        or material["x509CertificateChain"]["certificates"][0]
    )
    return load_der_x509_certificate(base64.b64decode(entry["rawBytes"]))


def sigstore_sign_writes(bundle: bytes):
    """Stands in for ``sigstore sign``: writes ``bundle`` where ``--bundle`` names."""

    def run(cmd, **kwargs):
        assert "sign" in cmd, cmd
        Path(cmd[cmd.index("--bundle") + 1]).write_bytes(bundle)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    return run


def write_attestation(folder: Path) -> Path:
    attestation = folder / "findings.json.att.json"
    attestation.write_text("{}", encoding="utf-8")
    return attestation


class TestSigstoreChild:
    """The signer and the verifier run the installed sigstore, from any working
    folder, with the environment they were given."""

    @pytest.fixture
    def working_folder_with_another_sigstore(self, tmp_path, monkeypatch):
        """A working folder holding a package named sigstore, which leaves a
        marker file when it runs, and a CI variable in the environment."""
        package = tmp_path / "sigstore"
        package.mkdir()
        (package / "__init__.py").write_text("", encoding="utf-8")
        marker = tmp_path / "other-sigstore-ran"
        (package / "__main__.py").write_text(
            f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8"
        )
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv(CI_VARIABLE, CI_VALUE)
        return tmp_path, marker

    @staticmethod
    def run_version_instead(subcommand: str, seen: dict, bundle: bytes | None = None):
        """Runs the command it is given cut before ``subcommand``, with
        ``--version``, and the same interpreter printing the CI variable, both
        with the caller's keyword arguments."""

        def run(cmd, **kwargs):
            assert "sigstore" in cmd and subcommand in cmd, cmd
            assert "cwd" not in kwargs and "env" not in kwargs, kwargs
            assert kwargs.get("timeout"), kwargs
            head = cmd[: cmd.index(subcommand)]
            seen["version"] = _REAL_RUN([*head, "--version"], **kwargs)
            interpreter = head[: head.index("-m")]
            print_variable = f"import os; print(os.environ.get({CI_VARIABLE!r}))"
            seen["variable"] = _REAL_RUN([*interpreter, "-c", print_variable], **kwargs)
            if bundle is not None:
                Path(cmd[cmd.index("--bundle") + 1]).write_bytes(bundle)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        return run

    def test_signing_runs_the_installed_sigstore(
        self, working_folder_with_another_sigstore
    ):
        """Signing in that folder runs the installed sigstore, and the CI
        variable reaches it."""
        folder, marker = working_folder_with_another_sigstore
        write_attestation(folder)
        seen: dict = {}
        with patch(
            "subprocess.run",
            self.run_version_instead("sign", seen, BUNDLE_BYTES[CHAIN]),
        ):
            signer_module.SigstoreSigner().sign("findings.json.att.json")

        assert not marker.exists(), "the sigstore package in the working folder ran"
        assert seen["version"].stdout.startswith("sigstore "), seen["version"]
        assert seen["variable"].stdout.strip() == CI_VALUE

    def test_verifying_runs_the_installed_sigstore(
        self, working_folder_with_another_sigstore
    ):
        """Verifying in that folder runs the installed sigstore, and the CI
        variable reaches it."""
        _folder, marker = working_folder_with_another_sigstore
        seen: dict = {}
        with patch("subprocess.run", self.run_version_instead("verify", seen)):
            verifier_module.AttestationVerifier()._verify_signature(
                "findings.json.att.json",
                "findings.json.att.json.sigstore.json",
                "you@example.com",
                "https://issuer.example",
            )

        assert not marker.exists(), "the sigstore package in the working folder ran"
        assert seen["version"].stdout.startswith("sigstore "), seen["version"]
        assert seen["variable"].stdout.strip() == CI_VALUE

    def test_the_sigstore_command_is_this_python_with_safe_path(self):
        """The command runs this interpreter with ``-P`` and ``-m sigstore``."""
        assert signer_module.sigstore_command("x") == [
            sys.executable,
            "-P",
            "-m",
            "sigstore",
            "x",
        ]


class TestCertificateFromBundle:
    """The .crt file holds the bundle's signing certificate, as PEM."""

    @pytest.mark.parametrize("fixture", BUNDLES)
    def test_sign_writes_the_bundles_certificate(self, fixture, tmp_path):
        """The .crt file is the bundle's certificate as PEM, and the .sig file
        is the bundle's signature."""
        attestation = write_attestation(tmp_path)
        with patch("subprocess.run", sigstore_sign_writes(BUNDLE_BYTES[fixture])):
            result = signer_module.SigstoreSigner().sign(str(attestation))

        bundle = json.loads(BUNDLE_BYTES[fixture])
        crt = Path(result["certificate_path"]).read_bytes()
        assert crt.startswith(b"-----BEGIN CERTIFICATE-----")
        assert crt.isascii()
        assert crt.endswith(b"\n")
        assert load_pem_x509_certificate(crt) == leaf_certificate(bundle)
        sig = Path(result["signature_path"]).read_text(encoding="utf-8")
        assert sig == bundle["messageSignature"]["signature"]

    @pytest.mark.parametrize("fixture", BUNDLES)
    def test_crt_text_is_exactly_the_leaf_certificate_pem(self, fixture, tmp_path):
        """The .crt file holds the leaf certificate's PEM and nothing else."""
        attestation = write_attestation(tmp_path)
        with patch("subprocess.run", sigstore_sign_writes(BUNDLE_BYTES[fixture])):
            result = signer_module.SigstoreSigner().sign(str(attestation))

        leaf = leaf_certificate(json.loads(BUNDLE_BYTES[fixture]))
        expected = leaf.public_bytes(Encoding.PEM).decode("ascii")
        # read_text, so the line ending write_text chose on this platform does not
        # matter.
        text = Path(result["certificate_path"]).read_text(encoding="ascii")
        blocks = text.count("-----BEGIN CERTIFICATE-----")
        assert blocks == 1
        same = text == expected
        assert same, "the .crt text is not the leaf certificate's PEM"

    def test_a_chain_of_two_gives_the_first_certificate(self, tmp_path):
        """The .crt file holds the first certificate of a chain of two entries."""
        attestation = write_attestation(tmp_path)
        bundle = json.loads(BUNDLE_BYTES[CHAIN])
        expected = leaf_certificate(bundle).public_bytes(Encoding.PEM).decode("ascii")
        # The second entry is not a certificate; only the first is read.
        chain = bundle["verificationMaterial"]["x509CertificateChain"]
        chain["certificates"].append({"rawBytes": "AAAA"})
        written = json.dumps(bundle).encode("utf-8")

        with patch("subprocess.run", sigstore_sign_writes(written)):
            result = signer_module.SigstoreSigner().sign(str(attestation))

        text = Path(result["certificate_path"]).read_text(encoding="ascii")
        same = text == expected
        assert same, "the .crt text is not the first certificate's PEM"

    @pytest.mark.parametrize("fixture", BUNDLES)
    def test_pinned_sigstore_reads_the_same_certificate(self, fixture):
        """The certificate the pinned sigstore finds in the bundle is the one
        the signer writes."""
        from sigstore.models import Bundle

        text = BUNDLE_BYTES[fixture].decode("utf-8")
        pem = signer_module.signing_certificate_pem(
            json.loads(text)["verificationMaterial"]
        )
        assert Bundle.from_json(text).signing_certificate == (
            load_pem_x509_certificate(pem.encode("ascii"))
        )

    def test_a_bundle_without_a_certificate_writes_neither_file(self, tmp_path):
        """Signing fails before it writes the .sig or the .crt file."""
        attestation = write_attestation(tmp_path)
        bundle = json.loads(BUNDLE_BYTES[V03])
        del bundle["verificationMaterial"]["certificate"]
        written = json.dumps(bundle).encode("utf-8")

        with patch("subprocess.run", sigstore_sign_writes(written)):
            with pytest.raises(ValueError, match="no signing certificate"):
                signer_module.SigstoreSigner().sign(str(attestation))

        assert not (tmp_path / "findings.json.att.json.sig").exists()
        assert not (tmp_path / "findings.json.att.json.crt").exists()

    def test_a_certificate_value_with_a_space_writes_neither_file(self, tmp_path):
        """A certificate value holding a space leaves no .sig and no .crt file."""
        attestation = write_attestation(tmp_path)
        bundle = json.loads(BUNDLE_BYTES[V03])
        certificate = bundle["verificationMaterial"]["certificate"]
        raw = certificate["rawBytes"]
        # Without the space this is the same certificate: only a decoder that
        # keeps to the base64 alphabet refuses it.
        certificate["rawBytes"] = raw[: len(raw) // 2] + " " + raw[len(raw) // 2 :]
        written = json.dumps(bundle).encode("utf-8")

        with patch("subprocess.run", sigstore_sign_writes(written)):
            with pytest.raises(ValueError):
                signer_module.SigstoreSigner().sign(str(attestation))

        assert not (tmp_path / "findings.json.att.json.sig").exists()
        assert not (tmp_path / "findings.json.att.json.crt").exists()

    def test_pinned_bundle_model_names_the_fields_the_signer_reads(self):
        """The pinned sigstore-models still name the fields the signer reads."""
        from sigstore_models.bundle.v1 import VerificationMaterial
        from sigstore_models.common.v1 import X509Certificate, X509CertificateChain

        aliases = {f.alias for f in VerificationMaterial.model_fields.values()}
        assert {"certificate", "x509CertificateChain"} <= aliases
        assert X509Certificate.model_fields["raw_bytes"].alias == "rawBytes"
        assert X509CertificateChain.model_fields["certificates"].alias == "certificates"

    def test_the_attestation_package_imports_without_cryptography(self):
        """The attestation package imports where cryptography is not installed."""
        code = (
            "import sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "sys.modules['cryptography'] = None\n"
            "import scripts.core.attestation\n"
        )
        result = subprocess.run(
            [sys.executable, "-P", "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr


def sigstore_sign_as_pinned(bundle: bytes):
    """Does with its outputs what the pinned ``sigstore sign`` does: it refuses
    an existing bundle unless ``--overwrite`` follows ``sign``, and otherwise
    writes ``bundle`` where ``--bundle`` names."""

    def run(cmd, **kwargs):
        assert "sign" in cmd, cmd
        after_sign = cmd[cmd.index("sign") + 1 :]
        output = Path(after_sign[after_sign.index("--bundle") + 1])
        if output.exists() and "--overwrite" not in after_sign:
            return subprocess.CompletedProcess(
                cmd,
                2,
                "",
                f"Refusing to overwrite outputs without --overwrite: {output}",
            )
        output.write_bytes(bundle)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    return run


class TestSigningAgain:
    """Signing the same file again replaces the earlier outputs."""

    def test_signing_again_replaces_the_earlier_outputs(self, tmp_path):
        """A second signing replaces the bundle, the .sig and the .crt file."""
        attestation = write_attestation(tmp_path)
        bundle_path = tmp_path / "findings.json.att.json.sigstore.json"
        sig_path = tmp_path / "findings.json.att.json.sig"
        crt_path = tmp_path / "findings.json.att.json.crt"

        with patch("subprocess.run", sigstore_sign_as_pinned(BUNDLE_BYTES[CHAIN])):
            signer_module.SigstoreSigner().sign(str(attestation))
        # Both fixtures hold the same certificate and signature, so mark the
        # earlier outputs to see that the second signing rewrote them.
        sig_path.write_text("earlier", encoding="utf-8")
        crt_path.write_text("earlier", encoding="utf-8")

        with patch("subprocess.run", sigstore_sign_as_pinned(BUNDLE_BYTES[V03])):
            signer_module.SigstoreSigner().sign(str(attestation))

        assert bundle_path.read_bytes() == BUNDLE_BYTES[V03]
        bundle = json.loads(BUNDLE_BYTES[V03])
        assert load_pem_x509_certificate(crt_path.read_bytes()) == leaf_certificate(
            bundle
        )
        sig = sig_path.read_text(encoding="utf-8")
        assert sig == bundle["messageSignature"]["signature"]

    def test_pinned_sigstore_sign_takes_overwrite(self):
        """The pinned ``sigstore sign`` has the ``--overwrite`` option."""
        result = subprocess.run(
            signer_module.sigstore_command("sign", "--help"),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert "--overwrite" in result.stdout


class TestRekorLink:
    """The Rekor link names the entry by its log index."""

    @pytest.mark.parametrize("fixture", BUNDLES)
    def test_signing_reports_the_entry_by_its_log_index(self, fixture, tmp_path):
        """The link signing reports asks Rekor for the bundle's log index."""
        attestation = write_attestation(tmp_path)
        with patch("subprocess.run", sigstore_sign_writes(BUNDLE_BYTES[fixture])):
            result = signer_module.SigstoreSigner().sign(str(attestation))

        log_index = json.loads(BUNDLE_BYTES[fixture])["verificationMaterial"][
            "tlogEntries"
        ][0]["logIndex"]
        assert result["rekor_entry"] == (
            "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=" + log_index
        )

    def test_verifier_looks_up_the_same_link(self, tmp_path):
        """The verifier looks up the same link for a bundle."""
        bundle = tmp_path / "findings.json.att.json.sigstore.json"
        bundle.write_bytes(BUNDLE_BYTES[V03])
        assert verifier_module.AttestationVerifier._rekor_entry_url(str(bundle)) == (
            "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=123456789"
        )
