"""
SBOM accuracy tests for the build vs scan experiment.

These tests codify the hypotheses from the research issue and verify them
against actual scan results. They run after the scan job produces artifacts.

Runtime images use chainguard/glibc-dynamic (Wolfi-based, ~7 apk packages).
OpenSSL is copied from the builder stage, not installed via a package manager.

Hypotheses under test:
  H1: Built-in mechanisms are precise about language dependencies.
  H2: Built-in mechanisms are blind to C/system libraries.
  H3: Image scanners detect system packages from the base image (apk).
  H4: Image scanners detect Go modules (via debug/buildinfo).
  H5: Image scanners cannot detect Rust crates without cargo-auditable.
  H6: Image scanners detect Rust crates when cargo-auditable is used.
  H7: Manually copied libraries are invisible to scanners.
  H8: Minimal images dramatically reduce false positive surface.
"""

import json
import os
from pathlib import Path

import pytest

RESULTS_DIR = Path(os.environ.get("RESULTS_DIR", "results"))


def load_text(image: str, filename: str) -> str:
    path = RESULTS_DIR / f"results-{image}" / filename
    if not path.exists():
        pytest.skip(f"{path} not found")
    return path.read_text()


def load_json(image: str, filename: str) -> dict:
    path = RESULTS_DIR / f"results-{image}" / filename
    if not path.exists():
        pytest.skip(f"{path} not found")
    content = path.read_text().strip()
    if not content:
        pytest.skip(f"{path} is empty")
    return json.loads(content)


def get_purls(image: str, scanner: str) -> list[str]:
    sbom = load_json(image, f"{scanner}-sbom.json")
    components = sbom.get("components", [])
    return [c.get("purl", "") for c in components if c.get("purl")]


def get_purls_by_type(image: str, scanner: str, purl_prefix: str) -> list[str]:
    return [p for p in get_purls(image, scanner) if p.startswith(purl_prefix)]


# ---------------------------------------------------------------------------
# H1: Built-in mechanisms are precise about language dependencies
# ---------------------------------------------------------------------------

class TestGoBuiltinPrecision:
    """Go debug/buildinfo should record all Go module dependencies."""

    def test_buildinfo_contains_go_version(self):
        text = load_text("go-app", "buildinfo.txt")
        assert "go1." in text

    def test_buildinfo_contains_uuid_dependency(self):
        text = load_text("go-app", "buildinfo.txt")
        assert "github.com/google/uuid" in text

    def test_buildinfo_contains_exact_version(self):
        text = load_text("go-app", "buildinfo.txt")
        assert "v1.6.0" in text

    def test_buildinfo_records_cgo_enabled(self):
        text = load_text("go-app", "buildinfo.txt")
        assert "CGO_ENABLED=1" in text


class TestRustAuditablePrecision:
    """cargo-auditable should embed Rust crate metadata in the binary."""

    def test_auditable_section_present(self):
        text = load_text("rust-app-auditable", "auditable-check.txt")
        assert "cargo-auditable section found" in text

    def test_standard_build_lacks_auditable_section(self):
        text = load_text("rust-app", "auditable-check.txt")
        assert "no cargo-auditable section" in text


# ---------------------------------------------------------------------------
# H2: Built-in mechanisms are blind to C/system libraries
# ---------------------------------------------------------------------------

class TestBuiltinCBlindSpot:
    """Built-in dependency metadata should not contain C library info."""

    def test_go_buildinfo_missing_libssl(self):
        text = load_text("go-app", "buildinfo.txt")
        assert "libssl" not in text.lower()
        assert "libcrypto" not in text.lower()
        assert "openssl" not in text.lower()

    def test_go_binary_actually_links_libcrypto(self):
        """Confirm the C dependency exists but is invisible to buildinfo."""
        text = load_text("go-app", "ldd.txt")
        assert "libcrypto" in text

    def test_rust_binary_links_libcrypto(self):
        text = load_text("rust-app", "ldd.txt")
        assert "libcrypto" in text


# ---------------------------------------------------------------------------
# H3: Image scanners detect system packages from the base image
# ---------------------------------------------------------------------------

class TestScannerFindsSystemPackages:
    """Scanners should find apk packages from the Chainguard base image."""

    @pytest.mark.parametrize("image", ["go-app", "rust-app", "rust-app-auditable"])
    def test_syft_finds_apk_packages(self, image):
        apk_purls = get_purls_by_type(image, "syft", "pkg:apk/")
        assert len(apk_purls) > 0, f"Syft did not find any apk packages in {image}"

    @pytest.mark.parametrize("image", ["go-app", "rust-app", "rust-app-auditable"])
    def test_syft_finds_glibc(self, image):
        apk_purls = get_purls_by_type(image, "syft", "pkg:apk/")
        glibc_purls = [p for p in apk_purls if "glibc" in p]
        assert len(glibc_purls) > 0, "Syft did not find glibc in Chainguard base image"

    @pytest.mark.parametrize("image", ["go-app", "rust-app", "rust-app-auditable"])
    def test_syft_finds_few_system_packages(self, image):
        """Chainguard glibc-dynamic has ~7 packages, not thousands."""
        apk_purls = get_purls_by_type(image, "syft", "pkg:apk/")
        assert len(apk_purls) < 30, (
            f"Expected minimal package set in {image}, got {len(apk_purls)}"
        )

    @pytest.mark.parametrize("image", ["go-app", "rust-app", "rust-app-auditable"])
    def test_no_debian_packages(self, image):
        """Chainguard images use apk/Wolfi, not dpkg/Debian."""
        deb_purls = get_purls_by_type(image, "syft", "pkg:deb/")
        assert len(deb_purls) == 0, (
            f"Found {len(deb_purls)} Debian packages in a Chainguard image"
        )


# ---------------------------------------------------------------------------
# H4: Image scanners detect Go modules (via debug/buildinfo)
# ---------------------------------------------------------------------------

class TestScannerFindsGoModules:
    """Scanners should read debug/buildinfo and find Go dependencies."""

    def test_syft_finds_go_uuid_module(self):
        go_purls = get_purls_by_type("go-app", "syft", "pkg:golang/")
        uuid_purls = [p for p in go_purls if "google/uuid" in p]
        assert len(uuid_purls) > 0, "Syft did not find google/uuid Go module"

    def test_syft_go_module_has_version(self):
        go_purls = get_purls_by_type("go-app", "syft", "pkg:golang/")
        uuid_purls = [p for p in go_purls if "google/uuid" in p]
        assert any("v1.6.0" in p for p in uuid_purls), (
            "Syft found google/uuid but without correct version"
        )

    def test_syft_finds_go_stdlib(self):
        go_purls = get_purls_by_type("go-app", "syft", "pkg:golang/")
        stdlib_purls = [p for p in go_purls if "stdlib" in p]
        assert len(stdlib_purls) > 0, "Syft did not find Go stdlib"


# ---------------------------------------------------------------------------
# H5: Scanners cannot detect Rust crates without cargo-auditable
# ---------------------------------------------------------------------------

class TestRustStandardBuildOpaque:
    """Without cargo-auditable, Rust crates should be invisible to scanners."""

    def test_syft_finds_zero_cargo_crates(self):
        cargo_purls = get_purls_by_type("rust-app", "syft", "pkg:cargo/")
        assert len(cargo_purls) == 0, (
            f"Syft found {len(cargo_purls)} crates in standard Rust build "
            f"(expected 0): {cargo_purls[:5]}"
        )

    def test_syft_finds_no_rustbinary_purls(self):
        rust_purls = get_purls_by_type("rust-app", "syft", "pkg:rustbinary/")
        assert len(rust_purls) == 0

    def test_syft_still_finds_system_packages(self):
        """Even without crate visibility, Chainguard apk packages should be found."""
        apk_purls = get_purls_by_type("rust-app", "syft", "pkg:apk/")
        assert len(apk_purls) > 0


# ---------------------------------------------------------------------------
# H6: Scanners detect Rust crates when cargo-auditable is used
# ---------------------------------------------------------------------------

class TestRustAuditableBuildVisible:
    """With cargo-auditable, scanners should find Rust crate dependencies."""

    def test_syft_finds_cargo_crates(self):
        cargo_purls = get_purls_by_type("rust-app-auditable", "syft", "pkg:cargo/")
        assert len(cargo_purls) > 0, "Syft found no crates in auditable build"

    def test_syft_finds_openssl_crate(self):
        cargo_purls = get_purls_by_type("rust-app-auditable", "syft", "pkg:cargo/")
        openssl_purls = [p for p in cargo_purls if "openssl" in p.lower()]
        assert len(openssl_purls) > 0, "Syft did not find openssl crate"

    def test_syft_finds_uuid_crate(self):
        cargo_purls = get_purls_by_type("rust-app-auditable", "syft", "pkg:cargo/")
        uuid_purls = [p for p in cargo_purls if "uuid" in p.lower()]
        assert len(uuid_purls) > 0, "Syft did not find uuid crate"

    def test_syft_finds_serde_crate(self):
        cargo_purls = get_purls_by_type("rust-app-auditable", "syft", "pkg:cargo/")
        serde_purls = [p for p in cargo_purls if "/serde@" in p or "/serde_json@" in p]
        assert len(serde_purls) > 0, "Syft did not find serde crate"

    def test_cargo_purls_use_correct_type(self):
        """All Rust crate PURLs should use pkg:cargo/, not pkg:rustbinary/."""
        cargo_purls = get_purls_by_type("rust-app-auditable", "syft", "pkg:cargo/")
        rustbin_purls = get_purls_by_type("rust-app-auditable", "syft", "pkg:rustbinary/")
        assert len(cargo_purls) > 0
        assert len(rustbin_purls) == 0, (
            f"Found {len(rustbin_purls)} pkg:rustbinary/ PURLs "
            f"(expected pkg:cargo/ only)"
        )

    def test_auditable_crates_outnumber_standard_build(self):
        """The auditable build should have strictly more crate PURLs."""
        auditable = get_purls_by_type("rust-app-auditable", "syft", "pkg:cargo/")
        standard = get_purls_by_type("rust-app", "syft", "pkg:cargo/")
        assert len(auditable) > len(standard)


# ---------------------------------------------------------------------------
# H7: Manually copied libraries are invisible to scanners
# ---------------------------------------------------------------------------

class TestCopiedLibrariesInvisible:
    """OpenSSL was COPY'd from the builder, not installed via apk.
    Scanners rely on package databases, so they should miss it entirely."""

    @pytest.mark.parametrize("image", ["go-app", "rust-app", "rust-app-auditable"])
    def test_binary_needs_libcrypto(self, image):
        """The binary genuinely requires libcrypto (confirmed via readelf)."""
        text = load_text(image, "ldd.txt")
        assert "libcrypto" in text

    @pytest.mark.parametrize("image", ["go-app", "rust-app", "rust-app-auditable"])
    def test_scanner_misses_openssl_system_package(self, image):
        """No apk or deb PURL for openssl/libssl should exist."""
        all_purls = get_purls(image, "syft")
        system_ssl = [
            p for p in all_purls
            if (p.startswith("pkg:apk/") or p.startswith("pkg:deb/"))
            and ("libssl" in p or "openssl" in p)
        ]
        assert len(system_ssl) == 0, (
            f"Scanner found OpenSSL as a system package despite manual COPY: "
            f"{system_ssl}"
        )


# ---------------------------------------------------------------------------
# H8: Minimal base images dramatically reduce false positive surface
# ---------------------------------------------------------------------------

class TestMinimalImageSurface:
    """With chainguard/glibc-dynamic, total component counts should be
    in the tens, not thousands. Language dependencies become a significant
    fraction of the SBOM rather than a rounding error."""

    @pytest.mark.parametrize("image", ["go-app", "rust-app", "rust-app-auditable"])
    def test_total_components_under_50(self, image):
        all_purls = get_purls(image, "syft")
        assert len(all_purls) < 50, (
            f"Expected minimal component count, got {len(all_purls)}"
        )

    def test_go_language_deps_are_meaningful_fraction(self):
        """With minimal base, Go modules should be a visible share of the SBOM."""
        all_purls = get_purls("go-app", "syft")
        go_purls = get_purls_by_type("go-app", "syft", "pkg:golang/")
        if len(all_purls) == 0:
            pytest.skip("No Syft output")
        ratio = len(go_purls) / len(all_purls)
        assert ratio > 0.05, (
            f"Go modules are {ratio:.1%} of SBOM ({len(go_purls)}/{len(all_purls)}). "
            f"Expected >5% with minimal base image."
        )

    def test_rust_auditable_crates_are_meaningful_fraction(self):
        """With minimal base, Cargo crates should be a visible share of the SBOM."""
        all_purls = get_purls("rust-app-auditable", "syft")
        cargo_purls = get_purls_by_type("rust-app-auditable", "syft", "pkg:cargo/")
        if len(all_purls) == 0:
            pytest.skip("No Syft output")
        ratio = len(cargo_purls) / len(all_purls)
        assert ratio > 0.2, (
            f"Cargo crates are {ratio:.1%} of SBOM "
            f"({len(cargo_purls)}/{len(all_purls)}). "
            f"Expected >20% with minimal base image."
        )
