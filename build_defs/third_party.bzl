"""The rules that the generated third-party/rust/BUCK calls.

They are the prelude's reindeer macros with two changes: a crate, and the C
libraries of its fixups, are limited to the hosts whose reindeer platform
uses the crate, and crate archives define no test.
"""

load("@prelude//http_archive:http_archive.bzl", "http_archive_impl")
load("@prelude//rules.bzl", "clone_rule")
load("@prelude//rust:cargo_package.bzl", "apply_platform_attrs", "get_reindeer_platforms", _cargo = "cargo")
load("@prelude//utils:selects.bzl", "selects")

# Reindeer platforms in reindeer.toml.
_PLATFORMS = {
    "linux-arm64": True,
    "linux-x86_64": True,
    "macos-arm64": True,
    "macos-x86_64": True,
    "windows-arm64": True,
    "windows-msvc": True,
}

def _crate_archive_impl(ctx: AnalysisContext) -> list[Provider]:
    # The prelude's http_archive also returns a test that only materializes
    # the archive, so `buck2 test //...` would report one per crate.
    return [p for p in http_archive_impl(ctx) if not isinstance(p, ExternalRunnerTestInfo)]

# The downloaded source of a crates.io crate.
crate_archive = clone_rule("http_archive", impl_override = _crate_archive_impl)

def _platform_gated(name: str, kwargs: dict) -> dict:
    """Limits a rule to the hosts in its `platform` attribute.

    reindeer.toml sets `platform_compatibility_on_all_targets`, so the
    attribute names every platform that uses the crate.
    """
    if "compatible_with" in kwargs or "target_compatible_with" in kwargs:
        fail("{}: a fixup sets compatibility; the reindeer platforms limit crates".format(name))
    platforms = kwargs.get("platform", {})
    for platform in platforms:
        if platform not in _PLATFORMS:
            fail("reindeer platform `{}` is not listed in build_defs/third_party.bzl".format(platform))
    if len(platforms) == len(_PLATFORMS):
        return kwargs
    return kwargs | {
        "target_compatible_with": selects.apply(
            get_reindeer_platforms(),
            lambda plat: [] if plat in platforms else ["prelude//:none"],
        ),
    }

def _rust_library(name: str, **kwargs):
    # A fixup's linker_flags are meant for the executables that link the
    # crate. rustc links an executable with the link info of its native deps
    # only, which leaves out a Rust library's exported_linker_flags, so the
    # flags go on a native library that the crate depends on.
    linker_flags = kwargs.pop("linker_flags", None)
    for platform, attrs in kwargs.get("platform", {}).items():
        if "linker_flags" in attrs:
            fail("{}: platform {} sets linker_flags; set them for all platforms".format(name, platform))
    if linker_flags:
        flags_name = name + "-linker-flags"
        _prebuilt_cxx_library(
            name = flags_name,
            header_only = True,
            exported_linker_flags = linker_flags,
            platform = {platform: {} for platform in kwargs.get("platform", {})},
            visibility = [],
        )
        kwargs["deps"] = kwargs.get("deps", []) + [":" + flags_name]

    # Proc macros are not limited: the prelude wraps each in an alias that
    # takes no compatibility attributes, and an alias of a limited macro fails
    # analysis on other hosts. A macro that only another host uses is
    # outside the graph of //crates/... on this host.
    if not kwargs.get("proc_macro"):
        kwargs = _platform_gated(name, kwargs)
    _cargo.rust_library(name = name, **kwargs)

def _rust_binary(name: str, crate: str | None = None, **kwargs):
    # Build scripts run on the execution platform, which the prelude selects
    # per target platform; only the crates themselves are limited.
    if crate != "build_script_build":
        kwargs = _platform_gated(name, kwargs)
    _cargo.rust_binary(name = name, crate = crate, **kwargs)

def _cxx_library(name: str, **kwargs):
    kwargs = _platform_gated(name, kwargs)
    platform = kwargs.pop("platform", {})
    native.cxx_library(name = name, **apply_platform_attrs(platform, kwargs))

def _prebuilt_cxx_library(name: str, **kwargs):
    kwargs = _platform_gated(name, kwargs)
    platform = kwargs.pop("platform", {})
    native.prebuilt_cxx_library(name = name, **apply_platform_attrs(platform, kwargs))

cargo = struct(
    cxx_library = _cxx_library,
    http_archive = crate_archive,
    prebuilt_cxx_library = _prebuilt_cxx_library,
    rust_binary = _rust_binary,
    rust_library = _rust_library,
)
