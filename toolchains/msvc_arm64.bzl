"""Windows ARM64 MSVC toolchain discovery for Buck2."""

load("@prelude//cxx:cxx_toolchain_types.bzl", "LinkerType")
load("@prelude//os_lookup:defs.bzl", "ScriptLanguage")
load("@prelude//toolchains:cxx.bzl", "CxxToolsInfo")
load("@prelude//utils:cmd_script.bzl", "cmd_script")

def _find_msvc_arm64_tools_impl(ctx: AnalysisContext) -> list[Provider]:
    cl_json = ctx.actions.declare_output("cl.exe.json", has_content_based_path = False)
    cvtres_json = ctx.actions.declare_output("cvtres.exe.json", has_content_based_path = False)
    lib_json = ctx.actions.declare_output("lib.exe.json", has_content_based_path = False)
    armasm64_json = ctx.actions.declare_output("armasm64.exe.json", has_content_based_path = False)
    link_json = ctx.actions.declare_output("link.exe.json", has_content_based_path = False)
    rc_json = ctx.actions.declare_output("rc.exe.json", has_content_based_path = False)

    ctx.actions.run(
        [
            ctx.attrs._vswhere[RunInfo],
            cmd_args("--cl=", cl_json.as_output(), delimiter = ""),
            cmd_args("--cvtres=", cvtres_json.as_output(), delimiter = ""),
            cmd_args("--lib=", lib_json.as_output(), delimiter = ""),
            cmd_args("--armasm64=", armasm64_json.as_output(), delimiter = ""),
            cmd_args("--link=", link_json.as_output(), delimiter = ""),
            cmd_args("--rc=", rc_json.as_output(), delimiter = ""),
        ],
        category = "vswhere_arm64",
        local_only = True,
    )

    run_msvc_tool = ctx.attrs._run_msvc_tool[RunInfo]

    def wrap(name: str, tool_json: Artifact) -> cmd_args:
        return cmd_script(
            actions = ctx.actions,
            name = name,
            cmd = cmd_args(run_msvc_tool, tool_json),
            language = ScriptLanguage("bat"),
        )

    cl = wrap("cl", cl_json)
    cvtres = wrap("cvtres", cvtres_json)
    lib = wrap("lib", lib_json)
    armasm64 = wrap("armasm64", armasm64_json)
    link = wrap("link", link_json)
    rc = wrap("rc", rc_json)
    wrapped_linker = cmd_script(
        actions = ctx.actions,
        name = "windows_arm64_linker",
        cmd = cmd_args(ctx.attrs._linker_wrapper[RunInfo], link),
        language = ScriptLanguage("bat"),
    )

    return [
        DefaultInfo(),
        CxxToolsInfo(
            compiler = cl,
            compiler_type = "windows",
            cxx_compiler = cl,
            asm_compiler = armasm64,
            asm_compiler_type = "windows_ml64",
            rc_compiler = rc,
            cvtres_compiler = cvtres,
            archiver = lib,
            archiver_type = "windows",
            linker = wrapped_linker,
            linker_type = LinkerType("windows"),
        ),
    ]

find_msvc_arm64_tools = rule(
    impl = _find_msvc_arm64_tools_impl,
    attrs = {
        "_linker_wrapper": attrs.exec_dep(providers = [RunInfo], default = "prelude//cxx/tools:linker_wrapper"),
        "_run_msvc_tool": attrs.dep(providers = [RunInfo], default = "prelude//toolchains/msvc:run_msvc_tool"),
        "_vswhere": attrs.dep(providers = [RunInfo], default = "toolchains//:msvc-arm64-vswhere"),
    },
)
