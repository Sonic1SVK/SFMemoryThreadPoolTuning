set_xmakever("3.0.0")

set_project("SFMemoryThreadPoolTuning")
set_version("1.0.0")
set_arch("x64")
set_languages("c++23")
set_warnings("allextra")
set_encodings("utf-8")

add_rules("mode.release", "mode.debug")

target("SFMemoryThreadPoolTuning")
    set_kind("shared")
    set_prefixname("")
    set_extension(".dll")
    set_basename("SFMemoryThreadPoolTuning")

    add_files("src/*.cpp")
    add_includedirs("src", { public = true })

    add_defines("UNICODE", "_UNICODE", "NOMINMAX", "WIN32_LEAN_AND_MEAN")
    add_syslinks("kernel32", "shell32", "ole32", "uuid")

    if is_mode("release") then
        set_optimize("fastest")
        set_strip("all")
    end
