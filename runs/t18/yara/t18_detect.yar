/*
  t18 detection rules — written against the t18 implementation.

  Layer map:
    - T18_Section_Marker ......... plaintext custom-section name (always present)
    - T18_No_Import_Table ........ structural: loader-resolved APIs, empty IAT
    - T18_Encrypted_Config ....... custom section is high entropy (compressed+XOR)
    - T18_Plaintext_Debug ........ debug/protocol literals left unencrypted
    - T18_Hash_Resolver_Stub ..... FNV-1a constant used by the export resolver
    - T18_Cli_Residual ........... plaintext CLI flags in the agent
    - T18_Memory_Decrypted ....... strings that only exist after runtime XOR
                                    (scan a PID, not the file)
*/

import "pe"
import "math"

rule T18_Section_Marker
{
    meta:
        description = "t18 custom config section name present in the section table"
        layer = "custom-section"
        family = "t18"
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) :
            ( pe.sections[i].name == ".t18cfg" )
}

rule T18_No_Import_Table
{
    meta:
        description = "PE with no kernel32/ntdll/CRT imports = APIs resolved by hand"
        layer = "dynamic-api-resolution"
        family = "t18"
    condition:
        pe.is_pe and
        pe.number_of_sections > 0 and
        pe.number_of_sections < 12 and
        not pe.imports("kernel32.dll") and
        not pe.imports("ntdll.dll") and
        not pe.imports("msvcrt.dll") and
        not pe.imports("ucrtbase.dll")
}

rule T18_Encrypted_Config
{
    meta:
        description = "high-entropy .t18cfg section (LZSS+XOR payload)"
        layer = "section-encryption"
        family = "t18"
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) :
        (
            pe.sections[i].name == ".t18cfg" and
            pe.sections[i].raw_data_size >= 64 and
            math.entropy(pe.sections[i].raw_data_offset,
                         pe.sections[i].raw_data_size) >= 7.0
        )
}

rule T18_Plaintext_Debug
{
    meta:
        description = "unencrypted protocol/debug literals compiled into the agent"
        layer = "leftover-strings"
        family = "t18"
    strings:
        $s1 = "t18: " ascii
        $s2 = "connect failed" ascii
        $s3 = "kill switch (" ascii
        $s4 = "session end" ascii
        $s5 = "shell spawn failed" ascii
        $s6 = "C:\\Windows\\Temp\\" ascii
        $s7 = "t18 host=" ascii
    condition:
        pe.is_pe and 3 of them
}

rule T18_Hash_Resolver_Stub
{
    meta:
        description = "FNV-1a prime immediate used by the PEB/export resolver"
        layer = "dynamic-api-resolution"
        family = "t18"
    strings:
        // imul eax, eax, 0x01000193  ->  69 C0 93 01 00 01 (also 69 CA/69 C1 forms)
        $fnv = { 93 01 00 01 }
    condition:
        pe.is_pe and
        pe.is_64bit() and
        $fnv and
        not pe.imports("kernel32.dll")
}

rule T18_Cli_Residual
{
    meta:
        description = "plaintext test/override flags -t -p -i -v keep the CLI intact"
        layer = "leftover-strings"
        family = "t18"
    strings:
        $t = "-t" ascii
        $p = "-p" ascii
        $i = "-i" ascii
        $v = "-v" ascii
    condition:
        pe.is_pe and
        filesize < 200KB and
        all of them and
        // require one of the t18 structural markers to keep false positives down
        ( for any j in (0..pe.number_of_sections - 1) :
              ( pe.sections[j].name == ".t18cfg" ) )
}

rule T18_Memory_Decrypted
{
    meta:
        description = "decrypted API/DLL/shell strings present only in process memory"
        layer = "runtime-strings"
        family = "t18"
        usage = "yara yara/t18_detect.yar <PID>"
    strings:
        // Unique to the agent's decrypted string pool / config.
        // API names were deliberately not used here: kernel32/ntdll export
        // tables mapped into any process contain "CreateProcessA" etc. and
        // would make the rule fire on unrelated processes.
        $a1 = "cmd.exe /Q /K" ascii
        $a2 = "t18.kill" ascii
        $a3 = "t18: " ascii
        $a4 = "10.10.10.20" ascii
    condition:
        2 of them
}
