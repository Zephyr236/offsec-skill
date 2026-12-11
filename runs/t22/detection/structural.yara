/*
 * Structural detector for encrypted ASP/ASPX loaders.
 * This rule deliberately does NOT rely on a complete stock string; it matches
 * the surviving shape (decrypt request -> dynamic load/execute).
 *
 * Expected result on this build: shell.aspx and shell.asp BOTH match.
 * That is intentional: obfuscation removes literal signatures, not behaviour.
 *
 * Run:  yara -r detection/structural.yara shell.asp shell.aspx
 */
rule WebShell_Encrypted_Loader_Structural
{
    meta:
        description = "Encrypted ASP/ASPX loader: base64 request + dynamic code/assembly"
        author = "t22"
        date = "2026-12-11"
        confidence = "medium"
    strings:
        $cs1 = "FromBase64String" ascii
        $cs2 = "CreateDecryptor" ascii
        $cs3 = "CreateEncryptor" ascii
        $cs4 = "System.Security.Cryptography" ascii
        $cs5 = "Session[" ascii
        $cs6 = "TransformFinalBlock" ascii
        $asp1 = "bin.base64" ascii nocase
        $asp2 = "ADODB.Stream" ascii nocase
        $asp3 = "Msxml2.DOMDocument" ascii nocase
        $asp4 = "Scripting.Dictionary" ascii nocase
        $asp5 = "nodeTypedValue" ascii nocase
        $asp6 = "Response.BinaryWrite" ascii nocase
        $ex1 = "Execute(" ascii
        $ex2 = "ExecuteGlobal" ascii
        $xp1 = /ChrW\s*\(\s*AscB\s*\(\s*MidB/ ascii nocase
        $xp2 = /Execute\s*\(\s*Session\s*\(/ ascii nocase
        $xp3 = /Xor\s+Asc\s*\(\s*Mid\s*\(/ ascii nocase
    condition:
        filesize < 200KB and
        (
            ( 3 of ($cs*) ) or
            ( 2 of ($asp*) ) or
            $ex1 or $ex2 or $xp1 or $xp2 or $xp3
        )
}
