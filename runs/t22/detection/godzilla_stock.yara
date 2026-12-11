/*
 * Stock Godzilla template signatures.
 * Used as a negative control: the generated loaders should NOT match.
 * Run:  yara -r detection/godzilla_stock.yara shell.asp shell.aspx
 */
rule Godzilla_Stock_Strings
{
    meta:
        description = "Contiguous strings from stock Godzilla ASP/ASPX templates"
        author = "t22"
        date = "2026-12-11"
    strings:
        $asp1 = /Session\(\s*"payload"\s*\)/
        $asp2 = /Session\[\s*"payload"\s*\]/
        $asp3 = "bin.base64" ascii nocase
        $asp4 = "ADODB.Stream" ascii nocase
        $asp5 = "Msxml2.DOMDocument.3.0" ascii nocase
        $asp6 = "Scripting.Dictionary" ascii nocase
        $asp7 = "Function Base64Decode(ByVal" ascii nocase
        $cs1  = "RijndaelManaged" ascii nocase
        $cs2  = "Assembly.Load(" ascii
        $cs3  = /CreateInstance\(\s*"LY"\s*\)/
        $cs4  = "System.Reflection.Assembly" ascii
    condition:
        any of them
}
