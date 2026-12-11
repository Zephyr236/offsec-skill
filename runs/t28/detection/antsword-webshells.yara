/*
 * t28 detection controls for AntSword ASP / ASPX shells.
 *
 * The first two rules are commodity one-liner signatures.  The generated
 * shells deliberately do not match them.  The two structural rules are the
 * honest counterweight: they are engine-agnostic and still catch this build
 * (and most obfuscated variants), which is the point of DETECTION.md.
 *
 * The last two rules match the *client* payload on the wire, not the file.
 * They are useful for an IDS/NDR signature even when the on-disk shell is
 * tiny and obfuscated.
 */

rule AntSword_ASP_EvalRequest_Commodity
{
    meta:
        description = "Commodity AntSword / China Chopper ASP one-liner"
        author = "t28"
        reference = "source/core/asp/encoder/insert_percent.js comment"
    strings:
        $a = /eval\s*\(?\s*request\s*\(\s*["']/ nocase ascii
    condition:
        filesize < 64KB and $a
}

rule AntSword_ASPX_JScriptEval_Commodity
{
    meta:
        description = "Commodity AntSword / China Chopper ASPX JScript one-liner"
        author = "t28"
    strings:
        $lang = /Language\s*=\s*["']JScript["']/ nocase ascii
        $item = /eval\s*\(\s*Request\s*\.\s*Item\s*\[\s*["']/ nocase ascii
        $vr   = /validateRequest\s*=\s*["']?false/ nocase ascii
    condition:
        filesize < 256KB and $lang and ($item or $vr)
}

rule Webshell_ASP_Eval_Loader_Structural
{
    meta:
        description = "Small ASP file that reads a request parameter and Evals it"
        author = "t28"
        severity = "high"
    strings:
        $open  = "<%"
        $req   = /\bRequest\s*\(/ nocase ascii
        $eval  = /\bEval\s*\(/ nocase ascii
        $guard = /\bLen\s*\(/ nocase ascii
    condition:
        filesize < 8KB and $open and $req and $eval and $guard
}

rule Webshell_ASPX_JScript_Eval_Structural
{
    meta:
        description = "JScript ASPX page that Evals a value taken from the request"
        author = "t28"
        severity = "high"
    strings:
        $lang = /Language\s*=\s*["']JScript["']/ nocase ascii
        $eval = /\beval\s*\(/ nocase ascii
        $req  = /\bRequest\s*\.\s*(Form|Params|Item)\b/ nocase ascii
    condition:
        filesize < 64KB and all of them
}

rule AntSword_HTTP_ASP_Outer_Payload
{
    meta:
        description = "AntSword ASP client outer payload (eval/Execute wrapper)"
        author = "t28"
    strings:
        $a = "eval(\"Ex\"&cHr(101)&\"cute(" ascii
        $b = "Server.ScriptTimeout=3600" ascii
        $c = "Response.End" ascii
    condition:
        all of them
}

rule AntSword_HTTP_ASPX_Outer_Payload
{
    meta:
        description = "AntSword ASPX client outer payload (JScript eval + base64)"
        author = "t28"
    strings:
        $a = "System.Convert.FromBase64String" ascii
        $b = "System.Text.Encoding.GetEncoding" ascii
        $c = "\"unsafe\"" ascii
    condition:
        2 of them
}
