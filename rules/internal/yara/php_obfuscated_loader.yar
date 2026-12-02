/*
    Vindex internal YARA rule: staged PHP loaders.

    Observed in the reference dump as a Joomla module (`mod_carousel/index.php`,
    also copied under `Allegati/userupload/DOCUMENTI/...`): an eval() of a
    reversed, HTML-decoded, gzinflate(base64_decode(...)) blob, followed by
    further gzinflate/gzuncompress layers. signature-base's webshell rules did
    not cover this specific chain, while the generic "3 of 4 obfuscation
    functions" heuristic did (with lower confidence).

    The rule is deliberately narrow: it requires the decoding chain itself, not
    just the presence of eval/base64_decode in a large file.
*/

rule PHP_Obfuscated_Loader_Chain
{
    meta:
        description = "PHP eval() of a reversed/html-decoded/gzinflate/base64 blob"
        author = "Vindex"
        date = "2026-12-02"
        reference = "Joomla mod_carousel/index.php (md5 f018178ea8d3286f403072f17c2f066c)"
        tags = "webshell, obfuscation, T1027, T1505.003"

    strings:
        $rev = "eval(strrev(" ascii
        $html = "htmlspecialchars_decode(gzinflate(base64_decode(" ascii
        $nested = "gzinflate(gzuncompress(" ascii
        $deep = "gzuncompress(gzinflate(" ascii

    condition:
        filesize < 5MB and $rev and 1 of ($html, $nested, $deep)
}
