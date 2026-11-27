#!/usr/bin/env python3
"""HV-169: Zen Maru Gothic's spacing accents take their own room again.

Zen Maru Gothic (googlefonts/zen-marugothic, as Google Fonts serves its Latin
subset) puts seven *spacing* characters in GDEF's mark class and in its
mark-attachment lookups: ` U+0060, ¨ U+00A8, ´ U+00B4, ¸ U+00B8, ˆ U+02C6,
˚ U+02DA, ˜ U+02DC. Browsers then give them no advance and hang them on a
neighbouring letter, so "`a`b`c" reads as accented letters. The real combining
marks (gravecomb, acutecomb, tildecomb, uni0308) are separate glyphs and stay
marks.

This sets the seven glyphs to GDEF class 1 (base) and takes them out of every
mark-attachment lookup (GPOS types 4, 5 and 6, inside extension lookups too):
their mark coverage and the parallel MarkArray/Mark2Array records. A lookup
left with nothing to attach (the font's mark-to-mark lookup for the cedilla
alone) is removed, and the features' lookup indices are renumbered, rather than
kept as an empty subtable that a font sanitizer might refuse.

Nothing else changes, and it checks that before writing: every other glyph's
class, the rest of GDEF, every other GPOS lookup (bases, ligatures, kerning,
flags, filtering sets) and every other table are the same as the original's
(compared as fontTools XML dumps); timestamps and bounding boxes are kept.

A one-off whose output is committed: web/fonts/zenmarugothic-{500,700,900}-
latin.woff2 are already fixed. Run it again only on a new copy of the font:

    python3 -m venv /tmp/fontfix && /tmp/fontfix/bin/pip install fonttools brotli
    /tmp/fontfix/bin/python -I web/fonts/fix-zen-maru-marks.py \\
        web/fonts/zenmarugothic-500-latin.woff2 \\
        web/fonts/zenmarugothic-700-latin.woff2 \\
        web/fonts/zenmarugothic-900-latin.woff2

Each file is rewritten in place; one already fixed is left alone ("nothing to
fix"). `--check` only reports. Needs fontTools and brotli (for woff2).
"""
import io
import sys

from fontTools.misc.xmlWriter import XMLWriter
from fontTools.ttLib import TTFont

SPACING = [0x0060, 0x00A8, 0x00B4, 0x00B8, 0x02C6, 0x02DA, 0x02DC]


def load(src):
    return TTFont(src, recalcBBoxes=False, recalcTimestamp=False)


def spacing_glyphs(font):
    cmap = font.getBestCmap()
    return [cmap[u] for u in SPACING if u in cmap]


def unwrap(lk):
    """A lookup's (type, subtables), extension lookups unwrapped."""
    if lk.LookupType == 9:
        return lk.SubTable[0].ExtSubTable.LookupType, [st.ExtSubTable for st in lk.SubTable]
    return lk.LookupType, list(lk.SubTable)


def mark_sides(st, typ):
    """[(coverage, records list)] of a mark-attachment subtable's mark sides."""
    if typ in (4, 5):
        return [(st.MarkCoverage, st.MarkArray.MarkRecord)]
    if typ == 6:
        return [(st.Mark1Coverage, st.Mark1Array.MarkRecord), (st.Mark2Coverage, st.Mark2Array.Mark2Record)]
    return []


def problems(font, names):
    """What's still wrong: the glyphs in the mark class or in a mark coverage."""
    out = []
    classes = font["GDEF"].table.GlyphClassDef.classDefs
    out += [f"{g}: GDEF class {classes.get(g)}" for g in names if classes.get(g) == 3]
    for i, lk in enumerate(font["GPOS"].table.LookupList.Lookup):
        typ, sts = unwrap(lk)
        for st in sts:
            for cov, _ in mark_sides(st, typ):
                out += [f"{g}: in GPOS lookup {i}'s mark coverage" for g in names if g in cov.glyphs]
    return out


def fix(font, names):
    """Fixes `font` in place; returns {old lookup index: new index} for the lookups kept."""
    classes = font["GDEF"].table.GlyphClassDef.classDefs
    for g in names:
        classes[g] = 1
    gpos = font["GPOS"].table
    empty = set()
    for i, lk in enumerate(gpos.LookupList.Lookup):
        typ, sts = unwrap(lk)
        if typ not in (4, 5, 6):
            continue
        for st in sts:
            for cov, records in mark_sides(st, typ):
                keep = [k for k, g in enumerate(cov.glyphs) if g not in names]
                records[:] = [records[k] for k in keep]
                cov.glyphs = [cov.glyphs[k] for k in keep]
            if typ in (4, 5):
                st.MarkArray.MarkCount = len(st.MarkArray.MarkRecord)
            else:
                st.Mark1Array.MarkCount = len(st.Mark1Array.MarkRecord)
                st.Mark2Array.Mark2Count = len(st.Mark2Array.Mark2Record)
        # nothing left to attach: the first mark side of every subtable is empty
        if all(not mark_sides(st, typ)[0][0].glyphs for st in sts):
            empty.add(i)
    if not empty:
        return {i: i for i in range(len(gpos.LookupList.Lookup))}
    # a lookup a contextual lookup calls can't go without rewriting it: not needed here
    for lk in gpos.LookupList.Lookup:
        typ, sts = unwrap(lk)
        assert typ not in (7, 8), "contextual GPOS lookups: renumbering them isn't written"
    remap = {}
    kept = []
    for i, lk in enumerate(gpos.LookupList.Lookup):
        if i not in empty:
            remap[i] = len(kept)
            kept.append(lk)
    gpos.LookupList.Lookup = kept
    gpos.LookupList.LookupCount = len(kept)
    for fr in gpos.FeatureList.FeatureRecord:
        fr.Feature.LookupListIndex = [remap[i] for i in fr.Feature.LookupListIndex if i in remap]
        fr.Feature.LookupCount = len(fr.Feature.LookupListIndex)
    return remap


def xml(obj, font):
    buf = io.StringIO()
    obj.toXML(XMLWriter(buf, newlinestr="\n"), font)
    return buf.getvalue()


def table_xml(font, tag):
    buf = io.StringIO()
    font[tag].toXML(XMLWriter(buf, newlinestr="\n"), font)
    text = buf.getvalue()
    if tag == "head":  # the whole-file checksum, recomputed on save, is the one field that must change
        text = "\n".join(line for line in text.split("\n") if "checkSumAdjustment" not in line)
    return text


def lookup_view(font, lk):
    """A lookup as (header, [subtable views]): a mark side as {glyph: record XML},
    everything else as XML."""
    typ, sts = unwrap(lk)
    head = (lk.LookupType, typ, lk.LookupFlag, getattr(lk, "MarkFilteringSet", None))
    subs = []
    for st in sts:
        sides = mark_sides(st, typ)
        if not sides:
            subs.append(xml(st, font))
            continue
        view = {"sides": [{g: xml(r, font) for g, r in zip(cov.glyphs, recs)} for cov, recs in sides],
                "classes": st.ClassCount}
        if typ == 4:
            view["bases"] = xml(st.BaseCoverage, font) + xml(st.BaseArray, font)
        elif typ == 5:
            view["ligatures"] = xml(st.LigatureCoverage, font) + xml(st.LigatureArray, font)
        subs.append(view)
    return head, subs


def without(view, names):
    head, subs = view
    out = []
    for s in subs:
        if isinstance(s, dict):
            s = dict(s, sides=[{g: r for g, r in side.items() if g not in names} for side in s["sides"]])
        out.append(s)
    return head, out


def verify(before, after, names, remap):
    """Raises unless `after` is `before` with exactly the intended change."""
    left = problems(after, names)
    assert not left, left
    a, b = before["GDEF"].table, after["GDEF"].table
    ca, cb = a.GlyphClassDef.classDefs, b.GlyphClassDef.classDefs
    for g in set(ca) | set(cb):
        want = 1 if g in names else ca.get(g)
        assert cb.get(g) == want, (g, ca.get(g), cb.get(g))
    for attr in ("MarkAttachClassDef", "MarkGlyphSetsDef", "AttachList", "LigCaretList", "Version"):
        x, y = getattr(a, attr, None), getattr(b, attr, None)
        if hasattr(x, "toXML"):
            x, y = xml(x, before), xml(y, after)
        assert x == y, f"GDEF {attr} changed"
    ga, gb = before["GPOS"].table, after["GPOS"].table
    la, lb = ga.LookupList.Lookup, gb.LookupList.Lookup
    assert len(lb) == len(remap)
    for old, new in remap.items():
        va = without(lookup_view(before, la[old]), names)
        vb = lookup_view(after, lb[new])
        assert va == vb, f"GPOS lookup {old} (now {new}) changed beyond the seven"
    for old in set(range(len(la))) - set(remap):
        typ, sts = unwrap(la[old])
        assert typ in (4, 5, 6), old
        for st in sts:  # removed only because it held nothing but the seven
            assert set(mark_sides(st, typ)[0][0].glyphs) <= set(names), old
    assert xml(ga.ScriptList, before) == xml(gb.ScriptList, after)
    fa = [(fr.FeatureTag, [remap[i] for i in fr.Feature.LookupListIndex if i in remap]) for fr in ga.FeatureList.FeatureRecord]
    fb = [(fr.FeatureTag, list(fr.Feature.LookupListIndex)) for fr in gb.FeatureList.FeatureRecord]
    assert fa == fb, (fa, fb)
    for tag in sorted(before.keys()):
        if tag in ("GDEF", "GPOS", "GlyphOrder"):
            continue
        assert table_xml(before, tag) == table_xml(after, tag), f"table {tag} changed"
    assert before.getGlyphOrder() == after.getGlyphOrder()


def main(argv):
    check = "--check" in argv
    paths = [p for p in argv if p != "--check"]
    if not paths:
        print(__doc__)
        return 2
    bad = 0
    for path in paths:
        font = load(path)
        names = spacing_glyphs(font)
        left = problems(font, names)
        if not left:
            print(f"{path}: nothing to fix")
            continue
        if check:
            print(f"{path}: {len(left)} to fix: " + "; ".join(left))
            bad += 1
            continue
        n_lookups = len(font["GPOS"].table.LookupList.Lookup)
        remap = fix(font, names)
        out = io.BytesIO()
        font.save(out)
        verify(load(path), load(io.BytesIO(out.getvalue())), names, remap)
        with open(path, "wb") as f:
            f.write(out.getvalue())
        gone = [i for i in range(n_lookups) if i not in remap]
        print(f"{path}: fixed {', '.join(names)}"
              + (f"; removed GPOS lookup {', '.join(map(str, gone))} (nothing left to attach)" if gone else "")
              + f"; checked ({len(out.getvalue())} bytes)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
