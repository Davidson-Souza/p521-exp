// This harness-only file is copied into the pinned upstream internal/curve
// package in a temporary checkout. No upstream arithmetic is changed.
package curve

// HarnessEquation uses the SAME separate-multiply composition as upstream
// schnorr.go: mulBase(z).add(p.mul(challenge).neg()). Here b already carries
// its intended sign; no Schnorr transcript or ECDSA semantics are implied.
// SEC1 parsing and uncompressed output match the C public equation API.
func HarnessEquation(a [66]byte, sec [133]byte, b [66]byte) ([133]byte, bool) {
    var out [133]byte
    ka, oka := parseScalar(a)
    kb, okb := parseScalar(b)
    if !oka || !okb || sec[0] != 4 {
        return out, false
    }
    x, okx := decode([66]byte(sec[1:67]))
    y, oky := decode([66]byte(sec[67:]))
    if !okx || !oky || y.square() != x.square().sub(field{3}).mul(x).add(curveB()) {
        return out, false
    }
    p := point{x, y, field{1}}
    q := mulBase(ka).add(p.mul(kb))
    if q.isInfinity() {
        return out, true
    }
    qx, qy := q.affine()
    xb, yb := qx.bytes(), qy.bytes()
    out[0] = 4
    copy(out[1:67], xb[:])
    copy(out[67:], yb[:])
    return out, true
}

// Package init already built this table. Rebuild it once explicitly to measure
// setup independently; the timed hot loop never builds the fixed-base table.
func HarnessRebuildGeneratorTable() {
    generatorRows = buildRows()
}
