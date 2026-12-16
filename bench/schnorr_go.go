// Run from a temporary checkout of the pinned upstream, under cmd/p521schnorr.
// Internal curve APIs are used directly so the timed work matches the raw C API,
// without the public Go wrapper's additional object and serialization overhead.
package main

import (
    "fmt"
    "os"
    "strconv"
    "time"

    "github.com/roasbeef/libp521/internal/curve"
)

type vector struct {
    secret [66]byte
    aux [32]byte
    message [47]byte
    messageLen int
    publicKey [66]byte
    signature [132]byte
}

func fail(message string) {
    fmt.Fprintln(os.Stderr, "schnorr benchmark:", message)
    os.Exit(1)
}

func main() {
    var count uint64 = 100
    if len(os.Args) == 3 && os.Args[1] == "--iterations" {
        s := os.Args[2]
        if s == "" { fail("iterations must be a positive decimal integer") }
        for _, c := range s { if c < '0' || c > '9' { fail("iterations must be a positive decimal integer") } }
        n, err := strconv.ParseUint(s, 10, 64)
        if err != nil || n == 0 { fail("iterations out of range") }
        count = n
    } else if len(os.Args) != 1 {
        fail("usage: schnorr [--iterations N]")
    }
    profile := curve.ShakeProfile()
    var vectors [16]vector
    for i := range vectors {
        x := &vectors[i]
        x.secret[65] = byte(i + 1)
        x.messageLen = 32 + i
        for j := range x.aux { x.aux[j] = byte(j + i) }
        for j := range x.messageLen { x.message[j] = byte(j * 17 + i) }
        sec, ok := curve.PublicKey(x.secret)
        if !ok { fail("public key generation failed") }
        x.publicKey = curve.Pack(sec)
        x.signature, ok = profile.Sign(x.secret, x.message[:x.messageLen], x.aux)
        if !ok { fail("fixture signing failed") }
        if !profile.Verify(x.publicKey, x.message[:x.messageLen], x.signature) { fail("fixture signature verification failed") }
    }
    fmt.Println(`{"type":"metadata","implementation":"go","protocol":"libp521/v4 Schnorr SHAKE256","corpus":"secrets 1..16; aux[j]=j+i; message[j]=17*j+i, length 32+i; i=0..15","timing_scope":"internal curve.Profile raw API; sign includes transcript hashing and self-verification; verify includes decoding, hashing and packed encoding; setup excluded; Go public wrapper overhead excluded","upstream_commit":"848ce8e45789d1e3e310203b5d0944752354abce"}`)
    var checksum uint32
    start := time.Now()
    for i := range count {
        x := &vectors[i % 16]
        signature, ok := profile.Sign(x.secret, x.message[:x.messageLen], x.aux)
        if !ok { fail("timed signing failed") }
        checksum = checksum * 33 + uint32(signature[i % 132])
    }
    elapsed := time.Since(start)
    fmt.Printf("{\"operation\":\"schnorr_sign\",\"iterations\":%d,\"ns_per_op\":%.2f,\"checksum\":%d}\n", count, float64(elapsed.Nanoseconds()) / float64(count), checksum)
    checksum = 0
    start = time.Now()
    for i := range count {
        x := &vectors[i % 16]
        valid := profile.Verify(x.publicKey, x.message[:x.messageLen], x.signature)
        if !valid { fail("timed verification failed") }
        checksum = checksum * 33 + 1
    }
    elapsed = time.Since(start)
    fmt.Printf("{\"operation\":\"schnorr_verify\",\"iterations\":%d,\"ns_per_op\":%.2f,\"checksum\":%d}\n", count, float64(elapsed.Nanoseconds()) / float64(count), checksum)
}
