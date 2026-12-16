// Built only inside an isolated pinned libp521 checkout by compare.py.
package main

import (
    "bufio"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "os"
    "strconv"
    "strings"
    "time"

    "github.com/roasbeef/libp521/internal/curve"
)

const referenceCommit = "848ce8e45789d1e3e310203b5d0944752354abce"
const generatorHex = "04" +
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3d" +
    "baa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66" +
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e66" +
    "2c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"

type vector struct {
    a [66]byte
    p [133]byte
    b [66]byte
}

func fail(err any) {
    fmt.Fprintln(os.Stderr, err)
    os.Exit(1)
}

func decode(dst []byte, text string) {
    if len(text) != 2*len(dst) {
        fail("incorrect vector field length")
    }
    if _, err := hex.Decode(dst, []byte(text)); err != nil {
        fail(err)
    }
}

func inputVectors() []vector {
    var vectors []vector
    scanner := bufio.NewScanner(os.Stdin)
    for scanner.Scan() {
        fields := strings.Fields(scanner.Text())
        if len(fields) != 3 {
            fail("expected: a66hex point133hex b66hex")
        }
        var v vector
        decode(v.a[:], fields[0])
        decode(v.p[:], fields[1])
        decode(v.b[:], fields[2])
        vectors = append(vectors, v)
    }
    if err := scanner.Err(); err != nil {
        fail(err)
    }
    return vectors
}

func equation(v vector) [133]byte {
    out, ok := curve.HarnessEquation(v.a, v.p, v.b)
    if !ok {
        fail("invalid equation input")
    }
    return out
}

func main() {
    mode, iterations := "default", 1000
    if len(os.Args) == 2 && os.Args[1] == "--vectors" {
        mode = "vectors"
    } else if len(os.Args) == 3 && (os.Args[1] == "--iterations" || os.Args[1] == "--bench-vectors") {
        n, err := strconv.Atoi(os.Args[2])
        if err != nil || n <= 0 {
            fail("iterations must be positive")
        }
        iterations = n
        if os.Args[1] == "--bench-vectors" {
            mode = "bench-vectors"
        }
    } else if len(os.Args) != 1 {
        fail("usage: reference [--iterations N | --vectors | --bench-vectors N]")
    }
    if mode == "vectors" {
        writer := bufio.NewWriter(os.Stdout)
        for _, v := range inputVectors() {
            out := equation(v)
            fmt.Fprintf(writer, "%x\n", out)
        }
        if err := writer.Flush(); err != nil {
            fail(err)
        }
        return
    }
    var vectors []vector
    if mode == "bench-vectors" {
        vectors = inputVectors()
        if len(vectors) == 0 {
            fail("empty benchmark corpus")
        }
    } else {
        var v vector
        decode(v.p[:], generatorHex)
        for i := range v.a {
            v.a[i] = byte(37*i + 11)
            v.b[i] = byte(19*i + 23)
        }
        v.a[0] &= 1
        v.b[0] &= 1
        vectors = []vector{v}
    }
    start := time.Now()
    curve.HarnessRebuildGeneratorTable()
    initialization := time.Since(start)
    for _, v := range vectors {
        equation(v)
    }
    var checksum uint32
    start = time.Now()
    for i := range iterations {
        out := equation(vectors[i%len(vectors)])
        checksum += uint32(out[i%133])
    }
    elapsed := time.Since(start)
    encoder := json.NewEncoder(os.Stdout)
    if err := encoder.Encode(map[string]any{
        "implementation": "Roasbeef/libp521", "commit": referenceCommit,
        "baseline": "upstream separate mulBase(a)+P.mul(b), not joint wNAF",
        "generator_table_rebuild_ns": initialization.Nanoseconds(),
        "setup_note": "package-init table construction excluded; explicit rebuild measured separately",
    }); err != nil {
        fail(err)
    }
    if err := encoder.Encode(map[string]any{
        "operation": "aG+bP", "iterations": iterations, "corpus_size": len(vectors),
        "ns_per_op": float64(elapsed.Nanoseconds())/float64(iterations), "checksum": checksum,
    }); err != nil {
        fail(err)
    }
}
