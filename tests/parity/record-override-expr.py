#!/usr/bin/env python3
"""Record provider override cases from the reference Go tests without modifying the checkout."""

import argparse
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
RECORD_PREFIX = "MAHORO_OVERRIDE_CASE "
SOURCE = r'''
package provider

import (
    "encoding/json"
    "fmt"
    "math"
    "strconv"
    "strings"
    "testing"
)

func recordValue(value any) any {
    switch value := value.(type) {
    case map[string]any:
        output := make(map[string]any, len(value))
        for key, item := range value {
            output[key] = recordValue(item)
        }
        return output
    case []any:
        output := make([]any, len(value))
        for idx, item := range value {
            output[idx] = recordValue(item)
        }
        return output
    case float64:
        text := strconv.FormatFloat(value, 'g', -1, 64)
        if math.IsNaN(value) || math.IsInf(value, 0) {
            return map[string]any{"$float": text}
        }
        if !strings.ContainsAny(text, ".e") {
            text += ".0"
        }
        return json.Number(text)
    default:
        return value
    }
}

func recordCase(fields map[string]any) {
    output, err := json.Marshal(recordValue(fields))
    if err != nil {
        panic(err)
    }
    fmt.Println("MAHORO_OVERRIDE_CASE " + string(output))
}

func TestRecordParseErrors(t *testing.T) {
    for _, source := range []string{
        "", "# empty", ".udp =", ".name |= \"incomplete", ".value = 1 |",
        "del(.)", ".value[1.5] = 0", ".value = unknown(1)",
        ".value = -(.value)", ".value = 0x", ".value = \"\\(.name\"",
        "(select(true)) = 1", ".name = .name and true",
    } {
        _, err := NewOverrideExpr(source)
        if err == nil {
            t.Fatalf("expected parse failure for %q", source)
        }
        recordCase(map[string]any{"expressions": []string{source}, "parse_error": err.Error()})
    }
}

func TestRecordProviderOverrideEdges(t *testing.T) {
    for _, test := range []struct {
        input any
        expressions []string
    }{
        {"界١", []string{".word = (.value | test(\"^\\w+$\"))", ".decimal = (.value | test(\"\\d\"))"}},
        {"界", []string{".posix = (.value | test(\"^[[:word:]]$\"))", ".han = (.value | test(\"\\p{Han}\"))"}},
        {"é", []string{".word = (.value | test(\"\\b\"))", ".caps = (.value | test(\"^[\\W]$\"))"}},
        {"\u000b", []string{".space = (.value | test(\"\\s\"))"}},
        {"a.b", []string{".literal = (.value | test(\"\\Qa.b\\E\"))"}},
        {"value", []string{".value |= test(\"[\")"}},
        {"value", []string{".value |= sub(\"(\", \"\")"}},
        {"value", []string{".value |= test(\"a{1001}\")"}},
        {"value", []string{".value |= test(\"(?x)value\")"}},
        {"foo", []string{".value |= sub(\"(?P<part>foo)\", \"$0/${part}/$$\")"}},
        {map[string]any{"z": []any{1, true}, "a": map[string]any{"node": "plain"}}, []string{".value |= tostring"}},
        {map[string]any{"first": "yes", "second": "true", "third": "a: b", "fourth": "x  y"}, []string{".value |= tostring"}},
        {map[string]any{"value": "first\nsecond\n"}, []string{".value |= tostring"}},
        {[]any{"x", 2.0, 1.1e-7, "0x10", "", "é"}, []string{".value |= tostring"}},
        {[]any{1, 2}, []string{".value[4] = 8", ".absent = .value[-10]", "del(.value[0], .value[-1])"}},
        {[]any{1, 2}, []string{".value[-4] = 0"}},
        {[]any{1, 2}, []string{".value[] += (.value | length)"}},
        {[]any{0, false, nil}, []string{".result = [.value[] // 3]"}},
        {map[string]any{"z": 1, "a": 2}, []string{".output = [.value[] | (., . * 3)]"}},
        {1, []string{"select(false)"}},
        {1, []string{".value | ."}},
    } {
        mapping := map[string]any{"value": test.input}
        schema := overrideSchema{OverrideExpr: mustOverrideExprs(t, test.expressions...)}
        _ = schema.Apply(mapping)
    }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1] / "fixtures/override-expr.jsonl")
    args = parser.parse_args()
    reference = args.original.resolve()
    provider = reference / "adapter/provider"
    with tempfile.TemporaryDirectory(prefix="mahoro-record-overrides-") as work:
        temp = Path(work)
        for name in ("override.go", "override_expr.go", "override_expr_test.go"):
            contents = (provider / name).read_text()
            if name == "override.go":
                signature = "func (o *overrideSchema) Apply(mapping map[string]any) error {"
                assert contents.count(signature) == 1
                contents = contents.replace(signature, '''func (o *overrideSchema) Apply(mapping map[string]any) (resultErr error) {
    expressions := make([]string, 0, len(o.OverrideExpr))
    for _, expr := range o.OverrideExpr {
        expressions = append(expressions, expr.String())
    }
    fields := map[string]any{"expressions": expressions, "input": recordValue(mapping)}
    defer func() {
        if resultErr != nil {
            fields["eval_error"] = resultErr.Error()
        } else {
            fields["output"] = mapping
        }
        recordCase(fields)
    }()
''')
            (temp / name).write_text(contents)
        (temp / "record_test.go").write_text(SOURCE)
        process = subprocess.run(
            ["go", "test", "-vet=off", "-v", "-count=1", *map(str, sorted(temp.glob("*.go")))],
            cwd=reference, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if process.returncode:
            raise RuntimeError(process.stdout)
        cases = [line[len(RECORD_PREFIX):] for line in process.stdout.splitlines() if line.startswith(RECORD_PREFIX)]
        assert cases
        args.output.write_text("\n".join(cases) + "\n")
        print(f"Recorded {len(cases)} reference override cases")


if __name__ == "__main__":
    main()
