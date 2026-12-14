package match

import (
	"strconv"
	"strings"
	"unicode"
)

// Tri is a three-valued answer.
type Tri int

const (
	Unknown Tri = iota
	Yes
	No
)

// CompareVersions compares dotted versions ("1.2.10" > "1.2.9"), tolerating
// a leading "v" and pre-release suffixes ("1.0.0-rc1" < "1.0.0").
func CompareVersions(a, b string) int {
	pa, pra := splitVersion(a)
	pb, prb := splitVersion(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if c := compareSeg(x, y); c != 0 {
			return c
		}
	}
	switch {
	case pra == prb:
		return 0
	case pra == "":
		return 1
	case prb == "":
		return -1
	}
	return strings.Compare(pra, prb)
}

func splitVersion(v string) ([]string, string) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	pre := ""
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v, pre = v[:i], v[i+1:]
	}
	return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '_' }), pre
}

func compareSeg(x, y string) int {
	if x == y {
		return 0
	}
	if x == "" {
		x = "0"
	}
	if y == "" {
		y = "0"
	}
	nx, ex := leadingInt(x)
	ny, ey := leadingInt(y)
	if ex && ey && nx != ny {
		if nx < ny {
			return -1
		}
		return 1
	}
	return strings.Compare(x, y)
}

func leadingInt(s string) (int, bool) {
	i := 0
	for i < len(s) && unicode.IsDigit(rune(s[i])) {
		i++
	}
	if i == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(s[:i])
	return n, err == nil
}

// Affected tells whether version falls in the affected range. ranges is a
// comma separated list of constraints such as ">= 1.0, < 1.2.3" (GHSA and
// NVD style) or "= 1.4". An exact version inside a CPE is honoured too.
func Affected(version, ranges, cpe string) Tri {
	ranges = strings.TrimSpace(ranges)
	if ranges == "" && cpe != "" {
		parts := strings.Split(cpe, ":")
		if len(parts) >= 6 && parts[5] != "*" && parts[5] != "-" && parts[5] != "" {
			if CompareVersions(version, parts[5]) == 0 {
				return Yes
			}
			return No
		}
		return Unknown
	}
	if ranges == "" {
		return Unknown
	}
	// "||" separates alternatives in some ecosystems.
	alts := strings.Split(ranges, "||")
	anyParsed := false
	for _, alt := range alts {
		ok, parsed := satisfiesAll(version, alt)
		if parsed {
			anyParsed = true
		}
		if parsed && ok {
			return Yes
		}
	}
	if anyParsed {
		return No
	}
	return Unknown
}

func satisfiesAll(version, constraints string) (bool, bool) {
	parsed := false
	for _, c := range strings.Split(constraints, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		op, v := splitOp(c)
		if v == "" {
			return false, false
		}
		parsed = true
		cmp := CompareVersions(version, v)
		var ok bool
		switch op {
		case "<":
			ok = cmp < 0
		case "<=":
			ok = cmp <= 0
		case ">":
			ok = cmp > 0
		case ">=":
			ok = cmp >= 0
		case "=", "==", "":
			ok = cmp == 0
		case "!=":
			ok = cmp != 0
		default:
			return false, false
		}
		if !ok {
			return false, true
		}
	}
	return parsed, parsed
}

func splitOp(c string) (string, string) {
	for _, op := range []string{"<=", ">=", "==", "!=", "<", ">", "="} {
		if strings.HasPrefix(c, op) {
			return op, strings.TrimSpace(c[len(op):])
		}
	}
	if strings.ContainsAny(c, " ") {
		return "?", ""
	}
	return "", c
}
