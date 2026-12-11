package anytls

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strconv"
	"strings"
)

// Padding is negotiated per outbound. The MD5 value identifies the scheme on the wire.
const defaultPadding = `stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`

type paddingRule struct {
	min, max int
	check    bool
}

func (r paddingRule) size() int {
	return r.min + rand.IntN(r.max-r.min+1)
}

type paddingScheme struct {
	digest string
	stop   int
	rules  map[int][]paddingRule
}

func parsePadding(raw string) (*paddingScheme, error) {
	if len(raw) > 16*1024 {
		return nil, errors.New("AnyTLS padding scheme is too large")
	}
	sum := md5.Sum([]byte(raw))
	scheme := &paddingScheme{digest: hex.EncodeToString(sum[:]), rules: make(map[int][]paddingRule)}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("invalid AnyTLS padding rule")
		}
		if key == "stop" {
			scheme.stop, _ = strconv.Atoi(value)
			continue
		}
		index, err := strconv.Atoi(key)
		if err != nil || index < 0 || index > 255 {
			return nil, errors.New("invalid AnyTLS padding packet number")
		}
		fields := strings.Split(value, ",")
		if len(fields) > 32 || scheme.rules[index] != nil {
			return nil, errors.New("invalid AnyTLS padding rule count")
		}
		for _, field := range fields {
			if field == "c" && index != 0 {
				scheme.rules[index] = append(scheme.rules[index], paddingRule{check: true})
				continue
			}
			minimum, maximum, _ := strings.Cut(field, "-")
			minSize, minErr := strconv.Atoi(minimum)
			maxSize, maxErr := strconv.Atoi(maximum)
			if minErr != nil || maxErr != nil || minSize < 0 || maxSize < minSize || maxSize > maxFrameSize {
				return nil, errors.New("invalid AnyTLS padding size range")
			}
			scheme.rules[index] = append(scheme.rules[index], paddingRule{min: minSize, max: maxSize})
		}
	}
	if scheme.stop < 1 || scheme.stop > 256 || len(scheme.rules[0]) > 1 {
		return nil, errors.New("invalid AnyTLS padding scheme limits")
	}
	return scheme, nil
}
