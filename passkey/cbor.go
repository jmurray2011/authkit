package passkey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// maxCBORDepth bounds nesting. WebAuthn structures nest three levels deep.
const maxCBORDepth = 8

var errCBOR = errors.New("passkey: malformed CBOR")

// decodeCBOR decodes one CBOR data item from the front of b and reports
// how many bytes it used. It supports the subset WebAuthn uses, which
// CTAP2 requires to be definite-length: integers, byte and text strings,
// arrays, maps with integer or text keys, and the simple values false,
// true and null. Tags, floats and indefinite lengths are refused, as are
// duplicate map keys.
//
// Integers decode as int64, byte strings as []byte, text as string,
// arrays as []any, maps as map[any]any, null as nil.
func decodeCBOR(b []byte) (any, int, error) {
	d := cborDecoder{b: b}
	v, err := d.item(0)
	if err != nil {
		return nil, 0, err
	}
	return v, d.pos, nil
}

type cborDecoder struct {
	b   []byte
	pos int
}

func (d *cborDecoder) remaining() int { return len(d.b) - d.pos }

func (d *cborDecoder) take(n uint64) ([]byte, error) {
	if n > uint64(d.remaining()) {
		return nil, fmt.Errorf("%w: length %d exceeds input", errCBOR, n)
	}
	out := d.b[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return out, nil
}

// head reads an item's major type and argument.
func (d *cborDecoder) head() (major byte, arg uint64, err error) {
	h, err := d.take(1)
	if err != nil {
		return 0, 0, err
	}
	major, info := h[0]>>5, h[0]&0x1f
	// In major type 7, longer encodings are floats or extended simple
	// values, never false, true or null; reading their argument as one
	// would mistake a float for a boolean.
	if major == 7 && info >= 24 {
		return 0, 0, fmt.Errorf("%w: floats are not supported", errCBOR)
	}
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24:
		b, err := d.take(1)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(b[0]), nil
	case info == 25:
		b, err := d.take(2)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(binary.BigEndian.Uint16(b)), nil
	case info == 26:
		b, err := d.take(4)
		if err != nil {
			return 0, 0, err
		}
		return major, uint64(binary.BigEndian.Uint32(b)), nil
	case info == 27:
		b, err := d.take(8)
		if err != nil {
			return 0, 0, err
		}
		return major, binary.BigEndian.Uint64(b), nil
	default:
		return 0, 0, fmt.Errorf("%w: indefinite or reserved length", errCBOR)
	}
}

func (d *cborDecoder) item(depth int) (any, error) {
	if depth > maxCBORDepth {
		return nil, fmt.Errorf("%w: nested too deeply", errCBOR)
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > math.MaxInt64 {
			return nil, fmt.Errorf("%w: integer overflow", errCBOR)
		}
		return int64(arg), nil
	case 1:
		if arg > math.MaxInt64 {
			return nil, fmt.Errorf("%w: integer overflow", errCBOR)
		}
		return -1 - int64(arg), nil
	case 2:
		b, err := d.take(arg)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), b...), nil
	case 3:
		b, err := d.take(arg)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) {
			return nil, fmt.Errorf("%w: invalid UTF-8 text", errCBOR)
		}
		return string(b), nil
	case 4:
		// Every item takes at least one byte; this bounds the allocation.
		if arg > uint64(d.remaining()) {
			return nil, fmt.Errorf("%w: array longer than input", errCBOR)
		}
		out := make([]any, 0, arg)
		for range arg {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > uint64(d.remaining())/2 {
			return nil, fmt.Errorf("%w: map longer than input", errCBOR)
		}
		out := make(map[any]any, arg)
		for range arg {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, fmt.Errorf("%w: map key is not an integer or text", errCBOR)
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("%w: duplicate map key %v", errCBOR, k)
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
		return nil, fmt.Errorf("%w: unsupported simple value or float", errCBOR)
	default:
		return nil, fmt.Errorf("%w: tags are not supported", errCBOR)
	}
}
