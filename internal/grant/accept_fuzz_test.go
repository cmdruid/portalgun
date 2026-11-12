package grant

import (
	"math"
	"math/big"
	"testing"
)

func FuzzAcceptGrant(f *testing.F) {
	m := int64(math.MaxInt64)
	n := int64(math.MinInt64)
	f.Add(int64(101), int64(990), int64(2000), int64(100), int64(1000), 1, 1, false)
	f.Add(int64(100), int64(990), int64(2000), int64(100), int64(1000), 1, 0, true)
	f.Add(int64(1), int64(0), int64(MaxLifetime), int64(0), int64(0), 1, 1, false)
	f.Add(int64(1), int64(0), int64(MaxLifetime+1), int64(0), int64(0), 1, 1, false)
	f.Add(int64(1), int64(FutureSkew), int64(500), int64(0), int64(0), 1, 1, false)
	f.Add(int64(SerialAhead), int64(0), int64(500), int64(0), int64(0), 1, 1, false)
	f.Add(int64(SerialAhead+1), int64(0), int64(500), int64(0), int64(0), 1, 1, false)
	for _, v := range []int64{m, n} {
		f.Add(v, int64(5), int64(500), int64(1), int64(10), 1, 1, true)
		f.Add(int64(5), v, int64(500), int64(1), int64(10), 1, 1, true)
		f.Add(int64(5), int64(5), v, int64(1), int64(10), 1, 1, true)
		f.Add(int64(5), int64(5), int64(500), v, int64(10), 1, 1, true)
		f.Add(int64(5), int64(5), int64(500), int64(1), v, 1, 1, true)
	}
	f.Add(m, n, m, n, m, 3, 0, false)
	f.Add(n, m, n, m, n, 0, 3, true)

	f.Fuzz(func(t *testing.T, serial, signed, expires, heldSerial, now int64, format, heldOldest int, same bool) {
		g := &Grant{Format: format, OldestFormat: 1, Serial: serial, Signed: signed, Expires: expires}
		payload := []byte("fuzz payload")
		held := Accepted{Serial: heldSerial, Hash: "other", OldestFormat: heldOldest}
		if same {
			held.Hash = Hash(payload)
		}
		got, err := AcceptGrant(g, payload, held, now)
		if err != nil {
			known := false
			for _, e := range allAcceptErrors {
				if err == e {
					known = true
				}
			}
			if !known {
				t.Fatalf("unknown error %v", err)
			}
			if got != held {
				t.Fatalf("refusal changed held: %+v vs %+v", got, held)
			}
			return
		}
		if got.Serial != serial || got.Serial < held.Serial {
			t.Fatalf("serial %d with held %d", got.Serial, held.Serial)
		}
		if now >= expires {
			t.Fatalf("accepted at now %d >= expires %d", now, expires)
		}
		life := new(big.Int).Sub(big.NewInt(expires), big.NewInt(signed))
		if life.Cmp(big.NewInt(MaxLifetime)) > 0 {
			t.Fatalf("lifetime %v too long", life)
		}
	})
}
