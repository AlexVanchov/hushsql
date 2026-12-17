package policy

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/AlexVanchov/hushsql/internal/crypt"
)

// DefaultKeyID is the id of the key named by keys.path.
const DefaultKeyID uint32 = 1

// KeyID is a master key id: a decimal integer from 1 to 4294967295.
type KeyID uint32

// KeyRing maps key ids to key files (keys.ring).
type KeyRing map[uint32]string

// Matched as text, so 1, 01 and 0x1 cannot name one key twice.
var keyIDRe = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)

func parseKeyID(n *yaml.Node) (uint32, error) {
	if n.Kind != yaml.ScalarNode || !keyIDRe.MatchString(n.Value) {
		return 0, fmt.Errorf("line %d: key id must be a decimal integer from 1 to 4294967295", n.Line)
	}
	v, err := strconv.ParseUint(n.Value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("line %d: key id must be a decimal integer from 1 to 4294967295", n.Line)
	}
	return uint32(v), nil
}

func (k *KeyID) UnmarshalYAML(n *yaml.Node) error {
	v, err := parseKeyID(n)
	if err != nil {
		return err
	}
	*k = KeyID(v)
	return nil
}

func (r *KeyRing) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: keys.ring must map key ids to key files", n.Line)
	}
	out := KeyRing{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		id, err := parseKeyID(n.Content[i])
		if err != nil {
			return err
		}
		if _, dup := out[id]; dup {
			return fmt.Errorf("line %d: key id %d is defined twice", n.Content[i].Line, id)
		}
		v := n.Content[i+1]
		if v.Kind != yaml.ScalarNode || v.Value == "" {
			return fmt.Errorf("line %d: key id %d needs a key file path", v.Line, id)
		}
		out[id] = v.Value
	}
	*r = out
	return nil
}

// keyRing validates keys.path, keys.ring and keys.current.
func (p *Policy) keyRing() error {
	k := &p.Keys
	if k.Ring == nil {
		if k.Current != 0 {
			return errors.New("policy: keys.current needs keys.ring")
		}
		return nil
	}
	if k.Path != "" {
		return errors.New("policy: keys.path and keys.ring cannot both be set")
	}
	if len(k.Ring) == 0 {
		return errors.New("policy: keys.ring is empty")
	}
	if len(k.Ring) > crypt.MaxRingKeys {
		return fmt.Errorf("policy: keys.ring holds more than %d keys", crypt.MaxRingKeys)
	}
	if k.Current == 0 {
		return errors.New("policy: keys.current is required with keys.ring")
	}
	if _, ok := k.Ring[uint32(k.Current)]; !ok {
		return fmt.Errorf("policy: keys.current %d is not in keys.ring", k.Current)
	}
	seen := map[string]uint32{}
	for _, id := range k.IDs() {
		path := k.Ring[id]
		if other, dup := seen[path]; dup {
			return fmt.Errorf("policy: keys.ring: key ids %d and %d name the same file", other, id)
		}
		seen[path] = id
	}
	return nil
}

// Files returns the key file of every key id; keys.path is DefaultKeyID.
func (k Keys) Files() map[uint32]string {
	if k.Ring != nil {
		out := make(map[uint32]string, len(k.Ring))
		for id, path := range k.Ring {
			out[id] = path
		}
		return out
	}
	if k.Path == "" {
		return nil
	}
	return map[uint32]string{DefaultKeyID: k.Path}
}

// CurrentID is the key id new writes use.
func (k Keys) CurrentID() uint32 {
	if k.Ring != nil {
		return uint32(k.Current)
	}
	return DefaultKeyID
}

// IDs returns every key id in ascending order.
func (k Keys) IDs() []uint32 {
	files := k.Files()
	ids := make([]uint32, 0, len(files))
	for id := range files {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// LookupIDs returns the key ids a blind-index lookup covers, current first.
func (k Keys) LookupIDs() []uint32 {
	cur := k.CurrentID()
	out := []uint32{cur}
	for _, id := range k.IDs() {
		if id != cur {
			out = append(out, id)
		}
	}
	return out
}
